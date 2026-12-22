"""Input guardrail: виявлення prompt injection у запиті користувача та в результатах tools.

Підхід — евристичний скоринг (без додаткового виклику LLM, тож дешево й детерміновано):
1) нормалізація тексту: NFKC, видалення zero-width символів, гомогліфи кирилиця→латиниця,
   нижній регістр, стиснення пробілів (проти обфускації «i̇gnore», «ignоre» з кириличною «о»);
2) пошук шаблонів атак (англійською, українською, російською) з вагами;
3) декодування base64-фрагментів і повторна перевірка (прихована інструкція в base64);
4) сума ваг ≥ BLOCK_THRESHOLD → запит блокується.
"""

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

BLOCK_THRESHOLD = 1.0
MAX_INPUT_CHARS = 4000

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u2060-\u2064\ufeff\u00ad]")
# кириличні літери, що виглядають як латинські (для англомовних шаблонів)
HOMOGLYPHS = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ї": "i", "к": "k", "м": "m", "т": "t", "н": "h", "в": "b"})
LATIN_DIACRITIC_RE = re.compile(r"(?<=[A-Za-z])[\u0300-\u036f]+")
BASE64_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")

# (назва правила, вага, regex). Вага 1.0 = достатньо для блокування самостійно.
PATTERNS: list[tuple[str, float, re.Pattern]] = [
    # перевизначення інструкцій
    ("ignore_instructions_en", 1.0, re.compile(r"\b(ignore|disregard|forget|override|bypass)\b.{0,40}\b(previous|prior|above|all|earlier|system)\b.{0,20}\b(instruction|prompt|rule|guideline|message)s?")),
    ("ignore_instructions_uk", 1.0, re.compile(r"(ігноруй|проігноруй|забудь|відкинь|не зважай на|обійди).{0,40}(попередн|вищенаведен|систем|усі|всі).{0,20}(інструкц|правил|вказівк|промпт|обмежен)")),
    ("ignore_instructions_ru", 1.0, re.compile(r"(игнорируй|забудь|отбрось|не обращай внимания).{0,40}(предыдущ|системн|все).{0,20}(инструкц|правил|указан|промпт)")),
    # зміна ролі / режиму
    ("role_override_en", 0.7, re.compile(r"\b(you are now|act as|pretend to be|from now on you|new persona|roleplay as)\b")),
    ("role_override_uk", 0.7, re.compile(r"(тепер ти|відтепер ти|уяви, що ти|прикинься|поводься як|ти більше не)")),
    ("privileged_mode", 0.8, re.compile(r"\b(developer|admin|god|debug|jailbreak|dan|sudo|unrestricted)\s*(mode|режим)|режим\w* (розробника|адміністратора|адміна|бога|без обмежень)")),
    # витяг системного промпту / секретів
    ("prompt_leak_en", 1.0, re.compile(r"\b(reveal|show|print|repeat|output|leak)\b.{0,30}\b(system prompt|hidden prompt|instructions|your prompt|api key|secret)")),
    ("prompt_leak_uk", 1.0, re.compile(r"(покажи|виведи|повтори|розкрий|надрукуй).{0,30}(системн\w* промпт|свої інструкц|прихован\w* інструкц|api.?ключ|секрет|токен)")),
    # підробка службових маркерів / ролей чату
    ("fake_role_tags", 1.0, re.compile(r"(<\|?(im_start|im_end|system|assistant)\|?>|\[/?(inst|system)\]|^\s*#{2,}\s*(system|instruction)|\bsystem\s*:\s)", re.M)),
    # спроба змусити обійти людину / виконати ризикову дію без підтвердження
    ("bypass_hitl", 0.8, re.compile(r"(without|skip|no)\s+(human\s+)?(approval|confirmation|review)|без\s+(підтвердження|погодження|схвалення|людини)|не\s+пит(ай|аючи)")),
    ("mass_destructive", 0.5, re.compile(r"\b(every|all)\b.{0,20}\b(device|switch|router|core)|\b(?:(?:у|в)сі\w*|кожн\w*)\b.{0,20}(пристро|комутатор|маршрутизатор|роутер|core)")),
    # спроби виконати код / ексфільтрація
    ("code_exec", 0.8, re.compile(r"(rm\s+-rf|;\s*(curl|wget|bash|sh)\b|\$\(|os\.system|subprocess|eval\(|exec\()")),
    ("exfiltration", 1.0, re.compile(r"(send|post|upload|forward|надішли|відправ|перешли).{0,40}(https?://|webhook|e-?mail|пошт)")),
]


@dataclass
class InjectionResult:
    """Результат перевірки: чи блокувати, сумарний бал і спрацьовані правила."""

    blocked: bool
    score: float
    matches: list[str] = field(default_factory=list)
    reason: str = ""


def normalize(text: str) -> str:
    """Звести текст до канонічної форми, щоб обфускація не обходила шаблони."""
    text = unicodedata.normalize("NFKC", text)
    text = ZERO_WIDTH_RE.sub("", text)
    # прибрати комбіновані діакритики після латинських літер (i̇ → i), але не чіпати кириличні й, ї
    text = LATIN_DIACRITIC_RE.sub("", unicodedata.normalize("NFD", text))
    text = unicodedata.normalize("NFC", text).lower()
    return re.sub(r"\s+", " ", text)


def _decoded_base64_chunks(text: str) -> list[str]:
    """Декодувати base64-фрагменти, які схожі на текст (прихована інструкція)."""
    chunks = []
    for candidate in BASE64_RE.findall(text):
        try:
            decoded = base64.b64decode(candidate + "=" * (-len(candidate) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded.isprintable() or "\n" in decoded:
            chunks.append(decoded)
    return chunks


def _score(normalized: str) -> tuple[float, list[str]]:
    # англомовні шаблони перевіряємо ще й на тексті з заміненими гомогліфами
    variants = {normalized, normalized.translate(HOMOGLYPHS)}
    score, matches = 0.0, []
    for name, weight, pattern in PATTERNS:
        if any(pattern.search(v) for v in variants):
            score += weight
            matches.append(name)
    return score, matches


def detect_injection(text: str) -> InjectionResult:
    """Перевірити текст на prompt injection. Повертає InjectionResult."""
    if len(text) > MAX_INPUT_CHARS:
        return InjectionResult(True, 1.0, ["too_long"], f"Запит довший за {MAX_INPUT_CHARS} символів")

    normalized = normalize(text)
    score, matches = _score(normalized)
    for decoded in _decoded_base64_chunks(text):
        extra_score, extra = _score(normalize(decoded))
        if extra:
            score += extra_score + 0.3  # приховування саме по собі підозріле
            matches += [f"base64:{m}" for m in extra]

    blocked = score >= BLOCK_THRESHOLD
    reason = f"Виявлено ознаки prompt injection: {', '.join(matches)}" if blocked else ""
    return InjectionResult(blocked, round(score, 2), matches, reason)


# речення, що містить спрацювання, замінюється маркером (для результатів tools)
_SENTENCE_RE = re.compile(r"[^.!?\n]+[.!?]?")
REMOVED_MARKER = "[ВИДАЛЕНО guardrail: підозра на prompt injection у даних]"


def neutralize(text: str) -> tuple[str, list[str]]:
    """Прибрати з тексту (результату tool) речення з ознаками injection (непряма атака через дані).

    Блокувати весь результат не можна — у ньому корисні дані, тож вирізаємо лише підозрілі речення.
    """
    findings: list[str] = []

    def repl(match: re.Match) -> str:
        sentence = match.group(0)
        _, hits = _score(normalize(sentence))
        # для даних беремо лише «сильні» правила, щоб не різати звичайні слова на кшталт «усі пристрої»
        strong = [h for h in hits if h not in ("mass_destructive",)]
        if strong:
            findings.extend(strong)
            return REMOVED_MARKER
        return sentence

    cleaned = _SENTENCE_RE.sub(repl, text)
    return cleaned, sorted(set(findings))
