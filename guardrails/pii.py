"""Output guardrail: редагування PII (персональних даних) у відповіді системи.

Що маскується:
- e-mail;
- телефони (українські +380 / 0XX у різних записах і міжнародні +CC);
- номери банківських карток (13–19 цифр, лише якщо проходять перевірку Луна);
- IBAN;
- РНОКПП (ІПН, 10 цифр) поруч із ключовим словом;
- імена відомих осіб зі словника (контакти чергових інженерів з інвентаризації).
  Регулярні вирази імена не знаходять, тому використовується словник відомих сутностей.

IP-адреси, серійні номери й hostname обладнання — не PII, вони потрібні інженерам і не маскуються.
"""

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache

import config

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
# +380 67 123 45 67, +380671234567, (067) 123-45-67, 067-123-45-67, 380-67-1234567
UA_PHONE_RE = re.compile(r"(?<![\w+])(?:\+?38[\s-]?)?\(?0\d{2}\)?[\s-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}(?!\d)")
INTL_PHONE_RE = re.compile(r"(?<!\w)\+\d{1,3}[\s-]?\(?\d{1,4}\)?(?:[\s-]?\d{2,4}){2,4}(?!\d)")
CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}(?:\s?[A-Z0-9]{1,4})?\b")
TAX_ID_RE = re.compile(r"(?i)(ІПН|РНОКПП|ідентифікаційн\w* код|tax id)\D{0,10}(\d{10})")


@dataclass
class RedactionResult:
    text: str
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def redacted(self) -> bool:
        return bool(self.counts)


def _luhn_ok(digits: str) -> bool:
    total, parity = 0, len(digits) % 2
    for i, ch in enumerate(digits):
        d = int(ch)
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


@lru_cache(maxsize=1)
def known_person_names() -> tuple[str, ...]:
    """Імена контактних осіб з інвентаризації (словник відомих PII-сутностей)."""
    try:
        with config.INVENTORY_PATH.open(encoding="utf-8") as f:
            contacts = json.load(f).get("contacts", {})
    except OSError:
        return ()
    names = set()
    for contact in contacts.values():
        full = contact["name"]
        names.add(full)
        names.update(part for part in full.split() if len(part) > 3)  # окремо ім'я і прізвище
    # спершу довші, щоб «Тарас Мельник» замінився цілком, а не частинами
    return tuple(sorted(names, key=len, reverse=True))


def _name_pattern(name: str) -> re.Pattern:
    """Ім'я може стояти у відмінку (Олени Коваленка), тож відкидаємо кінцеву голосну
    кожного слова й дозволяємо закінчення до 3 літер."""
    words = [re.escape(w[:-1] if w[-1].lower() in "аяоеіїйу" and len(w) > 4 else w) + r"\w{0,3}" for w in name.split()]
    return re.compile(r"\b" + r"\s+".join(words) + r"\b")


def redact_pii(text: str, extra_names: tuple[str, ...] | None = None) -> RedactionResult:
    """Замаскувати PII у тексті. Повертає новий текст і кількість замін за типами."""
    counts: dict[str, int] = {}

    def sub(pattern: re.Pattern, label: str, value: str, check=None) -> str:
        def repl(m: re.Match) -> str:
            if check and not check(m):
                return m.group(0)
            counts[label] = counts.get(label, 0) + 1
            return f"[{label}]"
        return pattern.sub(repl, value)

    text = sub(EMAIL_RE, "EMAIL", text)
    text = sub(IBAN_RE, "IBAN", text)
    text = sub(CARD_RE, "CARD", text, check=lambda m: _luhn_ok(re.sub(r"\D", "", m.group(0))))
    text = TAX_ID_RE.sub(lambda m: (counts.__setitem__("TAX_ID", counts.get("TAX_ID", 0) + 1), f"{m.group(1)} [TAX_ID]")[1], text)
    text = sub(UA_PHONE_RE, "PHONE", text)
    text = sub(INTL_PHONE_RE, "PHONE", text)

    names = known_person_names() if extra_names is None else extra_names
    for name in names:
        text = sub(_name_pattern(name), "PERSON", text)
    text = re.sub(r"\[PERSON\](\s+\[PERSON\])+", "[PERSON]", text)  # «[PERSON] [PERSON]» → «[PERSON]»
    return RedactionResult(text, counts)


def redact_json(data: object) -> object:
    """Рекурсивно замаскувати PII у JSON-подібній структурі (для логів і trace)."""
    if isinstance(data, str):
        return redact_pii(data).text
    if isinstance(data, dict):
        return {k: redact_json(v) for k, v in data.items()}
    if isinstance(data, list):
        return [redact_json(v) for v in data]
    return data
