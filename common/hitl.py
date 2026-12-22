"""Human-in-the-Loop для ризикового tool schedule_firmware_upgrade (спільне для обох MAS).

Людина бачить картку підтвердження (що, де, коли, ризик, простій, зачеплені сусіди) і обирає:
  approve — виконати як є;
  reject  — не виконувати (агент отримає rejected_by_human і повідомить користувача);
  edit    — змінити час початку робіт (window_start) і виконати.
Для неінтерактивних демо й тестів рішення можна задати заздалегідь (scripted_decisions).
"""

import os
from collections.abc import Callable
from typing import Any

Decision = dict[str, Any]  # {"action": "approve"|"reject"|"edit", "window_start": ..., "comment": ...}
DecisionProvider = Callable[[dict], Decision]

CARD_FIELDS = [
    ("hostname", "Пристрій"),
    ("site_name", "Майданчик"),
    ("model", "Модель"),
    ("role", "Роль"),
    ("current_version", "Поточна прошивка"),
    ("target_version", "Цільова прошивка"),
    ("window_start", "Початок робіт"),
    ("weekday", "День"),
    ("maintenance_window", "Вікно обслуговування"),
    ("expected_downtime", "Очікуваний простій"),
    ("risk", "Ризик"),
    ("impacted_neighbors", "Зачеплені сусіди"),
    ("reason", "Обґрунтування"),
]


def format_card(card: dict) -> str:
    """Текст картки підтвердження для консолі."""
    details = card.get("details") or {}
    lines = [
        "=" * 64,
        f"ПОТРІБНЕ ПІДТВЕРДЖЕННЯ: {card.get('tool')} (агент {card.get('agent')})",
        "-" * 64,
    ]
    for key, label in CARD_FIELDS:
        if key in details:
            value = details[key]
            if isinstance(value, list):
                value = ", ".join(value) or "—"
            lines.append(f"{label:<22}: {value}")
    if not details:
        lines.append(f"Аргументи: {card.get('args')}")
    lines.append("=" * 64)
    return "\n".join(lines)


def parse_decision(text: str) -> Decision:
    """Розібрати відповідь людини: 'a' / 'approve' / 'так', 'r' / 'reject' / 'ні', 'e 2027-01-14 01:00'."""
    raw = text.strip()
    word, _, rest = raw.partition(" ")
    word = word.lower()
    if word in ("a", "approve", "y", "yes", "так", "т"):
        return {"action": "approve", "comment": rest.strip()}
    if word in ("e", "edit", "змінити") and rest.strip():
        return {"action": "edit", "window_start": rest.strip()}
    return {"action": "reject", "comment": rest.strip() or "Відхилено оператором"}


def console_decision(card: dict) -> Decision:
    print(format_card(card))
    answer = input("Рішення [a]pprove / [r]eject / [e]dit YYYY-MM-DD HH:MM: ")
    return parse_decision(answer)


def scripted_decisions(decisions: list[Decision]) -> DecisionProvider:
    """Рішення з наперед заданого списку (демо, тести, порівняння фреймворків)."""
    queue = list(decisions)

    def provider(card: dict) -> Decision:
        print(format_card(card))
        decision = queue.pop(0) if queue else {"action": "reject", "comment": "Немає рішення в сценарії"}
        print(f"[HITL] рішення (сценарій): {decision}")
        return decision

    return provider


def default_provider() -> DecisionProvider:
    """HITL_DECISION=approve|reject у середовищі — неінтерактивний режим, інакше питаємо в консолі."""
    preset = os.getenv("HITL_DECISION", "").strip().lower()
    if preset in ("approve", "reject"):
        return scripted_decisions([{"action": preset}] * 10)
    return console_decision


def apply_decision(args: dict, decision: Decision) -> dict | None:
    """Аргументи для виконання після рішення людини або None, якщо дію відхилено."""
    action = decision.get("action")
    if action == "approve":
        return dict(args)
    if action == "edit" and decision.get("window_start"):
        return {**args, "window_start": decision["window_start"]}
    return None
