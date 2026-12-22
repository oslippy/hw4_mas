"""Доменна логіка NetCorp: інвентаризація, життєвий цикл обладнання, вікна обслуговування, журнал заявок.

Модуль не залежить ні від MCP, ні від LangChain, тож його можна тестувати окремо.
Перенесено з ДЗ3 і доповнено контактами чергових інженерів та пошуком найближчого вікна робіт.
"""

import difflib
import json
import re
from datetime import date, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

import config

WARRANTY_WARNING_DAYS = 90  # за скільки днів до кінця гарантії попереджати
WINDOW_FORMAT = "%Y-%m-%d %H:%M"
MAX_SCHEDULE_DAYS = 90
# роботу починають не пізніше ніж за 90 хв до кінця вікна (регламент змін)
ROLLBACK_RESERVE = timedelta(minutes=90)
WEEKDAYS_UK = ("понеділок", "вівторок", "середа", "четвер", "пʼятниця", "субота", "неділя")
RISK_BY_ROLE = {"core": "високий", "edge": "високий", "perimeter": "високий", "access": "середній", "wireless": "низький"}
DOWNTIME_BY_TYPE = {"router": "15–20 хв", "firewall": "10–15 хв", "switch": "10–15 хв", "ap": "3–5 хв"}
UPGRADABLE_STATUSES = ("active", "maintenance")


# ---------------------------------------------------------------- дані


@lru_cache(maxsize=4)
def _load(path: str) -> dict[str, Any]:
    with Path(path).open(encoding="utf-8") as f:
        return json.load(f)


def load_inventory() -> dict[str, Any]:
    return _load(str(config.INVENTORY_PATH))


def now() -> datetime:
    """Поточний час (без секунд). NETCORP_NOW дозволяє зафіксувати дату для відтворюваних демо й тестів."""
    if config.NOW_OVERRIDE:
        return datetime.strptime(config.NOW_OVERRIDE, WINDOW_FORMAT)
    return datetime.now().replace(second=0, microsecond=0)


def get_sites() -> dict[str, dict]:
    return {site["code"]: site for site in load_inventory()["sites"]}


def get_contact(site_code: str) -> dict | None:
    """Черговий інженер майданчика (містить PII: ім'я, телефон, e-mail)."""
    return load_inventory().get("contacts", {}).get(site_code)


def get_device(hostname: str) -> dict | None:
    for device in load_inventory()["devices"]:
        if device["hostname"] == hostname:
            return device
    return None


def similar_hostnames(hostname: str, limit: int = 3) -> list[str]:
    """Підказки для hostname з помилкою (наприклад, 'kyiv-core-sw1')."""
    names = [d["hostname"] for d in load_inventory()["devices"]]
    return difflib.get_close_matches(hostname, names, n=limit, cutoff=0.6)


def find_devices(
    *,
    site: str | None = None,
    device_type: str | None = None,
    role: str | None = None,
    status: str | None = None,
) -> list[dict]:
    """Фільтр None означає будь-яке значення."""
    result = []
    for d in load_inventory()["devices"]:
        if site and d["site"] != site:
            continue
        if device_type and d["device_type"] != device_type:
            continue
        if role and d["role"] != role:
            continue
        if status and d["status"] != status:
            continue
        result.append(d)
    return result


def get_neighbors(hostname: str) -> list[dict]:
    """Сусіди за таблицею з'єднань (аналог LLDP/CDP)."""
    neighbors = []
    for link in load_inventory()["links"]:
        if link["a_host"] == hostname:
            neighbors.append({"local_port": link["a_port"], "remote_host": link["b_host"], "remote_port": link["b_port"]})
        elif link["b_host"] == hostname:
            neighbors.append({"local_port": link["b_port"], "remote_host": link["a_host"], "remote_port": link["a_port"]})
    return neighbors


# ---------------------------------------------------------------- життєвий цикл

_VERSION_TOKEN_RE = re.compile(r"\d+|[A-Za-z]+")


def _version_key(version: str) -> tuple:
    """'15.2(7)E8' -> 15, 2, 7, 'E', 8. Числа порівнюються як числа, тому 17.12 > 17.9."""
    key = []
    for token in _VERSION_TOKEN_RE.findall(version):
        key.append((1, int(token), "") if token.isdigit() else (0, 0, token.lower()))
    return tuple(key)


def compare_versions(current: str, reference: str) -> int:
    """-1, якщо current старша за reference; 0 — однакові; 1 — новіша."""
    a, b = _version_key(current), _version_key(reference)
    return (a > b) - (a < b)


def recommended_firmware(model: str) -> str:
    return load_inventory()["models"][model]["recommended_firmware"]


def lifecycle_report(device: dict, as_of: date) -> dict:
    model = load_inventory()["models"][device["model"]]
    actions: list[str] = []

    recommended = model["recommended_firmware"]
    firmware_status = {-1: "outdated", 0: "up_to_date", 1: "newer_than_recommended"}[
        compare_versions(device["firmware"], recommended)
    ]
    if firmware_status == "outdated":
        actions.append(f"Оновити прошивку з {device['firmware']} до {recommended}")

    warranty_until = date.fromisoformat(device["warranty_until"])
    days_left = (warranty_until - as_of).days
    if days_left < 0:
        warranty_status = "expired"
        actions.append(f"Гарантія закінчилася {warranty_until.isoformat()}: продовжити контракт або замінити")
    elif days_left <= WARRANTY_WARNING_DAYS:
        warranty_status = "expiring_soon"
        actions.append(f"Гарантія закінчується через {days_left} дн. ({warranty_until.isoformat()})")
    else:
        warranty_status = "active"

    eos = model.get("end_of_sale")
    eosup = model.get("end_of_support")
    if eosup and as_of >= date.fromisoformat(eosup):
        support_status = "end_of_support"
        actions.append(f"Модель {device['model']} знята з підтримки вендора з {eosup}: терміново замінити")
    elif eos and as_of >= date.fromisoformat(eos):
        support_status = "end_of_sale"
        actions.append(f"Модель {device['model']} знята з продажу: запланувати заміну до {eosup or 'кінця підтримки'}")
    else:
        support_status = "supported"

    severity = "critical" if support_status == "end_of_support" else ("attention" if actions else "ok")
    return {
        "hostname": device["hostname"],
        "site": device["site"],
        "model": device["model"],
        "status": device["status"],
        "firmware": {"current": device["firmware"], "recommended": recommended, "status": firmware_status},
        "warranty": {"until": warranty_until.isoformat(), "status": warranty_status, "days_left": days_left},
        "vendor_support": {"end_of_sale": eos, "end_of_support": eosup, "status": support_status},
        "severity": severity,
        "actions": actions,
    }


# ---------------------------------------------------------------- вікна обслуговування


def _hhmm(text: str) -> timedelta:
    hours, minutes = map(int, text.split(":"))
    return timedelta(hours=hours, minutes=minutes)


def window_text(window: dict) -> str:
    days = ", ".join(WEEKDAYS_UK[d] for d in window["weekdays"])
    return f"{days} {window['start']}–{window['end']}"


def in_change_freeze(moment: datetime) -> bool:
    """Мораторій на зміни задано як {"from": "MM-DD", "to": "MM-DD"} і може переходити через Новий рік."""
    freeze = load_inventory()["change_freeze"]
    md = moment.strftime("%m-%d")
    if freeze["from"] <= freeze["to"]:
        return freeze["from"] <= md <= freeze["to"]
    return md >= freeze["from"] or md <= freeze["to"]


def window_error(site_code: str, start: datetime) -> str | None:
    """Текст помилки, якщо час поза вікном обслуговування майданчика, у мораторій або в минулому."""
    current = now()
    if start <= current:
        return f"Час {start.strftime(WINDOW_FORMAT)} уже минув (зараз {current.strftime(WINDOW_FORMAT)})"
    if start > current + timedelta(days=MAX_SCHEDULE_DAYS):
        return f"Роботи можна планувати не більше ніж на {MAX_SCHEDULE_DAYS} днів наперед"
    if in_change_freeze(start):
        freeze = load_inventory()["change_freeze"]
        return f"Дата {start.date().isoformat()} припадає на мораторій на зміни ({freeze['from']} … {freeze['to']})"

    window = get_sites()[site_code]["maintenance_window"]
    opens_at, closes_at = _hhmm(window["start"]), _hhmm(window["end"])
    duration = closes_at - opens_at if closes_at > opens_at else closes_at + timedelta(days=1) - opens_at
    # вікно могло відкритися в цей же день або напередодні (якщо переходить через північ)
    for day in (start.date(), start.date() - timedelta(days=1)):
        if day.weekday() not in window["weekdays"]:
            continue
        opened = datetime.combine(day, datetime.min.time()) + opens_at
        if opened <= start <= opened + duration - ROLLBACK_RESERVE:
            return None
    return (
        f"Час {start.strftime(WINDOW_FORMAT)} ({WEEKDAYS_UK[start.weekday()]}) не входить у вікно обслуговування "
        f"{site_code} ({window_text(window)}) або лишає менше 90 хв до його кінця"
    )


def next_allowed_window(site_code: str, after: datetime | None = None) -> str | None:
    """Найближчий дозволений початок робіт на майданчику (з урахуванням мораторію)."""
    window = get_sites()[site_code]["maintenance_window"]
    day = (after or now()).date()
    for _ in range(MAX_SCHEDULE_DAYS + 1):
        if day.weekday() in window["weekdays"]:
            candidate = datetime.combine(day, datetime.min.time()) + _hhmm(window["start"])
            if window_error(site_code, candidate) is None:
                return candidate.strftime(WINDOW_FORMAT)
        day += timedelta(days=1)
    return None


# ---------------------------------------------------------------- журнал заявок


def load_change_requests() -> list[dict]:
    path = Path(config.CHANGE_REQUESTS_PATH)
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as f:
        return json.load(f)


def _save_change_requests(records: list[dict]) -> None:
    path = Path(config.CHANGE_REQUESTS_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(records, f, ensure_ascii=False, indent=2)


def find_scheduled_change(hostname: str) -> dict | None:
    for record in load_change_requests():
        if record["hostname"] == hostname and record["status"] == "scheduled":
            return record
    return None


def add_change_request(record: dict) -> dict:
    """Додати заявку з номером CHG-РРРР-NNNN."""
    records = load_change_requests()
    year = now().year
    numbers = [int(r["id"].rsplit("-", 1)[1]) for r in records if r["id"].startswith(f"CHG-{year}-")]
    saved = {"id": f"CHG-{year}-{max(numbers, default=0) + 1:04d}", **record, "created_at": now().strftime(WINDOW_FORMAT)}
    records.append(saved)
    _save_change_requests(records)
    return saved


def reset_change_requests() -> None:
    _save_change_requests([])
