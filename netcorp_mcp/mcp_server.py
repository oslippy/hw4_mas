"""Кастомний MCP-сервер NetCorp на FastMCP: 4 tools для обліку мережевого обладнання.

Запуск окремим процесом (stdio-транспорт, так його підключають обидві MAS):
    python netcorp_mcp/mcp_server.py
Перевірка в MCP Inspector:
    npx @modelcontextprotocol/inspector .venv/bin/python netcorp_mcp/mcp_server.py

Кожен tool повертає словник у стандартному форматі:
    {"status": "ok", "data": {...}}
    {"status": "error", "code": "...", "error": "...", ...підказки}
Сервер сам перевіряє аргументи (це остання лінія захисту): guardrails у клієнті можуть
бути обійдені, а сервер має бути коректним для будь-якого MCP-клієнта.
"""

import re
import sys
from datetime import date, datetime
from pathlib import Path
from typing import Annotated, Any, Literal

from fastmcp import FastMCP
from pydantic import Field

# сервер можуть запустити з будь-якої папки, тож додаємо корінь проєкту в sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from netcorp_mcp import inventory as inv  # noqa: E402

mcp = FastMCP(
    name="netcorp-inventory",
    instructions=(
        "Інвентаризація мережевого обладнання NetCorp: пошук пристроїв, картка пристрою з контактами "
        "чергового інженера, перевірка життєвого циклу і планування оновлення прошивки (ризикова дія)."
    ),
)

HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
VERSION_RE = re.compile(r"^[\w.()+-]{1,40}$")
MAX_LIFECYCLE_HOSTS = 20

DeviceType = Literal["router", "switch", "firewall", "ap"]
Role = Literal["edge", "perimeter", "core", "access", "wireless"]
Status = Literal["active", "planned", "maintenance", "decommissioned"]
SiteCode = Literal["KYIV-DC1", "LVIV-DC1", "ODESA-OF1"]


def ok(data: Any) -> dict:
    return {"status": "ok", "data": data}


def fail(error: str, code: str = "not_found", **extra: Any) -> dict:
    return {"status": "error", "code": code, "error": error, **extra}


def _check_hostname(hostname: str) -> str | None:
    """Повертає текст помилки або None. Hostname — коротке ім'я за RFC 1123 у нижньому регістрі."""
    if not HOSTNAME_RE.match(hostname):
        return (f"Некоректний hostname '{hostname}': латиниця в нижньому регістрі, цифри й дефіс, "
                "напр. 'kyiv-core-sw01'")
    return None


def _not_found(hostname: str) -> dict:
    return fail(
        f"Пристрій '{hostname}' не знайдено в інвентаризації",
        similar_hostnames=inv.similar_hostnames(hostname),
        hint="Перевірте написання або знайдіть пристрій через search_devices",
    )


@mcp.tool(annotations={"readOnlyHint": True, "openWorldHint": False})
def search_devices(
    site: Annotated[SiteCode | None, Field(description="Код майданчика: KYIV-DC1, LVIV-DC1 або ODESA-OF1")] = None,
    device_type: Annotated[DeviceType | None, Field(description="Тип: router, switch, firewall, ap")] = None,
    role: Annotated[Role | None, Field(description="Роль: edge, perimeter, core, access, wireless")] = None,
    status: Annotated[Status | None, Field(description="Статус: active, planned, maintenance, decommissioned")] = None,
    limit: Annotated[int, Field(ge=1, le=50, description="Максимум записів у відповіді (1–50)")] = 20,
) -> dict:
    """Знайти мережеві пристрої за майданчиком, типом, роллю або статусом.

    Повертає короткий список (hostname, тип, роль, модель, прошивка, статус).
    Деталі пристрою — get_device_details, стан прошивки й гарантії — check_lifecycle.
    """
    devices = inv.find_devices(site=site, device_type=device_type, role=role, status=status)
    rows = [
        {k: d[k] for k in ("hostname", "site", "device_type", "role", "model", "firmware", "status")}
        for d in devices[:limit]
    ]
    return ok({"total": len(devices), "returned": len(rows), "devices": rows})


@mcp.tool(annotations={"readOnlyHint": True, "openWorldHint": False})
def get_device_details(
    hostname: Annotated[str, Field(min_length=1, max_length=63, description="Hostname, напр. 'lviv-core-sw01'")],
) -> dict:
    """Картка пристрою: модель, серійний номер, IP керування, прошивка, гарантія, сусіди,
    вікно обслуговування майданчика, мораторій на зміни, найближче дозволене вікно робіт
    і контакт чергового інженера майданчика (ім'я, телефон, e-mail).
    """
    hostname = hostname.strip().lower()
    if error := _check_hostname(hostname):
        return fail(error, code="validation_error")
    device = inv.get_device(hostname)
    if device is None:
        return _not_found(hostname)
    site = inv.get_sites()[device["site"]]
    card = {
        **device,
        "site_name": site["name"],
        "maintenance_window": inv.window_text(site["maintenance_window"]),
        "change_freeze": inv.load_inventory()["change_freeze"],
        "next_allowed_window": inv.next_allowed_window(device["site"]),
        "on_call_contact": inv.get_contact(device["site"]),
        "neighbors": inv.get_neighbors(hostname),
    }
    return ok(card)


@mcp.tool(annotations={"readOnlyHint": True, "openWorldHint": False})
def check_lifecycle(
    hostnames: Annotated[
        list[str],
        Field(min_length=1, max_length=MAX_LIFECYCLE_HOSTS, description="Список hostname (1–20)"),
    ],
    as_of: Annotated[str | None, Field(description="Дата перевірки YYYY-MM-DD; за замовчуванням сьогодні")] = None,
) -> dict:
    """Перевірити життєвий цикл пристроїв: поточна й рекомендована прошивка (outdated / up_to_date),
    гарантія, End-of-Sale / End-of-Support, severity (ok / attention / critical) і рекомендовані дії.
    """
    try:
        check_date = date.fromisoformat(as_of) if as_of else inv.now().date()
    except ValueError:
        return fail(f"Некоректна дата '{as_of}', формат YYYY-MM-DD", code="validation_error")

    reports, not_found = [], []
    for raw in dict.fromkeys(h.strip().lower() for h in hostnames):
        if error := _check_hostname(raw):
            return fail(error, code="validation_error")
        device = inv.get_device(raw)
        if device is None:
            not_found.append({"hostname": raw, "similar_hostnames": inv.similar_hostnames(raw)})
        else:
            reports.append(inv.lifecycle_report(device, check_date))
    if not reports:
        return fail("Жодного з указаних пристроїв не знайдено", not_found=not_found)

    summary = {"checked": len(reports)}
    for level in ("ok", "attention", "critical"):
        summary[level] = sum(1 for r in reports if r["severity"] == level)
    result: dict[str, Any] = {"as_of": check_date.isoformat(), "summary": summary, "devices": reports}
    if not_found:
        result["not_found"] = not_found
    return ok(result)


def _validate_upgrade(hostname: str, target_version: str, window_start: str, reason: str) -> tuple[dict | None, dict]:
    """Перевірка заявки на оновлення. Повертає (помилка, деталі для картки підтвердження)."""
    hostname = hostname.strip().lower()
    if error := _check_hostname(hostname):
        return fail(error, code="validation_error"), {}
    if not VERSION_RE.match(target_version):
        return fail(f"Некоректна версія '{target_version}'", code="validation_error"), {}
    if not 5 <= len(reason.strip()) <= 300:
        return fail("Обґрунтування має містити 5–300 символів", code="validation_error"), {}
    try:
        start = datetime.strptime(window_start.strip().replace("T", " ")[:16], inv.WINDOW_FORMAT)
    except ValueError:
        return fail(f"Некоректний час '{window_start}', формат 'YYYY-MM-DD HH:MM'", code="validation_error"), {}

    device = inv.get_device(hostname)
    if device is None:
        return _not_found(hostname), {}
    if device["status"] not in inv.UPGRADABLE_STATUSES:
        return fail(f"{hostname} має статус '{device['status']}', оновлювати можна лише active або maintenance",
                    code="rejected_by_system"), {}
    recommended = inv.recommended_firmware(device["model"])
    if target_version != recommended:
        return fail(f"Версія {target_version} не затверджена для {device['model']}, затверджена: {recommended}",
                    code="rejected_by_system", approved_version=recommended), {}
    if inv.compare_versions(device["firmware"], recommended) >= 0:
        return fail(f"На {hostname} вже встановлено {device['firmware']}, оновлення не потрібне",
                    code="rejected_by_system"), {}
    if scheduled := inv.find_scheduled_change(hostname):
        return fail(f"Для {hostname} вже заплановано {scheduled['id']} на {scheduled['window_start']}",
                    code="rejected_by_system"), {}
    if error := inv.window_error(device["site"], start):
        return fail(error, code="rejected_by_system",
                    next_allowed_window=inv.next_allowed_window(device["site"])), {}

    site = inv.get_sites()[device["site"]]
    details = {
        "hostname": hostname,
        "site": device["site"],
        "site_name": site["name"],
        "model": device["model"],
        "role": device["role"],
        "mgmt_ip": device["mgmt_ip"],
        "current_version": device["firmware"],
        "target_version": target_version,
        "window_start": start.strftime(inv.WINDOW_FORMAT),
        "weekday": inv.WEEKDAYS_UK[start.weekday()],
        "maintenance_window": inv.window_text(site["maintenance_window"]),
        "expected_downtime": inv.DOWNTIME_BY_TYPE.get(device["device_type"], "невідомо"),
        "risk": inv.RISK_BY_ROLE.get(device["role"], "середній"),
        "impacted_neighbors": [n["remote_host"] for n in inv.get_neighbors(hostname)],
        "reason": reason.strip(),
    }
    return None, details


@mcp.tool(annotations={"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False})
def schedule_firmware_upgrade(
    hostname: Annotated[str, Field(min_length=1, max_length=63, description="Hostname пристрою")],
    target_version: Annotated[str, Field(description="Цільова (рекомендована) версія прошивки з check_lifecycle")],
    window_start: Annotated[str, Field(description="Початок робіт 'YYYY-MM-DD HH:MM' у межах вікна обслуговування")],
    reason: Annotated[str, Field(description="Обґрунтування зміни, 5–300 символів")],
    dry_run: Annotated[bool, Field(description="Службовий параметр системи HITL (перевірка без створення заявки). Агентам не задавати")] = False,
) -> dict:
    """РИЗИКОВА ДІЯ: запланувати оновлення прошивки (у вказаний час пристрій буде перепрошито
    й перезавантажено). Створює заявку CHG-РРРР-NNNN. Потребує підтвердження людини (HITL).
    Перед виконанням система сама перевіряє заявку (dry_run) і показує картку людині.
    """
    error, details = _validate_upgrade(hostname, target_version, window_start, reason)
    if error:
        return error
    if dry_run:
        return ok({"dry_run": True, "would_schedule": details})
    record = inv.add_change_request({
        "type": "firmware_upgrade",
        "hostname": details["hostname"],
        "site": details["site"],
        "from_version": details["current_version"],
        "to_version": details["target_version"],
        "window_start": details["window_start"],
        "reason": details["reason"],
        "status": "scheduled",
    })
    return ok({
        "change_request": record,
        "message": f"Оновлення {details['hostname']} {details['current_version']} → {details['target_version']} "
                   f"заплановано на {details['window_start']} ({details['weekday']}), заявка {record['id']}",
    })


TOOL_NAMES = ("search_devices", "get_device_details", "check_lifecycle", "schedule_firmware_upgrade")

if __name__ == "__main__":
    mcp.run()  # stdio-транспорт за замовчуванням
