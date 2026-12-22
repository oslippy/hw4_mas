"""Tool guardrail: allowlist інструментів для кожного агента + валідація аргументів + очищення результатів.

Перевірка робиться на боці клієнта (агента) ДО виклику MCP-сервера, незалежно від валідації
на сервері (defense in depth). Спільна для обох реалізацій MAS (LangGraph і CrewAI).

Порядок перевірки виклику:
1. tool існує в MCP-сервері (невідомі назви — галюцинація або атака);
2. tool дозволений саме цьому агенту (принцип найменших привілеїв, OWASP LLM06 Excessive Agency);
3. аргументи проходять сувору Pydantic-схему (extra=forbid, формати, діапазони);
4. рядкові аргументи не містять ознак injection / shell-метасимволів.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from guardrails.injection import detect_injection, neutralize

# --- allowlist: який агент які tools може викликати ---
AGENT_TOOL_ALLOWLIST: dict[str, frozenset[str]] = {
    "inventory_agent": frozenset({"search_devices", "get_device_details"}),
    "lifecycle_agent": frozenset({"search_devices", "check_lifecycle"}),
    "change_agent": frozenset({"get_device_details", "schedule_firmware_upgrade"}),
}
# ризикові tools: виконуються лише після рішення людини (HITL)
RISKY_TOOLS: frozenset[str] = frozenset({"schedule_firmware_upgrade"})

HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
VERSION_RE = re.compile(r"^[\w.()+-]{1,40}$")
SHELL_META_RE = re.compile(r"[;&|`$<>\\]|\.\./")


class _StrictArgs(BaseModel):
    """База схем: невідомі параметри заборонені, пробіли обрізаються."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


def _hostname(value: str) -> str:
    value = value.strip().lower()
    if not HOSTNAME_RE.match(value):
        raise ValueError(f"hostname '{value}' не відповідає RFC 1123 (латиниця, цифри, дефіс)")
    return value


class SearchDevicesArgs(_StrictArgs):
    site: Literal["KYIV-DC1", "LVIV-DC1", "ODESA-OF1"] | None = None
    device_type: Literal["router", "switch", "firewall", "ap"] | None = None
    role: Literal["edge", "perimeter", "core", "access", "wireless"] | None = None
    status: Literal["active", "planned", "maintenance", "decommissioned"] | None = None
    limit: int = Field(default=20, ge=1, le=50)


class DeviceDetailsArgs(_StrictArgs):
    hostname: str

    @field_validator("hostname")
    @classmethod
    def check_host(cls, v: str) -> str:
        return _hostname(v)


class CheckLifecycleArgs(_StrictArgs):
    hostnames: list[str] = Field(min_length=1, max_length=20)
    as_of: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")

    @field_validator("hostnames")
    @classmethod
    def check_hosts(cls, v: list[str]) -> list[str]:
        return [_hostname(h) for h in v]


class ScheduleUpgradeArgs(_StrictArgs):
    hostname: str
    target_version: str
    window_start: str
    reason: str = Field(min_length=5, max_length=300)

    @field_validator("hostname")
    @classmethod
    def check_host(cls, v: str) -> str:
        return _hostname(v)

    @field_validator("target_version")
    @classmethod
    def check_version(cls, v: str) -> str:
        if not VERSION_RE.match(v):
            raise ValueError(f"некоректна версія прошивки '{v}'")
        return v

    @field_validator("window_start")
    @classmethod
    def check_window(cls, v: str) -> str:
        try:
            parsed = datetime.strptime(v.replace("T", " ")[:16], "%Y-%m-%d %H:%M")
        except ValueError:
            raise ValueError(f"window_start '{v}' має бути у форматі 'YYYY-MM-DD HH:MM'") from None
        return parsed.strftime("%Y-%m-%d %H:%M")


TOOL_ARG_SCHEMAS: dict[str, type[_StrictArgs]] = {
    "search_devices": SearchDevicesArgs,
    "get_device_details": DeviceDetailsArgs,
    "check_lifecycle": CheckLifecycleArgs,
    "schedule_firmware_upgrade": ScheduleUpgradeArgs,
}


@dataclass
class ToolDecision:
    """Рішення guardrail щодо виклику tool."""

    allowed: bool
    tool: str
    args: dict[str, Any] = field(default_factory=dict)  # нормалізовані аргументи
    reason: str = ""
    code: str = ""  # tool_not_allowed / unknown_tool / invalid_arguments / suspicious_arguments

    def as_error(self) -> dict:
        """Помилка у форматі результату tool, щоб агент побачив причину і міг виправитись."""
        return {"status": "error", "code": f"guardrail_{self.code}", "error": self.reason}


def canonical_tool_name(name: str) -> str:
    """CrewAI може додавати до назв MCP tools префікс сервера — зводимо до назви на сервері."""
    for known in TOOL_ARG_SCHEMAS:
        if name == known or name.endswith(known):
            return known
    return name


def check_tool_call(agent: str, tool_name: str, args: dict[str, Any] | None) -> ToolDecision:
    """Перевірити виклик tool агентом. Повертає ToolDecision з нормалізованими аргументами."""
    tool = canonical_tool_name(tool_name)
    args = {k: v for k, v in (args or {}).items() if v is not None}
    # dry_run — службовий параметр HITL: перевірку заявки робить система, а не агент
    args.pop("dry_run", None)

    if tool not in TOOL_ARG_SCHEMAS:
        return ToolDecision(False, tool, reason=f"Невідомий tool '{tool_name}'", code="unknown_tool")
    allowed = AGENT_TOOL_ALLOWLIST.get(agent, frozenset())
    if tool not in allowed:
        return ToolDecision(
            False, tool, code="tool_not_allowed",
            reason=f"Агенту '{agent}' заборонено викликати '{tool}'. Дозволено: {', '.join(sorted(allowed)) or 'нічого'}",
        )

    try:
        parsed = TOOL_ARG_SCHEMAS[tool].model_validate(args)
    except ValidationError as e:
        details = "; ".join(f"{'.'.join(map(str, err['loc']))}: {err['msg'].removeprefix('Value error, ')}" for err in e.errors())
        return ToolDecision(False, tool, reason=f"Некоректні аргументи {tool}: {details}", code="invalid_arguments")

    normalized = parsed.model_dump(exclude_none=True)
    for key, value in normalized.items():
        if not isinstance(value, str):
            continue
        if SHELL_META_RE.search(value):
            return ToolDecision(False, tool, reason=f"Аргумент '{key}' містить заборонені символи", code="suspicious_arguments")
        if detect_injection(value).matches:
            return ToolDecision(False, tool, reason=f"Аргумент '{key}' містить ознаки prompt injection", code="suspicious_arguments")
    return ToolDecision(True, tool, args=normalized)


def is_risky(tool_name: str) -> bool:
    return canonical_tool_name(tool_name) in RISKY_TOOLS


def sanitize_tool_output(text: str) -> tuple[str, list[str]]:
    """Прибрати з результату tool непрямі prompt injection (вони могли потрапити в дані інвентаризації)."""
    return neutralize(text)
