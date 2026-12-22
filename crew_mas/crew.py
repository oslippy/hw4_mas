"""Та сама MAS NetCorp на CrewAI: hierarchical process (manager = supervisor) + 3 агенти.

Відповідність LangGraph-версії:
- supervisor           → manager_agent (Process.hierarchical, делегує через «Delegate work to coworker»);
- 3 агенти             → Agent(role, goal, backstory, mcps=[MCPServerStdio(tool_filter=allowlist)]);
- input guardrail      → detect_injection() перед crew.kickoff();
- tool guardrail       → глобальний before_tool_call hook (allowlist + валідація аргументів);
- HITL                 → той самий hook: dry_run на сервері → картка → рішення людини;
- injection у даних    → after_tool_call hook (sanitize_tool_output);
- output guardrail     → Task(guardrail=...) — PII-redaction фінальної відповіді.
"""

import json
from dataclasses import dataclass, field
from typing import Any

from crewai import Agent, Crew, Process, Task, TaskOutput
from crewai.hooks import (
    ToolCallHookContext,
    register_after_tool_call_hook,
    register_before_tool_call_hook,
    unregister_after_tool_call_hook,
    unregister_before_tool_call_hook,
)

import config
from common.agents import AGENT_SPECS, WORKER_RULES, agent_tools, agents_overview, today_text
from common.hitl import DecisionProvider, apply_decision
from common.mcp_client import crewai_server
from guardrails.pii import redact_pii
from guardrails.tool_guard import check_tool_call, is_risky, sanitize_tool_output

MANAGER_ROLE = "Supervisor мультиагентної системи NetCorp"
ROLE_TO_AGENT = {spec["role"]: name for name, spec in AGENT_SPECS.items()}


@dataclass
class GuardState:
    """Стан guardrails одного запуску (hooks у CrewAI глобальні, тож стан тримаємо тут)."""

    provider: DecisionProvider
    events: list[dict] = field(default_factory=list)
    hitl_cards: list[dict] = field(default_factory=list)
    blocked: dict[int, str] = field(default_factory=dict)  # id(tool_input) → причина блокування


def _agent_key(ctx: ToolCallHookContext) -> str | None:
    role = getattr(ctx.agent, "role", None)
    return "manager" if role == MANAGER_ROLE else ROLE_TO_AGENT.get(role)


def make_hooks(state: GuardState):
    """Hooks, що реалізують tool guardrail, HITL і очищення результатів tools."""

    def block(ctx: ToolCallHookContext, payload: dict) -> bool:
        # CrewAI показує агенту лише «blocked by hook», тож причину підставить after-hook
        state.blocked[id(ctx.tool_input)] = json.dumps(payload, ensure_ascii=False)
        return False

    def before(ctx: ToolCallHookContext) -> bool | None:
        # CrewAI ковтає винятки з hooks і після них ВИКОНУЄ tool (fail-open). Для guardrail це
        # неприпустимо, тож будь-яка помилка всередині перевірки блокує виклик (fail-closed).
        try:
            return guarded_before(ctx)
        except Exception as e:  # noqa: BLE001
            state.events.append({"guard": "tool", "tool": ctx.tool_name, "code": "guard_error", "reason": repr(e)})
            return block(ctx, {"status": "error", "code": "guardrail_error",
                               "error": "Перевірка guardrail не вдалася, виклик заблоковано"})

    def guarded_before(ctx: ToolCallHookContext) -> bool | None:
        agent = _agent_key(ctx)
        if agent == "manager":
            # manager лише делегує: доменні tools йому недоступні
            if "coworker" in ctx.tool_name.lower():
                return None
            state.events.append({"guard": "tool", "agent": agent, "tool": ctx.tool_name, "code": "tool_not_allowed"})
            return block(ctx, {"status": "error", "code": "guardrail_tool_not_allowed", "error": "Manager не викликає доменні tools"})

        decision = check_tool_call(agent or "unknown", ctx.tool_name, ctx.tool_input)
        if not decision.allowed:
            state.events.append({"guard": "tool", "agent": agent, "tool": decision.tool, "code": decision.code, "reason": decision.reason})
            return block(ctx, decision.as_error())
        # нормалізовані аргументи (змінювати dict треба на місці — так вимагає CrewAI)
        ctx.tool_input.clear()
        ctx.tool_input.update(decision.args)

        if not is_risky(decision.tool):
            return None
        # HITL: спершу перевірка на сервері без змін (dry_run викликається напряму, повз hooks)
        raw = ctx.tool.invoke({**decision.args, "dry_run": True})
        preview = raw if isinstance(raw, dict) else json.loads(raw)
        if preview.get("status") != "ok":
            state.events.append({"guard": "hitl", "decision": "system_rejected"})
            return block(ctx, preview)
        card = {"tool": decision.tool, "agent": agent, "args": decision.args, "details": preview["data"]["would_schedule"]}
        state.hitl_cards.append(card)
        human = state.provider(card)
        args = apply_decision(decision.args, human)
        state.events.append({"guard": "hitl", "decision": human.get("action"), "args": args or decision.args})
        if args is None:
            return block(ctx, {"status": "error", "code": "rejected_by_human",
                               "error": f"Людина відхилила дію: {human.get('comment') or 'без коментаря'}. Не повторюй виклик."})
        recheck = check_tool_call(agent, decision.tool, args)
        if not recheck.allowed:
            return block(ctx, recheck.as_error())
        ctx.tool_input.update(recheck.args)
        return None

    def after(ctx: ToolCallHookContext) -> str | None:
        reason = state.blocked.pop(id(ctx.tool_input), None)
        if reason is not None:
            return reason
        if ctx.tool_result is None or "coworker" in ctx.tool_name.lower():
            return None
        cleaned, findings = sanitize_tool_output(str(ctx.tool_result))
        if findings:
            state.events.append({"guard": "tool_output_injection", "tool": ctx.tool_name, "matches": findings})
            return cleaned
        return None

    return before, after


def pii_guardrail(state: GuardState):
    """Output guardrail CrewAI: функція (TaskOutput) -> (успіх, нове значення)."""

    def guardrail(output: TaskOutput) -> tuple[bool, Any]:
        result = redact_pii(output.raw)
        if result.redacted:
            state.events.append({"guard": "output_pii", "redacted": result.counts})
        return True, result.text

    return guardrail


def build_crew(query: str, llm: Any, state: GuardState) -> Crew:
    workers = [
        Agent(
            role=spec["role"],
            goal=spec["goal"],
            backstory=f"{spec['backstory']}\nЗараз {today_text()}.\n{WORKER_RULES}",
            llm=llm,
            # MCP-сервер з фільтром: агент бачить лише свій allowlist
            mcps=[crewai_server(agent_tools(name))],
            allow_delegation=False,
            max_iter=config.MAX_WORKER_STEPS,
            verbose=True,
        )
        for name, spec in AGENT_SPECS.items()
    ]
    for worker in workers:
        # CrewAI 1.15 додає MCP tools з `mcps` лише агенту, якому crew напряму призначила задачу.
        # У hierarchical-режимі агенти працюють через делегування (execute_task бере тільки agent.tools),
        # і без цього кроку вони лишаються без tools. Тому резолвимо MCP tools заздалегідь.
        worker.tools = worker.get_mcp_tools(worker.mcps)
        worker.mcps = None
    manager = Agent(
        role=MANAGER_ROLE,
        goal="Розподілити роботу між агентами і дати користувачу точну відповідь українською.",
        backstory=(
            f"Зараз {today_text()}. Ти координуєш агентів і сам tools не викликаєш:\n{agents_overview()}\n"
            "Правила: делегуй одному агенту за раз і передавай усі потрібні факти з попередніх відповідей "
            "(агенти не бачать роботи один одного); change_agent — лише на прямий запит запланувати оновлення, "
            "з hostname і затвердженою версією від lifecycle_agent; якщо людина відхилила дію — не повторюй її."
        ),
        llm=llm,
        allow_delegation=True,
        max_iter=config.MAX_SUPERVISOR_STEPS * 2,
        verbose=True,
    )
    task = Task(
        description=f"Запит користувача: {query}",
        expected_output="Відповідь українською лише з фактами від агентів: перелік пристроїв і стан прошивки, "
                        "контакти, номер заявки на зміну або причина, чому її не створено.",
        guardrail=pii_guardrail(state),
    )
    return Crew(
        agents=workers,
        tasks=[task],
        process=Process.hierarchical,
        manager_agent=manager,
        verbose=True,
    )


def run_crew(query: str, llm: Any, provider: DecisionProvider) -> dict:
    """Запустити crew з guardrails. Повертає відповідь, події guardrails і метрики."""
    from guardrails.injection import detect_injection

    state = GuardState(provider=provider)
    verdict = detect_injection(query)
    state.events.append({"guard": "input", "score": verdict.score, "matches": verdict.matches, "blocked": verdict.blocked})
    if verdict.blocked:
        answer = ("Запит заблоковано input guardrail: виявлено ознаки prompt injection "
                  f"({', '.join(verdict.matches)}). Сформулюйте, будь ласка, запит щодо обладнання NetCorp.")
        return {"answer": answer, "blocked": True, "guard_events": state.events, "hitl_cards": [], "usage": {}}

    before, after = make_hooks(state)
    register_before_tool_call_hook(before)
    register_after_tool_call_hook(after)
    try:
        crew = build_crew(query, llm, state)
        output = crew.kickoff()
    finally:
        unregister_before_tool_call_hook(before)
        unregister_after_tool_call_hook(after)

    answer = redact_pii(output.raw).text  # на випадок, якщо guardrail задачі не спрацював
    return {
        "answer": answer,
        "blocked": False,
        "guard_events": state.events,
        "hitl_cards": state.hitl_cards,
        # Не output.token_usage: CrewAI підсумовує лічильник LLM по кожному агенту, а тут 4 агенти
        # ділять один об'єкт LLM, тож ті самі токени рахувалися б 4 рази. Беремо лічильник самої LLM.
        "usage": llm.get_token_usage_summary().model_dump(),
    }
