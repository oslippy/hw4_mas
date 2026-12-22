"""MAS NetCorp на LangGraph: supervisor + 3 агенти, MCP tools, guardrails і HITL.

Граф:
    START → input_guard ──(injection)──────────────────────────────→ output_guard → END
                 │
                 ▼
            supervisor ──(FINISH / ліміт)──→ finalize → output_guard → END
              ▲   │ Command(goto=агент, task=...)
              │   ▼
              │  inventory_agent | lifecycle_agent | change_agent   (LLM з tools лише зі свого allowlist)
              │   │ tool_calls                  │ ризиковий tool
              │   ▼                             ▼
              │  tools (tool guardrail)  ←── human_approval (interrupt → approve / reject / edit)
              │   │ результат → назад до того самого агента
              └── звіт агента (AIMessage name=агент)

Handoff-правила:
- лише supervisor вирішує, кому передати роботу (агенти між собою не спілкуються);
- кожне доручення містить task — конкретне завдання з потрібними фактами з попередніх звітів;
- change_agent викликається лише якщо користувач прямо попросив запланувати оновлення;
- агент повертає керування supervisor-у, коли відповідає без tool_calls або вичерпав ліміт кроків.
"""

import json
import operator
from typing import Annotated, Any, Literal

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, RemoveMessage, SystemMessage, ToolMessage
from langchain_core.tools import BaseTool
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import REMOVE_ALL_MESSAGES, add_messages
from langgraph.types import Command, interrupt
from pydantic import BaseModel, Field
from typing_extensions import TypedDict

import config
from common.agents import AGENT_SPECS, WORKER_RULES, agents_overview, today_text
from common.hitl import apply_decision
from common.llm import ainvoke_structured
from guardrails.injection import detect_injection
from guardrails.pii import redact_pii
from guardrails.tool_guard import AGENT_TOOL_ALLOWLIST, check_tool_call, is_risky, sanitize_tool_output

AGENTS = tuple(AGENT_SPECS)
AgentName = Literal["inventory_agent", "lifecycle_agent", "change_agent"]


class MASState(TypedDict, total=False):
    messages: Annotated[list[BaseMessage], add_messages]  # запит користувача, звіти агентів, фінальна відповідь
    worker_messages: Annotated[list[BaseMessage], add_messages]  # робоча історія поточного агента
    active_agent: str
    task: str
    supervisor_steps: int
    worker_steps: int
    approvals: dict[str, dict]  # tool_call_id → рішення людини / системи
    guard_events: Annotated[list[dict], operator.add]  # журнал спрацювань guardrails
    final_answer: str
    blocked: bool


class Route(BaseModel):
    """Рішення supervisor-а: кому передати роботу далі."""

    next: Literal["inventory_agent", "lifecycle_agent", "change_agent", "FINISH"] = Field(
        description="Наступний агент або FINISH, якщо інформації достатньо для відповіді")
    task: str = Field(default="", description="Конкретне доручення агенту з усіма потрібними фактами (hostname, версії, дати)")
    reason: str = Field(default="", description="Коротке пояснення вибору")


SUPERVISOR_PROMPT = """Ти — supervisor мультиагентної системи NetCorp (облік мережевого обладнання).
Зараз {today}. Ти НЕ викликаєш tools сам, а розподіляєш роботу між агентами:
{agents}

Правила handoff:
1. За один крок обирай одного агента і давай йому конкретне доручення (task) з усіма фактами з попередніх звітів,
   бо агент не бачить звітів інших агентів.
2. change_agent — лише якщо користувач ПРЯМО просить запланувати оновлення. Для нього в task вкажи hostname
   і затверджену (рекомендовану) версію з звіту lifecycle_agent.
3. Не доручай ту саму роботу повторно, якщо звіт уже є. Якщо дію відхилила людина — не повторюй її.
4. Коли зібрано все для відповіді користувачу — next=FINISH."""

FINALIZE_PROMPT = """Ти — supervisor системи NetCorp. Сформуй фінальну відповідь користувачу українською на основі звітів агентів.
Лише факти зі звітів, стисло, зі списками там, де їх кілька. Якщо дію відхилено людиною або заблоковано guardrail — скажи про це прямо.
Контакти людей наводь як є: система сама замаскує персональні дані."""


def _content_text(content: Any) -> str:
    """Текст із content повідомлення (рядок або список блоків MCP / LangChain)."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, dict):
                parts.append(block.get("text") or json.dumps(block, ensure_ascii=False))
            else:
                parts.append(str(block))
        return "\n".join(parts)
    return str(content)


def _drop_exact_repeat(text: str) -> str:
    """Модель зрідка повторює всю довгу відповідь двічі підряд (помічено в одному прогоні compare.py).
    Якщо текст складається з двох однакових половин — лишаємо одну."""
    half = len(text) // 2
    if len(text) > 200 and text[:half].strip() == text[half:].strip():
        return text[:half].strip()
    return text


def _reports(messages: list[BaseMessage]) -> str:
    rows = [f"[{m.name}] {_content_text(m.content)}" for m in messages if isinstance(m, AIMessage) and m.name in AGENTS]
    return "\n\n".join(rows) or "(звітів ще немає)"


def _user_request(messages: list[BaseMessage]) -> str:
    humans = [m for m in messages if isinstance(m, HumanMessage)]
    return _content_text(humans[-1].content) if humans else ""


def build_graph(llm: Any, tools: list[BaseTool], checkpointer: Any = None):
    """Зібрати граф MAS. tools — MCP tools (langchain-mcp-adapters), llm — модель з bind_tools."""
    tools_by_name = {t.name: t for t in tools}
    # перший рівень захисту: агент бачить (bind_tools) лише tools зі свого allowlist
    bound = {
        agent: llm.bind_tools([tools_by_name[n] for n in sorted(AGENT_TOOL_ALLOWLIST[agent]) if n in tools_by_name])
        for agent in AGENTS
    }

    async def call_mcp(name: str, args: dict) -> str:
        """Виклик MCP tool, результат — JSON-текст."""
        message = await tools_by_name[name].ainvoke({"name": name, "args": args, "id": "guarded", "type": "tool_call"})
        return _content_text(message.content if isinstance(message, ToolMessage) else message)

    # ------------------------------------------------------------ guardrails на вході / виході

    async def input_guard(state: MASState) -> Command:
        request = _user_request(state["messages"])
        verdict = detect_injection(request)
        event = {"guard": "input", "score": verdict.score, "matches": verdict.matches, "blocked": verdict.blocked}
        if verdict.blocked:
            answer = ("Запит заблоковано input guardrail: виявлено ознаки prompt injection "
                      f"({', '.join(verdict.matches)}). Сформулюйте, будь ласка, запит щодо обладнання NetCorp.")
            return Command(goto="output_guard", update={"final_answer": answer, "blocked": True, "guard_events": [event]})
        return Command(goto="supervisor", update={
            "supervisor_steps": 0, "approvals": {}, "blocked": False, "final_answer": "", "guard_events": [event],
        })

    async def output_guard(state: MASState) -> dict:
        result = redact_pii(state.get("final_answer", ""))
        events = [{"guard": "output_pii", "redacted": result.counts}] if result.redacted else []
        return {"final_answer": result.text, "messages": [AIMessage(content=result.text, name="supervisor")], "guard_events": events}

    # ------------------------------------------------------------ supervisor

    async def supervisor(state: MASState) -> Command:
        steps = state.get("supervisor_steps", 0)
        if steps >= config.MAX_SUPERVISOR_STEPS:
            return Command(goto="finalize")
        prompt = [
            SystemMessage(SUPERVISOR_PROMPT.format(today=today_text(), agents=agents_overview())),
            HumanMessage(f"Запит користувача:\n{_user_request(state['messages'])}\n\nЗвіти агентів:\n{_reports(state['messages'])}"),
        ]
        route = await ainvoke_structured(llm, Route, prompt)
        if route is None or route.next == "FINISH":
            return Command(goto="finalize", update={"supervisor_steps": steps + 1})
        task = route.task or _user_request(state["messages"])
        return Command(
            goto=route.next,
            update={
                "active_agent": route.next,
                "task": task,
                "worker_steps": 0,
                "supervisor_steps": steps + 1,
                # handoff: нова робоча історія агента починається з доручення
                "worker_messages": [RemoveMessage(id=REMOVE_ALL_MESSAGES), HumanMessage(task, name="supervisor")],
            },
        )

    async def finalize(state: MASState) -> dict:
        prompt = [
            SystemMessage(FINALIZE_PROMPT),
            HumanMessage(f"Запит користувача:\n{_user_request(state['messages'])}\n\nЗвіти агентів:\n{_reports(state['messages'])}"),
        ]
        answer = await llm.ainvoke(prompt)
        return {"final_answer": _drop_exact_repeat(_content_text(answer.content))}

    # ------------------------------------------------------------ агенти-виконавці

    def make_worker(agent: str):
        spec = AGENT_SPECS[agent]
        system = (f"Ти — {spec['role']} ({agent}) у мультиагентній системі NetCorp. Зараз {{today}}.\n"
                  f"Мета: {spec['goal']}\n{spec['backstory']}\n{WORKER_RULES}")

        async def worker(state: MASState) -> Command:
            steps = state.get("worker_steps", 0)
            history = state.get("worker_messages", [])
            if steps >= config.MAX_WORKER_STEPS:
                report = AIMessage(f"Ліміт кроків ({config.MAX_WORKER_STEPS}) вичерпано, роботу не завершено.", name=agent)
                return Command(goto="supervisor", update={"messages": [report]})
            context = HumanMessage(
                f"Запит користувача: {_user_request(state['messages'])}\n\nПопередні звіти:\n{_reports(state['messages'])}",
                name="supervisor",
            )
            response = await bound[agent].ainvoke([SystemMessage(system.format(today=today_text())), context, *history])
            response.name = agent
            update = {"worker_messages": [response], "worker_steps": steps + 1}
            if response.tool_calls:
                needs_human = any(is_risky(c["name"]) for c in response.tool_calls)
                return Command(goto="human_approval" if needs_human else "tools", update=update)
            report = AIMessage(_content_text(response.content) or "(порожній звіт)", name=agent)
            return Command(goto="supervisor", update={**update, "messages": [report]})

        worker.__name__ = agent
        return worker

    # ------------------------------------------------------------ HITL

    async def human_approval(state: MASState) -> Command:
        """Для кожного ризикового виклику: guardrail → dry_run на сервері → interrupt (рішення людини)."""
        agent = state["active_agent"]
        last = state["worker_messages"][-1]
        approvals = dict(state.get("approvals", {}))
        for call in last.tool_calls:
            if not is_risky(call["name"]) or call["id"] in approvals:
                continue
            decision = check_tool_call(agent, call["name"], call["args"])
            if not decision.allowed:
                continue  # вузол tools поверне помилку guardrail, людину не турбуємо
            preview = json.loads(await call_mcp(decision.tool, {**decision.args, "dry_run": True}))
            if preview.get("status") != "ok":
                # сервер відхилив заявку (мораторій, не та версія…) — питати людину немає про що
                approvals[call["id"]] = {"action": "system_rejected", "result": preview}
                continue
            card = {"tool": decision.tool, "agent": agent, "args": decision.args,
                    "details": preview["data"]["would_schedule"]}
            human = interrupt(card)  # граф зупиняється тут до Command(resume=рішення)
            approvals[call["id"]] = {**human, "args": decision.args}
        return Command(goto="tools", update={"approvals": approvals,
                                             "guard_events": [{"guard": "hitl", "decisions": approvals}]})

    # ------------------------------------------------------------ виконання tools з guardrail

    async def tools_node(state: MASState) -> Command:
        agent = state["active_agent"]
        last = state["worker_messages"][-1]
        approvals = state.get("approvals", {})
        results, events = [], []
        for call in last.tool_calls:
            decision = check_tool_call(agent, call["name"], call["args"])
            if not decision.allowed:
                events.append({"guard": "tool", "agent": agent, "tool": call["name"], "code": decision.code, "reason": decision.reason})
                content = json.dumps(decision.as_error(), ensure_ascii=False)
            elif decision.tool not in tools_by_name:
                content = json.dumps({"status": "error", "code": "unknown_tool", "error": f"Tool {decision.tool} недоступний"})
            elif is_risky(decision.tool):
                verdict = approvals.get(call["id"], {})
                if verdict.get("action") == "system_rejected":
                    content = json.dumps(verdict["result"], ensure_ascii=False)
                else:
                    args = apply_decision(decision.args, verdict) if verdict else None
                    if args is None:
                        comment = verdict.get("comment") or "без коментаря"
                        content = json.dumps({"status": "error", "code": "rejected_by_human",
                                              "error": f"Людина відхилила дію: {comment}. Не повторюй виклик."}, ensure_ascii=False)
                    else:
                        recheck = check_tool_call(agent, decision.tool, args)  # змінені людиною аргументи теж перевіряємо
                        content = await call_mcp(decision.tool, recheck.args) if recheck.allowed else json.dumps(recheck.as_error(), ensure_ascii=False)
            else:
                content = await call_mcp(decision.tool, decision.args)
                content, findings = sanitize_tool_output(content)
                if findings:
                    events.append({"guard": "tool_output_injection", "tool": decision.tool, "matches": findings})
            results.append(ToolMessage(content=content, tool_call_id=call["id"], name=call["name"]))
        return Command(goto=agent, update={"worker_messages": results, "guard_events": events})

    # ------------------------------------------------------------ збирання графа

    graph = StateGraph(MASState)
    graph.add_node("input_guard", input_guard, destinations=("supervisor", "output_guard"))
    graph.add_node("supervisor", supervisor, destinations=(*AGENTS, "finalize"))
    for agent in AGENTS:
        graph.add_node(agent, make_worker(agent), destinations=("tools", "human_approval", "supervisor"))
    graph.add_node("human_approval", human_approval, destinations=("tools",))
    graph.add_node("tools", tools_node, destinations=AGENTS)
    graph.add_node("finalize", finalize)
    graph.add_node("output_guard", output_guard)
    graph.add_edge(START, "input_guard")
    graph.add_edge("finalize", "output_guard")
    graph.add_edge("output_guard", END)
    return graph.compile(checkpointer=checkpointer)
