"""Запуск MAS на LangGraph.

    python run_langgraph.py "запит"                      # HITL питає в консолі
    HITL_DECISION=approve python run_langgraph.py "..."  # неінтерактивно (approve / reject)
    python run_langgraph.py                              # демонстраційне завдання

MCP-сервер стартує як дочірній процес (stdio) і живе протягом усього запуску (одна сесія).
"""

import asyncio
import json
import sys
import time
import uuid
from typing import Any

from langchain_core.messages import HumanMessage
from langchain_mcp_adapters.client import MultiServerMCPClient
from langchain_mcp_adapters.tools import load_mcp_tools
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

import config
from common import tracing
from common.hitl import DecisionProvider, default_provider
from common.llm import create_langchain_llm
from common.mcp_client import langchain_connections
from common.stats import UsageStats
from lg_mas.graph import build_graph

DEMO_TASK = (
    "Перевір життєвий цикл усіх комутаторів ЦОД Львів, скажи, хто черговий інженер майданчика і як з ним зв'язатися, "
    "і заплануй оновлення прошивки lviv-core-sw01 до рекомендованої версії на найближче дозволене вікно."
)


async def run_query(query: str, provider: DecisionProvider | None = None, llm: Any = None,
                    tools: list | None = None, thread_id: str | None = None) -> dict:
    """Виконати один запит. Якщо tools не передано — підключаємось до MCP-сервера по stdio."""
    provider = provider or default_provider()
    if tools is None:
        client = MultiServerMCPClient(langchain_connections())
        async with client.session(config.MCP_SERVER_NAME) as session:
            mcp_tools = await load_mcp_tools(session)
            return await run_query(query, provider, llm, mcp_tools, thread_id)

    graph = build_graph(llm or create_langchain_llm(), tools, checkpointer=InMemorySaver())
    stats = UsageStats()
    thread_id = thread_id or f"lg-{uuid.uuid4().hex[:8]}"
    run_config = {
        "configurable": {"thread_id": thread_id},
        "callbacks": [stats, *tracing.langgraph_callbacks()],
        "recursion_limit": config.GRAPH_RECURSION_LIMIT,
        "run_name": "netcorp-mas-langgraph",
    }

    started = time.perf_counter()
    hitl_cards = []
    with tracing.trace_attributes("netcorp-mas-langgraph", thread_id, ["langgraph", "hw4", "mas"], {"query": query[:150]}):
        result = await graph.ainvoke({"messages": [HumanMessage(query)]}, run_config)
        # HITL: поки граф зупинений на interrupt — показуємо картку людині і продовжуємо з її рішенням
        while result.get("__interrupt__"):
            card = result["__interrupt__"][0].value
            hitl_cards.append(card)
            decision = provider(card)
            result = await graph.ainvoke(Command(resume=decision), run_config)
    tracing.flush()

    return {
        "framework": "langgraph",
        "thread_id": thread_id,
        "query": query,
        "answer": result.get("final_answer", ""),
        "blocked": result.get("blocked", False),
        "guard_events": result.get("guard_events", []),
        "hitl_cards": hitl_cards,
        "agents_called": [m.name for m in result["messages"] if getattr(m, "name", None) not in (None, "supervisor")],
        "seconds": round(time.perf_counter() - started, 1),
        **stats.as_dict(),
    }


def main() -> None:
    query = " ".join(sys.argv[1:]) or DEMO_TASK
    print(f"Запит: {query}\n")
    result = asyncio.run(run_query(query))
    print("\n=== Відповідь ===\n" + result["answer"])
    print("\n=== Метрики ===")
    print(json.dumps({k: v for k, v in result.items() if k not in ("answer", "hitl_cards")}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
