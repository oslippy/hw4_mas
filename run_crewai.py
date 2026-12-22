"""Запуск тієї самої MAS на CrewAI.

    python run_crewai.py "запит"
    HITL_DECISION=approve python run_crewai.py
"""

import json
import sys
import time

from common import tracing
from common.hitl import DecisionProvider, default_provider
from common.llm import create_crewai_llm
from crew_mas.crew import run_crew
from run_langgraph import DEMO_TASK


def run_query(query: str, provider: DecisionProvider | None = None, llm=None) -> dict:
    tracing.instrument_crewai()
    started = time.perf_counter()
    with tracing.trace_attributes("netcorp-mas-crewai", f"crew-{int(time.time())}", ["crewai", "hw4", "mas"], {"query": query[:150]}):
        result = run_crew(query, llm or create_crewai_llm(), provider or default_provider())
    tracing.flush()
    usage = result.pop("usage")
    return {
        "framework": "crewai",
        "query": query,
        **result,
        "seconds": round(time.perf_counter() - started, 1),
        "llm_calls": usage.get("successful_requests", 0),
        "input_tokens": usage.get("prompt_tokens", 0),
        "output_tokens": usage.get("completion_tokens", 0),
        "total_tokens": usage.get("total_tokens", 0),
    }


def main() -> None:
    query = " ".join(sys.argv[1:]) or DEMO_TASK
    print(f"Запит: {query}\n")
    result = run_query(query)
    print("\n=== Відповідь ===\n" + result["answer"])
    print("\n=== Метрики ===")
    print(json.dumps({k: v for k, v in result.items() if k not in ("answer", "hitl_cards")}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
