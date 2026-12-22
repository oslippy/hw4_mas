"""Порівняння LangGraph і CrewAI на одному демонстраційному завданні.

    python compare.py            # обидва фреймворки, HITL = approve за сценарієм
    python compare.py --loc      # лише підрахунок LOC (без API)

Міряємо: LOC реалізації (без спільних MCP / guardrails / common), час, кількість викликів LLM,
токени, які агенти працювали, чи створено заявку після HITL, спрацювання guardrails.
Результати: results/comparison.json і results/comparison.md.
"""

import asyncio
import io
import json
import sys
import tokenize
from pathlib import Path

import config
from common.hitl import scripted_decisions
from netcorp_mcp import inventory as inv
from run_langgraph import DEMO_TASK

IMPLEMENTATION_FILES = {
    "langgraph": ["lg_mas/graph.py", "run_langgraph.py"],
    "crewai": ["crew_mas/crew.py", "run_crewai.py"],
}


def logical_loc(path: Path) -> int:
    """Рядки коду без порожніх, коментарів і docstring-ів."""
    source = path.read_text(encoding="utf-8")
    code_lines: set[int] = set()
    prev_type = tokenize.INDENT
    for tok in tokenize.generate_tokens(io.StringIO(source).readline):
        if tok.type == tokenize.STRING and prev_type in (tokenize.INDENT, tokenize.NEWLINE, tokenize.DEDENT):
            prev_type = tok.type
            continue  # docstring
        if tok.type not in (tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENDMARKER):
            code_lines.update(range(tok.start[0], tok.end[0] + 1))
        if tok.type not in (tokenize.COMMENT, tokenize.NL):
            prev_type = tok.type
    return len(code_lines)


def loc_report() -> dict:
    return {fw: {f: logical_loc(config.BASE_DIR / f) for f in files} for fw, files in IMPLEMENTATION_FILES.items()}


def run_framework(name: str) -> dict:
    inv.reset_change_requests()
    provider = scripted_decisions([{"action": "approve", "comment": "порівняння"}] * 3)
    if name == "langgraph":
        from run_langgraph import run_query
        result = asyncio.run(run_query(DEMO_TASK, provider=provider))
    else:
        from run_crewai import run_query
        result = run_query(DEMO_TASK, provider=provider)
    result["change_requests"] = inv.load_change_requests()
    inv.reset_change_requests()
    return result


def main() -> None:
    loc = loc_report()
    report: dict = {"task": DEMO_TASK, "loc": loc, "runs": {}}
    if "--loc" not in sys.argv:
        for fw in ("langgraph", "crewai"):
            print(f"\n######## {fw} ########")
            report["runs"][fw] = run_framework(fw)

    config.RESULTS_DIR.mkdir(exist_ok=True)
    (config.RESULTS_DIR / "comparison.json").write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str), encoding="utf-8")

    lines = ["| Метрика | LangGraph | CrewAI |", "|---|---|---|",
             f"| LOC реалізації (без спільного коду) | {sum(loc['langgraph'].values())} | {sum(loc['crewai'].values())} |"]
    runs = report["runs"]
    if runs:
        def row(label, fn):
            lines.append(f"| {label} | {fn(runs['langgraph'])} | {fn(runs['crewai'])} |")
        row("Час, с", lambda r: r["seconds"])
        row("Викликів LLM", lambda r: r["llm_calls"])
        row("Токени (вхід / вихід / разом)", lambda r: f"{r['input_tokens']} / {r['output_tokens']} / {r['total_tokens']}")
        row("Карток HITL", lambda r: len(r["hitl_cards"]))
        row("Створено заявок", lambda r: ", ".join(c["id"] for c in r["change_requests"]) or "—")
        row("Спрацювання guardrails", lambda r: ", ".join(sorted({e["guard"] for e in r["guard_events"]})))
    table = "\n".join(lines)
    (config.RESULTS_DIR / "comparison.md").write_text(table + "\n", encoding="utf-8")
    print(table)


if __name__ == "__main__":
    main()
