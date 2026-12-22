"""Tracing у Langfuse для обох реалізацій.

LangGraph: CallbackHandler з langfuse.langchain — кожен вузол графа, виклик LLM і tool стає span.
CrewAI:    OpenInference CrewAIInstrumentor → OpenTelemetry → Langfuse (SDK Langfuse реєструє
           свій span processor у глобальному TracerProvider, тож спани CrewAI потрапляють туди ж).
Якщо ключі Langfuse не задано, tracing вимикається і все працює без нього.
"""

from contextlib import contextmanager, nullcontext
from typing import Any

import config

_crewai_instrumented = False


def langfuse_client() -> Any | None:
    if not config.LANGFUSE_ENABLED:
        return None
    from langfuse import get_client

    return get_client()


def langgraph_callbacks() -> list:
    """Callback-и для config={"callbacks": ...} графа LangGraph."""
    if not config.LANGFUSE_ENABLED:
        return []
    from langfuse.langchain import CallbackHandler

    langfuse_client()  # ініціалізація клієнта з ключів у середовищі
    return [CallbackHandler()]


def instrument_crewai() -> None:
    """Увімкнути OpenTelemetry-інструментацію CrewAI (один раз на процес)."""
    global _crewai_instrumented
    if not config.LANGFUSE_ENABLED or _crewai_instrumented:
        return
    langfuse_client()
    from openinference.instrumentation.crewai import CrewAIInstrumentor

    CrewAIInstrumentor().instrument(skip_dep_check=True, use_event_listener=True)
    _crewai_instrumented = True


@contextmanager
def trace_attributes(trace_name: str, session_id: str, tags: list[str], metadata: dict | None = None):
    """Назва trace, сесія й теги в Langfuse (propagate_attributes); без Langfuse — нічого не робить."""
    if not config.LANGFUSE_ENABLED:
        with nullcontext():
            yield
        return
    from langfuse import propagate_attributes

    with propagate_attributes(trace_name=trace_name, session_id=session_id, tags=tags, metadata=metadata or {}):
        yield


def flush() -> None:
    client = langfuse_client()
    if client is not None:
        client.flush()


def trace_url() -> str | None:
    """Посилання на останній trace (якщо SDK його знає)."""
    client = langfuse_client()
    if client is None:
        return None
    try:
        trace_id = client.get_current_trace_id()
        return client.get_trace_url(trace_id=trace_id) if trace_id else None
    except Exception:
        return None
