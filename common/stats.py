"""Збір метрик запуску (кількість викликів LLM, токени, час) для порівняння фреймворків."""

import threading
from typing import Any

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, LLMResult


class UsageStats(BaseCallbackHandler):
    """LangChain callback: рахує виклики LLM і токени (usage_metadata) за весь запуск графа."""

    def __init__(self) -> None:
        super().__init__()
        self._lock = threading.Lock()
        self.llm_calls = 0
        self.input_tokens = 0
        self.output_tokens = 0

    def on_llm_end(self, response: LLMResult, **kwargs: Any) -> None:
        usage = None
        try:
            generation = response.generations[0][0]
            if isinstance(generation, ChatGeneration) and isinstance(generation.message, AIMessage):
                usage = generation.message.usage_metadata
        except IndexError:
            pass
        if usage is None and response.llm_output:  # деякі провайдери кладуть usage в llm_output
            raw = response.llm_output.get("token_usage") or {}
            usage = {"input_tokens": raw.get("prompt_tokens", 0), "output_tokens": raw.get("completion_tokens", 0)}
        with self._lock:
            self.llm_calls += 1
            if usage:
                self.input_tokens += usage.get("input_tokens", 0) or 0
                self.output_tokens += usage.get("output_tokens", 0) or 0

    def as_dict(self) -> dict:
        return {
            "llm_calls": self.llm_calls,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.input_tokens + self.output_tokens,
        }
