"""Створення LLM для обох фреймворків. Обидва ходять в одну модель NVIDIA AI Endpoints,
щоб порівняння LangGraph і CrewAI було чесним."""

import asyncio
import os
from typing import Any

from pydantic import BaseModel

import config


def create_langchain_llm() -> Any:
    """ChatNVIDIA для LangGraph-реалізації (як у ДЗ2–ДЗ3)."""
    from langchain_nvidia_ai_endpoints import ChatNVIDIA

    return ChatNVIDIA(
        model=config.LLM_MODEL,
        temperature=config.LLM_TEMPERATURE,
        seed=config.LLM_SEED,
        max_tokens=config.LLM_MAX_TOKENS,
    )


def create_crewai_llm() -> Any:
    """LLM для CrewAI. NVIDIA AI Endpoints — OpenAI-сумісний API, тож використовуємо
    нативний OpenAI-провайдер CrewAI з власним base_url (custom_openai=True)."""
    from crewai import LLM

    return LLM(
        model=config.LLM_MODEL,
        base_url=config.NVIDIA_BASE_URL,
        api_key=os.environ["NVIDIA_API_KEY"],
        custom_openai=True,
        temperature=config.LLM_TEMPERATURE,
        seed=config.LLM_SEED,
        max_tokens=config.LLM_MAX_TOKENS,
        # CrewAI не знає вікно контексту цієї моделі й за замовчуванням бере 8192 токени,
        # чого з max_tokens=8192 не вистачає навіть на промпт делегування
        context_window_size=config.LLM_CONTEXT_WINDOW,
    )


async def ainvoke_structured(llm: Any, schema: type[BaseModel], messages: list, config_: dict | None = None) -> BaseModel | None:
    """Structured output з повторними спробами: ChatNVIDIA інколи повертає None, якщо відповідь не розібралась."""
    runnable = llm.with_structured_output(schema)
    for attempt in range(1, config.LLM_ATTEMPTS + 1):
        try:
            result = await runnable.ainvoke(messages, config=config_)
        except Exception:
            if attempt == config.LLM_ATTEMPTS:
                raise
            await asyncio.sleep(2 * attempt)
            continue
        if result is not None:
            return result
    return None
