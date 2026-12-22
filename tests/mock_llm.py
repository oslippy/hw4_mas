"""Мок-LLM для тестів графа без звернення до API (адаптовано з ДЗ3).

MockChatModel — справжній BaseChatModel: працюють ainvoke / bind_tools / with_structured_output.
responses — відповіді агентів по черзі; structured — черги structured output за назвою схеми (Route).
"""

import uuid
from typing import Any

from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.runnables import RunnableLambda


def tool_call(name: str, args: dict[str, Any]) -> AIMessage:
    """AIMessage з одним викликом tool."""
    return AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": "x", "type": "tool_call"}])


class MockChatModel(BaseChatModel):
    responses: list[AIMessage] = []
    structured: dict[str, list] = {}
    calls: int = 0
    inputs: list[list[BaseMessage]] = []

    def _generate(self, messages: list[BaseMessage], stop: list[str] | None = None,
                  run_manager: CallbackManagerForLLMRun | None = None, **kwargs: Any) -> ChatResult:
        self.inputs.append(list(messages))
        if self.calls >= len(self.responses):
            raise RuntimeError(f"MockChatModel: закінчилися відповіді (виклик №{self.calls + 1})")
        message = self.responses[self.calls].model_copy(deep=True)
        self.calls += 1
        for call in message.tool_calls:
            call["id"] = f"call_{uuid.uuid4().hex[:8]}"
        return ChatResult(generations=[ChatGeneration(message=message)])

    def bind_tools(self, tools: Any, **kwargs: Any) -> "MockChatModel":
        return self

    def with_structured_output(self, schema: Any, **kwargs: Any) -> RunnableLambda:
        queue = self.structured.setdefault(schema.__name__, [])

        def answer(_messages: Any) -> Any:
            if not queue:
                raise RuntimeError(f"MockChatModel: закінчилися відповіді {schema.__name__}")
            return queue.pop(0)

        return RunnableLambda(answer)

    @property
    def _llm_type(self) -> str:
        return "mock"
