"""Підключення до MCP-сервера NetCorp (stdio) для обох реалізацій MAS."""

import os
import sys

import config

# Сервер запускаємо як модуль: `python -m netcorp_mcp.mcp_server`. CrewAI будує префікс назв MCP tools
# з command + args, тож короткий запуск дає назви на кшталт python_m_netcorp_mcp_mcp_server_search_devices
# (повний шлях до скрипта не вліз би в ліміт 64 символи на назву функції).
SERVER_COMMAND = "python"
SERVER_ARGS = ["-m", "netcorp_mcp.mcp_server"]


def server_env() -> dict[str, str]:
    """Змінні середовища для процесу MCP-сервера: python з того ж venv, шляхи до даних, дата демо."""
    path = os.pathsep.join([os.path.dirname(sys.executable), os.environ.get("PATH", "")])
    env = {"PATH": path, "PYTHONPATH": str(config.BASE_DIR), "PYTHONIOENCODING": "utf-8"}
    for key in ("NETCORP_INVENTORY", "NETCORP_CHANGE_REQUESTS", "NETCORP_NOW"):
        if os.getenv(key):
            env[key] = os.environ[key]
    return env


def langchain_connections() -> dict:
    """Конфігурація для langchain-mcp-adapters (MultiServerMCPClient)."""
    return {
        config.MCP_SERVER_NAME: {
            "command": SERVER_COMMAND,
            "args": SERVER_ARGS,
            "transport": "stdio",
            "env": server_env(),
        }
    }


def crewai_server(allowed_tools: list[str] | None = None):
    """Конфігурація для нативної MCP-підтримки CrewAI (Agent(mcps=[...])).

    allowed_tools — статичний фільтр: агент бачить лише дозволені йому tools (перший рівень allowlist).
    """
    from crewai.mcp import MCPServerStdio
    from crewai.mcp.filters import create_static_tool_filter

    return MCPServerStdio(
        command=SERVER_COMMAND,
        args=SERVER_ARGS,
        env=server_env(),
        tool_filter=create_static_tool_filter(allowed_tool_names=allowed_tools) if allowed_tools else None,
        cache_tools_list=True,
    )
