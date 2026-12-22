"""Спільні фікстури: ізольований журнал заявок, фіксована дата, in-memory клієнт MCP-сервера."""

import socket

import pytest
from fastmcp import Client

import config
from netcorp_mcp.mcp_server import mcp

FIXED_NOW = "2026-12-20 12:00"  # неділя; мораторій 22.12–09.01, тож найближче вікно Львова — 2027-01-12 01:00


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Кожен тест — з порожнім журналом заявок у tmp і фіксованою «поточною» датою."""
    monkeypatch.setattr(config, "CHANGE_REQUESTS_PATH", tmp_path / "change_requests.json")
    monkeypatch.setattr(config, "NOW_OVERRIDE", FIXED_NOW)
    yield


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Тести не ходять у мережу: будь-яке з'єднання — помилка."""
    def guard(*args, **kwargs):
        raise RuntimeError("Мережа в тестах заборонена")
    monkeypatch.setattr(socket.socket, "connect", guard)


@pytest.fixture
async def mcp_client():
    """Клієнт FastMCP, підключений до сервера в пам'яті (той самий протокол MCP, без процесу)."""
    async with Client(mcp) as client:
        yield client
