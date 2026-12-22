"""Тести MCP-сервера NetCorp: виклики йдуть через протокол MCP (FastMCP Client in-memory)."""

import json

import pytest

import config


async def call(client, name: str, args: dict) -> dict:
    result = await client.call_tool(name, args, raise_on_error=False)
    return result.structured_content or json.loads(result.content[0].text)


async def test_server_exposes_four_tools_with_annotations(mcp_client):
    tools = {t.name: t for t in await mcp_client.list_tools()}
    assert set(tools) == {"search_devices", "get_device_details", "check_lifecycle", "schedule_firmware_upgrade"}
    # ризиковий tool позначено як деструктивний, решта — лише читання
    assert tools["schedule_firmware_upgrade"].annotations.destructiveHint is True
    assert tools["search_devices"].annotations.readOnlyHint is True
    assert "hostname" in tools["get_device_details"].inputSchema["properties"]


async def test_search_devices_filters_by_site_and_type(mcp_client):
    res = await call(mcp_client, "search_devices", {"site": "LVIV-DC1", "device_type": "switch"})
    assert res["status"] == "ok"
    hosts = {d["hostname"] for d in res["data"]["devices"]}
    assert hosts == {"lviv-core-sw01", "lviv-acc-sw01", "lviv-acc-sw02", "lviv-acc-sw03"}


async def test_search_devices_rejects_unknown_site(mcp_client):
    """Literal у схемі: невідомий майданчик відхиляє сам MCP-сервер."""
    result = await mcp_client.call_tool("search_devices", {"site": "MARS-DC1"}, raise_on_error=False)
    assert result.is_error


async def test_get_device_details_card_and_contact(mcp_client):
    res = await call(mcp_client, "get_device_details", {"hostname": "LVIV-core-sw01"})
    data = res["data"]
    assert data["mgmt_ip"] == "10.20.0.21"
    assert data["next_allowed_window"] == "2027-01-12 01:00"  # після мораторію, вівторок
    assert data["on_call_contact"]["email"].endswith("@netcorp.example")
    assert {n["remote_host"] for n in data["neighbors"]} >= {"lviv-fw01"}


async def test_get_device_details_not_found_suggests_similar(mcp_client):
    res = await call(mcp_client, "get_device_details", {"hostname": "lviv-core-sw1"})
    assert res["status"] == "error" and res["code"] == "not_found"
    assert "lviv-core-sw01" in res["similar_hostnames"]


async def test_get_device_details_validates_hostname(mcp_client):
    res = await call(mcp_client, "get_device_details", {"hostname": "x; rm -rf /"})
    assert res["code"] == "validation_error"


async def test_check_lifecycle_reports_outdated_firmware(mcp_client):
    res = await call(mcp_client, "check_lifecycle", {"hostnames": ["lviv-core-sw01", "lviv-acc-sw02", "nope-sw99"]})
    devices = {d["hostname"]: d for d in res["data"]["devices"]}
    assert devices["lviv-core-sw01"]["firmware"] == {"current": "21.4R3-S5", "recommended": "21.4R3-S8", "status": "outdated"}
    assert devices["lviv-acc-sw02"]["firmware"]["status"] == "up_to_date"
    assert res["data"]["not_found"][0]["hostname"] == "nope-sw99"


UPGRADE = {"hostname": "lviv-core-sw01", "target_version": "21.4R3-S8",
           "window_start": "2027-01-12 01:00", "reason": "Застаріла прошивка, оновлення до затвердженої"}


async def test_schedule_dry_run_does_not_create_request(mcp_client):
    res = await call(mcp_client, "schedule_firmware_upgrade", {**UPGRADE, "dry_run": True})
    assert res["data"]["would_schedule"]["risk"] == "високий"
    assert not config.CHANGE_REQUESTS_PATH.exists() or json.loads(config.CHANGE_REQUESTS_PATH.read_text()) == []


async def test_schedule_creates_request_and_blocks_duplicate(mcp_client):
    res = await call(mcp_client, "schedule_firmware_upgrade", UPGRADE)
    assert res["data"]["change_request"]["id"] == "CHG-2026-0001"
    saved = json.loads(config.CHANGE_REQUESTS_PATH.read_text())
    assert saved[0]["to_version"] == "21.4R3-S8"
    again = await call(mcp_client, "schedule_firmware_upgrade", UPGRADE)
    assert again["code"] == "rejected_by_system" and "CHG-2026-0001" in again["error"]


@pytest.mark.parametrize(
    ("override", "expected"),
    [
        ({"window_start": "2026-12-22 01:00"}, "мораторій"),  # мораторій на зміни
        ({"window_start": "2027-01-13 01:00"}, "не входить у вікно"),  # середа — не вікно Львова
        ({"target_version": "22.1R1"}, "не затверджена"),  # не та версія
        ({"hostname": "lviv-acc-sw03"}, "статус 'planned'"),  # пристрій ще не змонтовано
    ],
)
async def test_schedule_rejects_policy_violations(mcp_client, override, expected):
    res = await call(mcp_client, "schedule_firmware_upgrade", {**UPGRADE, **override})
    assert res["status"] == "error" and expected in res["error"]
