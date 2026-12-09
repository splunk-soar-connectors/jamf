# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `shut down device` action (#48).

shut down device is a sibling of restart device (#47): the same Device Management Actions
path (send_device_action), just the "shutdown" action. This file covers the shut-down
handler + the manifest-contract drift guard. Commands are QUEUED, so the result reports
the queued UUID(s), never "shut down" (and mobile must be supervised or the device rejects
it). Uses the phantom/requests stubs from conftest.py.
"""

import json
import os
from pathlib import Path

import phantom.app as phantom
import pytest

import jamf_consts as consts
from jamf_client import JamfClient
from jamf_connector import JamfConnector


MANIFEST = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "jamf.json")


def _manifest_data_leaves(identifier):
    actions = json.loads(Path(MANIFEST).read_text())["actions"]
    action = next(a for a in actions if a["identifier"] == identifier)
    prefix = "action_result.data.*."
    return {o["data_path"][len(prefix) :] for o in action["output"] if o["data_path"].startswith(prefix)}


COMPUTER_DETAIL = consts.JAMF_COMPUTER_INVENTORY_DETAIL_ENDPOINT.format(id="234")
MOBILE_BASIC = consts.JAMF_MOBILE_DEVICE_ENDPOINT.format(id="77")
COMMANDS = consts.JAMF_MDM_COMMANDS_ENDPOINT

# get_device -> _normalize_device pulls managementId from general (computer) / top level (mobile).
COMPUTER_REC = {"id": "234", "general": {"name": "Mac", "managementId": "MID-C"}}
MOBILE_REC = {"id": "77", "name": "iPad", "managementId": "MID-M"}


def _client():
    config = {
        consts.JAMF_CONFIG_REGION: "eu",
        consts.JAMF_CONFIG_TENANT_ID: "e77c1408-10c8-4007-b177-abc9157fbcaa",
        consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
        consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
    }
    return JamfClient(connector=object(), config=config)


def _client_routing(responses, errors=None, capture=None):
    """JamfClient whose make_request is faked per endpoint (status, body)."""
    client = _client()

    def fake_make_request(endpoint, action_result, method="get", **kwargs):
        if capture is not None:
            capture[endpoint] = {"method": method, "json": kwargs.get("json"), "params": kwargs.get("params")}
        if endpoint not in responses:
            raise AssertionError(f"unexpected endpoint {endpoint!r}")
        status, body = responses[endpoint]
        if status == phantom.APP_ERROR:
            action_result.set_status(phantom.APP_ERROR, (errors or {}).get(endpoint, "query failed"))
        return status, body

    client.make_request = fake_make_request
    return client


def _connector(responses, errors=None, capture=None):
    conn = JamfConnector()
    conn._client = _client_routing(responses, errors=errors, capture=capture)
    captured = {}
    base_add = conn.add_action_result

    def _capture(ar):
        captured["ar"] = ar
        return base_add(ar)

    conn.add_action_result = _capture
    conn._captured = captured
    return conn


# ============================ handler ============================

# restart / shut down are re-routed to the Device Management Actions API: Jamf Pro id ->
# serial (get_device) -> Device Inventory API (exactly one match) -> POST the action.
SERIAL_C, SERIAL_M = "C02TEST1", "DMPTEST2"
UUID_C = "616e6479-6973-6173-7461-6c6c696f6e21"
UUID_M = "11111111-2222-4333-8444-555555555555"
COMPUTER_DA = {"id": "234", "general": {"name": "Mac", "managementId": "MID-C"}, "hardware": {"serialNumber": SERIAL_C}}
MOBILE_DA = {"id": "77", "name": "iPad", "managementId": "MID-M", "serialNumber": SERIAL_M}
PLATFORM = consts.JAMF_PLATFORM_DEVICES_ENDPOINT
ACTION_C = consts.JAMF_DEVICE_ACTION_ENDPOINT.format(uuid=UUID_C, action="shutdown")
ACTION_M = consts.JAMF_DEVICE_ACTION_ENDPOINT.format(uuid=UUID_M, action="shutdown")


def _one(uuid, serial):
    return {"totalCount": 1, "results": [{"id": uuid, "serialNumber": serial}]}


def _computer_routes(action_body, lookup=None):
    return {
        COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_DA),
        PLATFORM: (phantom.APP_SUCCESS, lookup if lookup is not None else _one(UUID_C, SERIAL_C)),
        ACTION_C: (phantom.APP_SUCCESS, action_body),
    }


def test_handle_shut_down_happy_path():
    capture = {}
    conn = _connector(_computer_routes([{"deviceId": UUID_C, "commandId": "0d1e2f30-4152-4637-8899-aabbccddee01"}]), capture=capture)
    ret = conn._handle_shut_down_device({"device_id": "234", "device_type": "computer"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    assert ar.get_data() == [
        {
            "command_uuid": "0d1e2f30-4152-4637-8899-aabbccddee01",
            "command_type": "SHUT_DOWN_DEVICE",
            "management_id": "MID-C",
            "platform_device_id": UUID_C,
            "device_id": "234",
            "device_type": "computer",
        }
    ]
    assert ar.get_summary()["total"] == 1
    assert ar.get_message() == consts.JAMF_SUCC_SHUT_DOWN.format(id="234", device_type="computer", uuids="0d1e2f30-4152-4637-8899-aabbccddee01")
    # The lookup is by the device's own serial, asks for 2 (to detect duplicates), and the
    # action is a bodyless POST, not on /pro/v2/mdm/commands.
    assert capture[PLATFORM]["params"] == {"filter": f'serialNumber=="{SERIAL_C}"', "page-size": 2}
    assert capture[ACTION_C]["method"] == "post" and capture[ACTION_C]["json"] is None
    assert consts.JAMF_MDM_COMMANDS_ENDPOINT not in capture


def test_handle_shut_down_mobile_resolves_via_mobile_record():
    conn = _connector(
        {
            MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_DA),
            PLATFORM: (phantom.APP_SUCCESS, _one(UUID_M, SERIAL_M)),
            ACTION_M: (phantom.APP_SUCCESS, [{"deviceId": UUID_M, "commandId": "0d1e2f30-4152-4637-8899-aabbccddee09"}]),
        }
    )
    ret = conn._handle_shut_down_device({"device_id": "77", "device_type": "mobile"})
    row = conn._captured["ar"].get_data()[0]
    assert ret == phantom.APP_SUCCESS
    assert (row["device_type"], row["command_uuid"], row["platform_device_id"]) == ("mobile", "0d1e2f30-4152-4637-8899-aabbccddee09", UUID_M)


def test_handle_shut_down_default_device_type_is_computer():
    conn = _connector(_computer_routes([{"deviceId": UUID_C, "commandId": "0d1e2f30-4152-4637-8899-aabbccddee01"}]))
    assert conn._handle_shut_down_device({"device_id": "234"}) == phantom.APP_SUCCESS
    assert conn._captured["ar"].get_data()[0]["device_type"] == "computer"


@pytest.mark.parametrize(
    "body",
    [
        [],  # 201 with nothing queued
        [{"deviceId": UUID_C}],  # no command id
        [{"commandId": "0d1e2f30-4152-4637-8899-aabbccddee01"}],  # no deviceId (must not default to a match)
        [{"deviceId": UUID_C, "commandId": 12345}],  # command id isn't a UUID string
        [{"deviceId": UUID_C, "commandId": "0d1e2f30-4152-4637-8899-aabbccddee01"}, {"error": "UNSUPPORTED_OS"}],
    ],
)
def test_handle_shut_down_needs_every_item_to_prove_a_command_for_this_device(body):
    conn = _connector(_computer_routes(body))
    assert phantom.is_fail(conn._handle_shut_down_device({"device_id": "234", "device_type": "computer"}))
    assert "can't be confirmed as queued" in conn._captured["ar"].get_message()
    assert conn._captured["ar"].get_data() == []


def test_handle_shut_down_multiple_command_ids_one_row_each():
    body = [
        {"deviceId": UUID_C, "commandId": "0d1e2f30-4152-4637-8899-aabbccddee0a"},
        {"deviceId": UUID_C, "commandId": "0d1e2f30-4152-4637-8899-aabbccddee0b"},
    ]
    conn = _connector(_computer_routes(body))
    conn._handle_shut_down_device({"device_id": "234", "device_type": "computer"})
    ar = conn._captured["ar"]
    assert [r["command_uuid"] for r in ar.get_data()] == ["0d1e2f30-4152-4637-8899-aabbccddee0a", "0d1e2f30-4152-4637-8899-aabbccddee0b"]
    assert ar.get_summary()["command_uuids"] == "0d1e2f30-4152-4637-8899-aabbccddee0a, 0d1e2f30-4152-4637-8899-aabbccddee0b"


def test_handle_shut_down_missing_device_id():
    conn = _connector({})
    assert phantom.is_fail(conn._handle_shut_down_device({"device_id": "  "}))
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_DEVICE_ID


def test_handle_shut_down_surfaces_permission_failure_with_context():
    routes = _computer_routes(None)
    routes[ACTION_C] = (phantom.APP_ERROR, None)
    conn = _connector(routes, errors={ACTION_C: "Jamf Pro API error: HTTP 403 - BAD_PERMISSIONS"})
    ret = conn._handle_shut_down_device({"device_id": "234", "device_type": "computer"})
    msg = conn._captured["ar"].get_message()
    assert phantom.is_fail(ret)
    assert "HTTP 403" in msg and "device-actions:execute" in msg


@pytest.mark.parametrize(
    "lookup",
    [
        {"totalCount": 0, "results": []},  # serial unknown to the platform
        {"totalCount": 2, "results": [{"id": UUID_C, "serialNumber": SERIAL_C}, {"id": UUID_M, "serialNumber": SERIAL_C}]},
        {"totalCount": 3, "results": [{"id": UUID_C, "serialNumber": SERIAL_C}]},  # more beyond this page
    ],
)
def test_handle_shut_down_fails_closed_unless_exactly_one_platform_device(lookup):
    routes = _computer_routes(None, lookup=lookup)
    del routes[ACTION_C]  # an action POST would raise "unexpected endpoint"
    conn = _connector(routes)
    assert phantom.is_fail(conn._handle_shut_down_device({"device_id": "234", "device_type": "computer"}))
    msg = conn._captured["ar"].get_message()
    assert "expected exactly one Platform device" in msg and "No command was sent" in msg


@pytest.mark.parametrize(
    "lookup",
    [
        None,
        "not json",
        {"results": "nope"},
        {"totalCount": 1, "results": [{"id": "../../x", "serialNumber": SERIAL_C}]},  # id goes into a path
        {"totalCount": 1, "results": [{"id": UUID_C, "serialNumber": "OTHER"}]},  # the platform ignored the serial filter
        {"totalCount": 1, "results": ["bare-string"]},
    ],
)
def test_handle_shut_down_fails_closed_on_an_unusable_lookup(lookup):
    routes = _computer_routes(None)
    routes[PLATFORM] = (phantom.APP_SUCCESS, lookup)
    del routes[ACTION_C]
    conn = _connector(routes)
    assert phantom.is_fail(conn._handle_shut_down_device({"device_id": "234", "device_type": "computer"}))
    assert "No command was sent" in conn._captured["ar"].get_message()


@pytest.mark.parametrize("serial", [None, "", "C02 TEST", 'C02"x', "C02*"])
def test_handle_shut_down_refuses_an_unusable_serial_before_the_lookup(serial):
    rec = {"id": "234", "general": {"managementId": "MID-C"}, "hardware": {"serialNumber": serial}}
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_SUCCESS, rec)})
    assert phantom.is_fail(conn._handle_shut_down_device({"device_id": "234", "device_type": "computer"}))
    assert "no usable serial number" in conn._captured["ar"].get_message()


@pytest.mark.parametrize(
    "body",
    [
        None,
        {"commandId": "0d1e2f30-4152-4637-8899-aabbccddee01"},
        [{"deviceId": UUID_M, "commandId": "0d1e2f30-4152-4637-8899-aabbccddee01"}],
        ["0d1e2f30-4152-4637-8899-aabbccddee01"],
    ],
)
def test_handle_shut_down_does_not_over_claim_on_an_unexpected_action_response(body):
    # Not an array, a command for another device, or bare strings: can't confirm it's queued.
    conn = _connector(_computer_routes(body))
    assert phantom.is_fail(conn._handle_shut_down_device({"device_id": "234", "device_type": "computer"}))
    assert "can't be confirmed as queued" in conn._captured["ar"].get_message()


def test_handle_shut_down_device_id_match_ignores_uuid_case():
    conn = _connector(_computer_routes([{"deviceId": UUID_C.upper(), "commandId": "0d1e2f30-4152-4637-8899-aabbccddee01"}]))
    assert conn._handle_shut_down_device({"device_id": "234", "device_type": "computer"}) == phantom.APP_SUCCESS


def test_handle_shut_down_invalid_device_type_makes_no_call():
    conn = _connector({})
    assert phantom.is_fail(conn._handle_shut_down_device({"device_id": "234", "device_type": "tv"}))


@pytest.mark.parametrize(
    "lookup",
    [
        {"totalCount": 1, "results": []},  # count and page disagree
        {"totalCount": 1, "results": [{"id": UUID_C, "serialNumber": SERIAL_C}, {"id": UUID_M, "serialNumber": SERIAL_C}]},
        {"totalCount": True, "results": [{"id": UUID_C, "serialNumber": SERIAL_C}]},  # bool, not a count
        {"totalCount": "1", "results": [{"id": UUID_C, "serialNumber": SERIAL_C}]},
    ],
)
def test_handle_shut_down_fails_closed_on_an_inconsistent_lookup_page(lookup):
    routes = _computer_routes(None, lookup=lookup)
    del routes[ACTION_C]  # an action POST would raise "unexpected endpoint"
    conn = _connector(routes)
    assert phantom.is_fail(conn._handle_shut_down_device({"device_id": "234", "device_type": "computer"}))
    assert "expected exactly one Platform device" in conn._captured["ar"].get_message()


def test_handle_shut_down_refuses_a_platform_record_marked_unmanaged():
    routes = _computer_routes(None, lookup={"totalCount": 1, "results": [{"id": UUID_C, "serialNumber": SERIAL_C, "managed": False}]})
    del routes[ACTION_C]
    conn = _connector(routes)
    assert phantom.is_fail(conn._handle_shut_down_device({"device_id": "234", "device_type": "computer"}))
    msg = conn._captured["ar"].get_message()
    assert "isn't managed" in msg and "No command was sent" in msg


def test_handle_shut_down_refuses_a_device_with_no_management_id_before_the_lookup():
    rec = {"id": "234", "general": {"name": "Mac"}, "hardware": {"serialNumber": SERIAL_C}}  # not MDM-enrolled
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_SUCCESS, rec)})
    assert phantom.is_fail(conn._handle_shut_down_device({"device_id": "234", "device_type": "computer"}))
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_MANAGEMENT_ID.format(id="234", device_type="computer")


def test_handle_shut_down_lookup_failure_says_nothing_was_sent():
    routes = _computer_routes(None)
    routes[PLATFORM] = (phantom.APP_ERROR, None)
    del routes[ACTION_C]
    conn = _connector(routes, errors={PLATFORM: "Jamf Pro API error on /devices/v1/devices: HTTP 403 - BAD_PERMISSIONS"})
    assert phantom.is_fail(conn._handle_shut_down_device({"device_id": "234", "device_type": "computer"}))
    msg = conn._captured["ar"].get_message()
    assert "HTTP 403" in msg and "No command was sent" in msg and "devices:read" in msg


# ============================ manifest-contract drift guard ============================
# The row is built INLINE in the handler, so pin the manifest's data.* leaves to its keys.


def test_manifest_shut_down_matches_emitted_row():
    conn = _connector(_computer_routes([{"deviceId": UUID_C, "commandId": "0d1e2f30-4152-4637-8899-aabbccddee01"}]))
    conn._handle_shut_down_device({"device_id": "234", "device_type": "computer"})
    row = conn._captured["ar"].get_data()[0]
    assert set(row.keys()) == _manifest_data_leaves("shut_down_device")
