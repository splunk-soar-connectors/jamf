# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `restart device` action (#47) + the shared MDM-command engine.

restart device goes through the Device Management Actions API (Jamf Pro id -> serial ->
exactly one Platform device -> POST restart), moved there while the gateway didn't serve
/pro/v2/mdm/commands (live-verified, so it stays). Commands are QUEUED, so the result reports the queued UUID(s), never
"restarted". This file also covers the shared MDM-engine plumbing (_resolve_management_id /
send_mdm_command / _extract_command_uuids / _invalid_device_type) that lock / clear passcode /
disable lost mode / set recovery lock use.
Uses the phantom/requests stubs from conftest.py - no SOAR platform needed.
"""

import json
import os
from pathlib import Path

import phantom.app as phantom
import pytest
from phantom.action_result import ActionResult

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
COMPUTER_NO_MID = {"id": "234", "general": {"name": "Mac"}}  # exists but not MDM-enrolled


def _client():
    config = {
        consts.JAMF_CONFIG_REGION: "eu",
        consts.JAMF_CONFIG_TENANT_ID: "e77c1408-10c8-4007-b177-abc9157fbcaa",
        consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
        consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
    }
    return JamfClient(connector=object(), config=config)


def _client_routing(responses, errors=None, capture=None):
    """JamfClient whose make_request is faked per endpoint. `responses` maps endpoint ->
    (status, body); `errors` maps endpoint -> message. If `capture` is a dict, the last
    call's method + json/params are recorded per endpoint (to assert request shape)."""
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


# ============================ shared helpers ============================


def test_extract_command_uuids_across_shapes():
    assert JamfClient._extract_command_uuids([{"id": "u1"}]) == ["u1"]
    assert JamfClient._extract_command_uuids([{"uuid": "u2"}]) == ["u2"]
    assert JamfClient._extract_command_uuids([{"commandUuid": "u3"}]) == ["u3"]
    assert JamfClient._extract_command_uuids(["bare-uuid"]) == ["bare-uuid"]
    # only non-blank strings count: an int, a blank or a missing id is skipped (not coerced)
    assert JamfClient._extract_command_uuids([{"id": 7}, {"id": "  "}, {"noidea": 1}]) == []
    assert JamfClient._extract_command_uuids([{"id": "a"}, {"noidea": 1}, "b"]) == ["a", "b"]
    # a non-list body (e.g. a dict or None) yields no uuids rather than raising
    assert JamfClient._extract_command_uuids({"id": "x"}) == []
    assert JamfClient._extract_command_uuids(None) == []


def test_resolve_management_id_computer_and_mobile():
    client = _client_routing({COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC)})
    ret, mid = client._resolve_management_id(ActionResult(), "234", consts.DEVICE_TYPE_COMPUTER)
    assert ret == phantom.APP_SUCCESS and mid == "MID-C"

    client = _client_routing({MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC)})
    ret, mid = client._resolve_management_id(ActionResult(), "77", consts.DEVICE_TYPE_MOBILE)
    assert ret == phantom.APP_SUCCESS and mid == "MID-M"


def test_resolve_management_id_missing_is_clean_error():
    # Device exists but has no managementId (not MDM-enrolled) -> fail, don't target null.
    client = _client_routing({COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_NO_MID)})
    ar = ActionResult()
    ret, mid = client._resolve_management_id(ar, "234", consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret) and mid is None
    assert ar.get_message() == consts.JAMF_ERR_NO_MANAGEMENT_ID.format(id="234", device_type="computer")


def test_resolve_management_id_propagates_lookup_failure():
    client = _client_routing({COMPUTER_DETAIL: (phantom.APP_ERROR, None)}, errors={COMPUTER_DETAIL: "HTTP 404"})
    ret, mid = client._resolve_management_id(ActionResult(), "234", consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret) and mid is None


def test_resolve_management_id_non_dict_body_is_device_not_found():
    # get_device must reject a non-JSON/empty 2xx body (HTML gateway page / empty 200) as
    # device-not-found — NOT crash in _normalize_device, and NOT misreport it as "no
    # management ID / not enrolled". The MDM engine routes a write action through here.
    for body in ("<html>nope</html>", None, []):
        client = _client_routing({COMPUTER_DETAIL: (phantom.APP_SUCCESS, body)})
        ar = ActionResult()
        ret, mid = client._resolve_management_id(ar, "234", consts.DEVICE_TYPE_COMPUTER)
        assert phantom.is_fail(ret), f"body {body!r} should fail"
        assert mid is None
        assert ar.get_message() == consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type="computer", id="234")


def test_invalid_device_type_helper_sets_error():
    ar = ActionResult()
    ret = _client()._invalid_device_type(ar, "tablet")
    assert phantom.is_fail(ret)
    assert "tablet" in ar.get_message()


# ============================ send_mdm_command ============================

# The engine is exercised with a command that really uses it (restart itself now goes
# through Device Management Actions, below).
ENGINE_COMMAND = consts.JAMF_COMMAND_DEVICE_LOCK


def test_send_mdm_command_computer_builds_correct_body():
    cap = {}
    client = _client_routing(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}]),
        },
        capture=cap,
    )
    ret, uuids, mid = client.send_mdm_command(ActionResult(), "234", "computer", ENGINE_COMMAND)
    assert ret == phantom.APP_SUCCESS
    assert uuids == ["00000000-0000-4000-8000-000000000001"] and mid == "MID-C"
    sent = cap[COMMANDS]
    assert sent["method"] == "post"
    assert sent["json"] == {
        "commandData": {"commandType": ENGINE_COMMAND},
        "clientData": [{"managementId": "MID-C", "clientType": "COMPUTER"}],
    }


def test_send_mdm_command_mobile_uses_mobile_client_type():
    cap = {}
    client = _client_routing(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000002"}])},
        capture=cap,
    )
    ret, uuids, _mid = client.send_mdm_command(ActionResult(), "77", "mobile", ENGINE_COMMAND)
    assert ret == phantom.APP_SUCCESS and uuids == ["00000000-0000-4000-8000-000000000002"]
    assert cap[COMMANDS]["json"]["clientData"][0]["clientType"] == "MOBILE_DEVICE"


def test_send_mdm_command_invalid_device_type_no_api_call():
    client = _client()
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    ret, uuids, mid = client.send_mdm_command(ActionResult(), "1", "tablet", ENGINE_COMMAND)
    assert phantom.is_fail(ret) and uuids is None and mid is None


def test_send_mdm_command_resolve_failure_short_circuits():
    # device lookup fails -> never POST the command
    client = _client_routing({COMPUTER_DETAIL: (phantom.APP_ERROR, None)}, errors={COMPUTER_DETAIL: "HTTP 404"})
    ret, uuids, _mid = client.send_mdm_command(ActionResult(), "234", "computer", ENGINE_COMMAND)
    assert phantom.is_fail(ret) and uuids is None


def test_send_mdm_command_post_error_returns_management_id():
    # The POST itself failing (e.g. 403 on a read-only role) still returns the resolved
    # management_id so the handler can record which device was targeted.
    client = _client_routing(
        {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_ERROR, None)},
        errors={COMMANDS: "HTTP 403 - Forbidden"},
    )
    ret, uuids, mid = client.send_mdm_command(ActionResult(), "234", "computer", ENGINE_COMMAND)
    assert phantom.is_fail(ret) and uuids is None and mid == "MID-C"


def test_send_mdm_command_mixed_case_device_type_normalizes():
    # device_type is lowercased before mapping to clientType — "Computer"/"MOBILE" must work.
    cap = {}
    client = _client_routing(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-0000000000c1"}]),
        },
        capture=cap,
    )
    ret, _uuids, _mid = client.send_mdm_command(ActionResult(), "234", "Computer", ENGINE_COMMAND)
    assert ret == phantom.APP_SUCCESS and cap[COMMANDS]["json"]["clientData"][0]["clientType"] == "COMPUTER"

    cap = {}
    client = _client_routing(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-0000000000b1"}])},
        capture=cap,
    )
    ret, _uuids, _mid = client.send_mdm_command(ActionResult(), "77", "MOBILE", ENGINE_COMMAND)
    assert ret == phantom.APP_SUCCESS and cap[COMMANDS]["json"]["clientData"][0]["clientType"] == "MOBILE_DEVICE"


def test_send_mdm_command_non_list_body_fails_not_false_queued():
    # The 201 must be an ARRAY. A non-list 2xx body (empty/dict/non-JSON string) means the
    # command likely was NOT queued -> fail, rather than report a false "queued, UUID unknown".
    for body in (None, {}, "<html>error</html>"):
        client = _client_routing(
            {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_SUCCESS, body)},
        )
        ar = ActionResult()
        ret, uuids, mid = client.send_mdm_command(ar, "234", "computer", ENGINE_COMMAND)
        assert phantom.is_fail(ret), f"body {body!r} should fail"
        assert uuids is None and mid == "MID-C"
        assert ar.get_message() == consts.JAMF_ERR_MDM_COMMAND_BAD_RESPONSE.format(command=ENGINE_COMMAND, device_type="computer", id="234")


@pytest.mark.parametrize(
    "body",
    [
        [],
        [{}],
        [{"id": 0}],
        [{"id": 7}],
        [{"id": ""}],
        [{"id": "CMD-1"}],
        [{"id": "00000000-0000-4000-8000-000000000001"}, {"error": "x"}],
        [{"id": "00000000-0000-4000-8000-000000000001"}, {"id": "CMD-2"}],  # mixed: one id not a UUID
        {"id": "u1"},
        None,
        "ok",
    ],
)
def test_send_mdm_command_reply_without_a_command_id_per_item_is_a_failure(body):
    # Every item must carry a UUID command id, or the command can't be confirmed
    # as queued (contain actions must not over-claim).
    client = _client_routing(
        {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_SUCCESS, body)},
    )
    ar = ActionResult()
    ret, uuids, mid = client.send_mdm_command(ar, "234", "computer", ENGINE_COMMAND)
    assert ret == phantom.APP_ERROR and uuids is None and mid == "MID-C"
    assert "can't be confirmed as queued" in ar.get_message()


# ============================ handler ============================

# restart / shut down are re-routed to the Device Management Actions API: Jamf Pro id ->
# serial (get_device) -> Device Inventory API (exactly one match) -> POST the action.
SERIAL_C, SERIAL_M = "C02TEST1", "DMPTEST2"
UUID_C = "616e6479-6973-6173-7461-6c6c696f6e21"
UUID_M = "11111111-2222-4333-8444-555555555555"
COMPUTER_DA = {"id": "234", "general": {"name": "Mac", "managementId": "MID-C"}, "hardware": {"serialNumber": SERIAL_C}}
MOBILE_DA = {"id": "77", "name": "iPad", "managementId": "MID-M", "serialNumber": SERIAL_M}
PLATFORM = consts.JAMF_PLATFORM_DEVICES_ENDPOINT
ACTION_C = consts.JAMF_DEVICE_ACTION_ENDPOINT.format(uuid=UUID_C, action="restart")
ACTION_M = consts.JAMF_DEVICE_ACTION_ENDPOINT.format(uuid=UUID_M, action="restart")


def _one(uuid, serial):
    return {"totalCount": 1, "results": [{"id": uuid, "serialNumber": serial}]}


def _computer_routes(action_body, lookup=None):
    return {
        COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_DA),
        PLATFORM: (phantom.APP_SUCCESS, lookup if lookup is not None else _one(UUID_C, SERIAL_C)),
        ACTION_C: (phantom.APP_SUCCESS, action_body),
    }


def test_handle_restart_happy_path():
    capture = {}
    conn = _connector(_computer_routes([{"deviceId": UUID_C, "commandId": "0d1e2f30-4152-4637-8899-aabbccddee01"}]), capture=capture)
    ret = conn._handle_restart_device({"device_id": "234", "device_type": "computer"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    assert ar.get_data() == [
        {
            "command_uuid": "0d1e2f30-4152-4637-8899-aabbccddee01",
            "command_type": "RESTART_DEVICE",
            "management_id": "MID-C",
            "platform_device_id": UUID_C,
            "device_id": "234",
            "device_type": "computer",
        }
    ]
    assert ar.get_summary()["total"] == 1
    assert ar.get_message() == consts.JAMF_SUCC_RESTART.format(id="234", device_type="computer", uuids="0d1e2f30-4152-4637-8899-aabbccddee01")
    # The lookup is by the device's own serial, asks for 2 (to detect duplicates), and the
    # action is a bodyless POST, not on /pro/v2/mdm/commands.
    assert capture[PLATFORM]["params"] == {"filter": f'serialNumber=="{SERIAL_C}"', "page-size": 2}
    assert capture[ACTION_C]["method"] == "post" and capture[ACTION_C]["json"] is None
    assert consts.JAMF_MDM_COMMANDS_ENDPOINT not in capture


def test_handle_restart_mobile_resolves_via_mobile_record():
    conn = _connector(
        {
            MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_DA),
            PLATFORM: (phantom.APP_SUCCESS, _one(UUID_M, SERIAL_M)),
            ACTION_M: (phantom.APP_SUCCESS, [{"deviceId": UUID_M, "commandId": "0d1e2f30-4152-4637-8899-aabbccddee09"}]),
        }
    )
    ret = conn._handle_restart_device({"device_id": "77", "device_type": "mobile"})
    row = conn._captured["ar"].get_data()[0]
    assert ret == phantom.APP_SUCCESS
    assert (row["device_type"], row["command_uuid"], row["platform_device_id"]) == ("mobile", "0d1e2f30-4152-4637-8899-aabbccddee09", UUID_M)


def test_handle_restart_default_device_type_is_computer():
    conn = _connector(_computer_routes([{"deviceId": UUID_C, "commandId": "0d1e2f30-4152-4637-8899-aabbccddee01"}]))
    assert conn._handle_restart_device({"device_id": "234"}) == phantom.APP_SUCCESS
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
def test_handle_restart_needs_every_item_to_prove_a_command_for_this_device(body):
    conn = _connector(_computer_routes(body))
    assert phantom.is_fail(conn._handle_restart_device({"device_id": "234", "device_type": "computer"}))
    assert "can't be confirmed as queued" in conn._captured["ar"].get_message()
    assert conn._captured["ar"].get_data() == []


def test_handle_restart_multiple_command_ids_one_row_each():
    body = [
        {"deviceId": UUID_C, "commandId": "0d1e2f30-4152-4637-8899-aabbccddee0a"},
        {"deviceId": UUID_C, "commandId": "0d1e2f30-4152-4637-8899-aabbccddee0b"},
    ]
    conn = _connector(_computer_routes(body))
    conn._handle_restart_device({"device_id": "234", "device_type": "computer"})
    ar = conn._captured["ar"]
    assert [r["command_uuid"] for r in ar.get_data()] == ["0d1e2f30-4152-4637-8899-aabbccddee0a", "0d1e2f30-4152-4637-8899-aabbccddee0b"]
    assert ar.get_summary()["command_uuids"] == "0d1e2f30-4152-4637-8899-aabbccddee0a, 0d1e2f30-4152-4637-8899-aabbccddee0b"


def test_handle_restart_missing_device_id():
    conn = _connector({})
    assert phantom.is_fail(conn._handle_restart_device({"device_id": "  "}))
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_DEVICE_ID


def test_handle_restart_surfaces_permission_failure_with_context():
    routes = _computer_routes(None)
    routes[ACTION_C] = (phantom.APP_ERROR, None)
    conn = _connector(routes, errors={ACTION_C: "Jamf Pro API error: HTTP 403 - BAD_PERMISSIONS"})
    ret = conn._handle_restart_device({"device_id": "234", "device_type": "computer"})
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
def test_handle_restart_fails_closed_unless_exactly_one_platform_device(lookup):
    routes = _computer_routes(None, lookup=lookup)
    del routes[ACTION_C]  # an action POST would raise "unexpected endpoint"
    conn = _connector(routes)
    assert phantom.is_fail(conn._handle_restart_device({"device_id": "234", "device_type": "computer"}))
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
def test_handle_restart_fails_closed_on_an_unusable_lookup(lookup):
    routes = _computer_routes(None)
    routes[PLATFORM] = (phantom.APP_SUCCESS, lookup)
    del routes[ACTION_C]
    conn = _connector(routes)
    assert phantom.is_fail(conn._handle_restart_device({"device_id": "234", "device_type": "computer"}))
    assert "No command was sent" in conn._captured["ar"].get_message()


@pytest.mark.parametrize("serial", [None, "", "C02 TEST", 'C02"x', "C02*"])
def test_handle_restart_refuses_an_unusable_serial_before_the_lookup(serial):
    rec = {"id": "234", "general": {"managementId": "MID-C"}, "hardware": {"serialNumber": serial}}
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_SUCCESS, rec)})
    assert phantom.is_fail(conn._handle_restart_device({"device_id": "234", "device_type": "computer"}))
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
def test_handle_restart_does_not_over_claim_on_an_unexpected_action_response(body):
    # Not an array, a command for another device, or bare strings: can't confirm it's queued.
    conn = _connector(_computer_routes(body))
    assert phantom.is_fail(conn._handle_restart_device({"device_id": "234", "device_type": "computer"}))
    assert "can't be confirmed as queued" in conn._captured["ar"].get_message()


def test_handle_restart_device_id_match_ignores_uuid_case():
    conn = _connector(_computer_routes([{"deviceId": UUID_C.upper(), "commandId": "0d1e2f30-4152-4637-8899-aabbccddee01"}]))
    assert conn._handle_restart_device({"device_id": "234", "device_type": "computer"}) == phantom.APP_SUCCESS


def test_handle_restart_invalid_device_type_makes_no_call():
    conn = _connector({})
    assert phantom.is_fail(conn._handle_restart_device({"device_id": "234", "device_type": "tv"}))


@pytest.mark.parametrize(
    "lookup",
    [
        {"totalCount": 1, "results": []},  # count and page disagree
        {"totalCount": 1, "results": [{"id": UUID_C, "serialNumber": SERIAL_C}, {"id": UUID_M, "serialNumber": SERIAL_C}]},
        {"totalCount": True, "results": [{"id": UUID_C, "serialNumber": SERIAL_C}]},  # bool, not a count
        {"totalCount": "1", "results": [{"id": UUID_C, "serialNumber": SERIAL_C}]},
    ],
)
def test_handle_restart_fails_closed_on_an_inconsistent_lookup_page(lookup):
    routes = _computer_routes(None, lookup=lookup)
    del routes[ACTION_C]  # an action POST would raise "unexpected endpoint"
    conn = _connector(routes)
    assert phantom.is_fail(conn._handle_restart_device({"device_id": "234", "device_type": "computer"}))
    assert "expected exactly one Platform device" in conn._captured["ar"].get_message()


def test_handle_restart_refuses_a_platform_record_marked_unmanaged():
    routes = _computer_routes(None, lookup={"totalCount": 1, "results": [{"id": UUID_C, "serialNumber": SERIAL_C, "managed": False}]})
    del routes[ACTION_C]
    conn = _connector(routes)
    assert phantom.is_fail(conn._handle_restart_device({"device_id": "234", "device_type": "computer"}))
    msg = conn._captured["ar"].get_message()
    assert "isn't managed" in msg and "No command was sent" in msg


def test_handle_restart_refuses_a_device_with_no_management_id_before_the_lookup():
    rec = {"id": "234", "general": {"name": "Mac"}, "hardware": {"serialNumber": SERIAL_C}}  # not MDM-enrolled
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_SUCCESS, rec)})
    assert phantom.is_fail(conn._handle_restart_device({"device_id": "234", "device_type": "computer"}))
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_MANAGEMENT_ID.format(id="234", device_type="computer")


def test_handle_restart_lookup_failure_says_nothing_was_sent():
    routes = _computer_routes(None)
    routes[PLATFORM] = (phantom.APP_ERROR, None)
    del routes[ACTION_C]
    conn = _connector(routes, errors={PLATFORM: "Jamf Pro API error on /devices/v1/devices: HTTP 403 - BAD_PERMISSIONS"})
    assert phantom.is_fail(conn._handle_restart_device({"device_id": "234", "device_type": "computer"}))
    msg = conn._captured["ar"].get_message()
    assert "HTTP 403" in msg and "No command was sent" in msg and "devices:read" in msg


# ============================ manifest-contract drift guard ============================
# The row is built INLINE in the handler, so pin the manifest's data.* leaves to its keys.


def test_manifest_restart_matches_emitted_row():
    conn = _connector(_computer_routes([{"deviceId": UUID_C, "commandId": "0d1e2f30-4152-4637-8899-aabbccddee01"}]))
    conn._handle_restart_device({"device_id": "234", "device_type": "computer"})
    row = conn._captured["ar"].get_data()[0]
    assert set(row.keys()) == _manifest_data_leaves("restart_device")
