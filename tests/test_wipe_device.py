# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `wipe device` action (#7).

wipe device queues an erase (Erase All Content and Settings / factory reset) through the
gateway's per-platform Pro erase endpoints (/pro/v4/computers-inventory/{id}/erase,
/pro/v2/mobile-devices/{id}/erase), (moved there while the gateway didn't serve /pro/v2/mdm/commands; live-verified, so it stays).
DESTRUCTIVE + IRREVERSIBLE, so it is NOT live-fired - these mock the Jamf API entirely.

Key behaviors pinned here:
  - The CONFIRMATION GATE: `confirm` must EXACTLY equal `device_id`, checked before any
    API call. A mismatch is rejected loudly and sends nothing.
  - Per-platform bodies: COMPUTER sends pin; MOBILE sends preserveDataPlan /
    disallowProximitySetup. obliteration_behavior has no gateway equivalent and is rejected.
  - Queued semantics (UUID, never "wiped"), the NO_UUID fallback row, and the loud-fail on
    any 200 that isn't a {deviceId, commandUuid} object for this device.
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
ERASE_C = consts.JAMF_COMPUTER_ERASE_ENDPOINT.format(id="234")
ERASE_M = consts.JAMF_MOBILE_ERASE_ENDPOINT.format(id="77")

COMPUTER_REC = {"id": "234", "general": {"name": "Mac", "managementId": "MID-C"}}
MOBILE_REC = {"id": "77", "name": "iPad", "managementId": "MID-M"}
OK_C = {"deviceId": "234", "commandUuid": "0d1e2f30-4152-4637-8899-aabbccddee01"}
OK_M = {"deviceId": "77", "commandUuid": "0d1e2f30-4152-4637-8899-aabbccddee02"}


def _computer(body=OK_C):
    return {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), ERASE_C: (phantom.APP_SUCCESS, body)}


def _mobile(body=OK_M):
    return {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), ERASE_M: (phantom.APP_SUCCESS, body)}


def _client():
    config = {
        consts.JAMF_CONFIG_REGION: "eu",
        consts.JAMF_CONFIG_TENANT_ID: "e77c1408-10c8-4007-b177-abc9157fbcaa",
        consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
        consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
    }
    return JamfClient(connector=object(), config=config)


def _client_routing(responses, errors=None, capture=None):
    client = _client()

    def fake_make_request(endpoint, action_result, method="get", **kwargs):
        if capture is not None:
            capture[endpoint] = {"method": method, "json": kwargs.get("json")}
        if endpoint not in responses:
            raise AssertionError(f"unexpected endpoint {endpoint!r}")
        status, body = responses[endpoint]
        if status == phantom.APP_ERROR:
            action_result.set_status(phantom.APP_ERROR, (errors or {}).get(endpoint, "query failed"))
        return status, body

    client.make_request = fake_make_request
    return client


def _connector(responses=None, errors=None, capture=None):
    conn = JamfConnector()
    if responses is None:
        # a client whose API call would BLOW UP - for asserting "no API call" (gate) paths.
        c = _client()
        c.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call the API"))
        conn._client = c
    else:
        conn._client = _client_routing(responses, errors=errors, capture=capture)
    captured = {}
    base_add = conn.add_action_result

    def _capture(ar):
        captured["ar"] = ar
        return base_add(ar)

    conn.add_action_result = _capture
    conn._captured = captured
    return conn


# ============================ client: wipe_device ============================


def test_wipe_computer_posts_pin_to_the_computer_erase_endpoint():
    cap = {}
    client = _client_routing(_computer(), capture=cap)
    ret, uuids, mid = client.wipe_device(ActionResult(), "234", "computer", pin="123456")
    assert ret == phantom.APP_SUCCESS
    assert uuids == ["0d1e2f30-4152-4637-8899-aabbccddee01"] and mid == "MID-C"
    assert cap[ERASE_C] == {"method": "post", "json": {"pin": "123456"}}
    assert consts.JAMF_MDM_COMMANDS_ENDPOINT not in cap


def test_wipe_mobile_posts_data_plan_and_proximity_no_pin():
    cap = {}
    client = _client_routing(_mobile(), capture=cap)
    ret, uuids, _mid = client.wipe_device(ActionResult(), "77", "mobile", preserve_data_plan=True, disallow_proximity_setup=True)
    assert ret == phantom.APP_SUCCESS and uuids == ["0d1e2f30-4152-4637-8899-aabbccddee02"]
    assert cap[ERASE_M] == {"method": "post", "json": {"preserveDataPlan": True, "disallowProximitySetup": True}}


def test_wipe_no_options_sends_an_empty_body():
    cap = {}
    client = _client_routing(_mobile(), capture=cap)
    assert client.wipe_device(ActionResult(), "77", "mobile")[0] == phantom.APP_SUCCESS
    assert cap[ERASE_M]["json"] == {}


def test_wipe_preserve_data_plan_false_is_sent_explicitly():
    # An explicit False is a real choice (not the same as "unset") - it reaches the body.
    cap = {}
    client = _client_routing(_mobile(), capture=cap)
    client.wipe_device(ActionResult(), "77", "mobile", preserve_data_plan=False)
    assert cap[ERASE_M]["json"] == {"preserveDataPlan": False}


def test_wipe_unexpected_200_fails_not_false_queued():
    # The 200 must be a {deviceId, commandUuid} object for THIS device. Anything else - no
    # body, a list, HTML, or a command for another device - fails loudly; management_id
    # is still returned (the device was resolved before the POST).
    for body in (None, [], "<html>error</html>", {"deviceId": "999", "commandUuid": "X"}):
        ar = ActionResult()
        client = _client_routing(_computer(body))
        ret, uuids, mid = client.wipe_device(ar, "234", "computer")
        assert phantom.is_fail(ret), f"body {body!r} should fail"
        assert uuids is None and mid == "MID-C"
        assert ar.get_message() == consts.JAMF_ERR_WIPE_BAD_RESPONSE.format(device_type="computer", id="234")


def test_wipe_device_id_compares_as_string():
    # Jamf returns deviceId as a string in the spec; an int must still match.
    client = _client_routing(_computer({"deviceId": 234, "commandUuid": "0d1e2f30-4152-4637-8899-aabbccddee01"}))
    assert client.wipe_device(ActionResult(), "234", "computer")[1] == ["0d1e2f30-4152-4637-8899-aabbccddee01"]


def test_wipe_invalid_device_type_makes_no_call():
    ar = ActionResult()
    client = _client_routing({})
    assert phantom.is_fail(client.wipe_device(ar, "234", "tv")[0])


# ============================ handler: confirmation gate ============================


def test_handle_wipe_confirm_mismatch_rejected_no_api_call():
    conn = _connector()  # client raises if the API is touched
    ret = conn._handle_wipe_device({"device_id": "234", "confirm": "999", "device_type": "computer"})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert ar.get_data() == []
    assert "234" in ar.get_message() and "confirm" in ar.get_message().lower()


def test_handle_wipe_confirm_missing_rejected():
    conn = _connector()
    ret = conn._handle_wipe_device({"device_id": "234", "device_type": "computer"})  # no confirm
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    # the single most safety-critical message in the connector - pin the exact const + no data.
    assert ar.get_message() == consts.JAMF_ERR_WIPE_NOT_CONFIRMED.format(device_id="234")
    assert ar.get_data() == []


def test_handle_wipe_blank_confirm_against_real_device_id_rejected_no_api_call():
    # An EXPLICIT empty-string confirm against a real device_id must be rejected with NO API
    # call. This pins the gate as `confirm != device_id` (not `confirm and confirm != device_id`)
    # - a future refactor adding a truthiness short-circuit would let blank confirm slip through
    # and erase the device. The raising client proves nothing reaches the API.
    conn = _connector()  # client raises on any make_request
    ret = conn._handle_wipe_device({"device_id": "234", "confirm": "", "device_type": "computer"})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert ar.get_message() == consts.JAMF_ERR_WIPE_NOT_CONFIRMED.format(device_id="234")
    assert ar.get_data() == []


def test_handle_wipe_blank_device_id_rejected():
    conn = _connector()
    ret = conn._handle_wipe_device({"device_id": "  ", "confirm": "  "})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_DEVICE_ID


def test_handle_wipe_confirm_whitespace_tolerated():
    # confirm with surrounding whitespace still matches the device_id (both stripped).
    cap = {}
    conn = _connector(_computer(), capture=cap)
    ret = conn._handle_wipe_device({"device_id": "234", "confirm": " 234 ", "device_type": "computer"})
    assert ret == phantom.APP_SUCCESS


# ============================ handler: happy paths + options ============================


def test_handle_wipe_computer_happy_path():
    cap = {}
    conn = _connector(_computer(), capture=cap)
    ret = conn._handle_wipe_device({"device_id": "234", "confirm": "234", "device_type": "computer", "pin": "123456"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    row = ar.get_data()[0]
    # The supplied erase PIN IS surfaced - a legacy Mac requires it to reinstall macOS after the
    # wipe, so it must not be lost (carried on the row + summary + a prominent message note).
    assert row == {
        "command_uuid": "0d1e2f30-4152-4637-8899-aabbccddee01",
        "command_type": "ERASE_DEVICE",
        "management_id": "MID-C",
        "device_id": "234",
        "device_type": "computer",
        "pin": "123456",
    }
    assert cap[ERASE_C]["json"] == {"pin": "123456"}
    assert ar.get_summary()["total"] == 1 and ar.get_summary()["pin"] == "123456"
    assert "IRREVERSIBLE" in ar.get_message() and "123456" in ar.get_message()


def test_handle_wipe_computer_no_pin_omits_pin_surfacing():
    # No pin supplied: the row carries an empty pin (uniform shape), but summary.pin is absent
    # and the message has no PIN note - we never invent or surface a PIN that wasn't given.
    conn = _connector(_computer())
    ret = conn._handle_wipe_device({"device_id": "234", "confirm": "234", "device_type": "computer"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    assert ar.get_data()[0]["pin"] == ""
    assert "pin" not in ar.get_summary()
    assert "ERASE PIN" not in ar.get_message()


def test_handle_wipe_mobile_true_boolean_forwarded():
    cap = {}
    conn = _connector(_mobile(), capture=cap)
    ret = conn._handle_wipe_device({"device_id": "77", "confirm": "77", "device_type": "mobile", "preserve_data_plan": True})
    assert ret == phantom.APP_SUCCESS
    assert cap[ERASE_M]["json"] == {"preserveDataPlan": True}


def test_handle_wipe_mobile_explicit_false_is_forwarded_not_dropped():
    # The handler forwards the real tri-state: an explicit False reaches the body (it is NOT
    # conflated with "unset"), so the handler and client contracts agree.
    cap = {}
    conn = _connector(_mobile(), capture=cap)
    conn._handle_wipe_device(
        {"device_id": "77", "confirm": "77", "device_type": "mobile", "preserve_data_plan": False, "disallow_proximity_setup": True}
    )
    assert cap[ERASE_M]["json"] == {"preserveDataPlan": False, "disallowProximitySetup": True}


def test_handle_wipe_mobile_explicit_false_proximity_is_forwarded():
    cap = {}
    conn = _connector(_mobile(), capture=cap)
    conn._handle_wipe_device({"device_id": "77", "confirm": "77", "device_type": "mobile", "disallow_proximity_setup": False})
    assert cap[ERASE_M]["json"] == {"disallowProximitySetup": False}


def test_handle_wipe_mobile_omitted_booleans_absent():
    cap = {}
    conn = _connector(_mobile(), capture=cap)
    conn._handle_wipe_device({"device_id": "77", "confirm": "77", "device_type": "mobile"})
    assert cap[ERASE_M]["json"] == {}


def test_handle_wipe_computer_options_not_sent_for_mobile():
    # A pin/obliteration passed on a MOBILE wipe is ignored (computer-only options).
    cap = {}
    conn = _connector(_mobile(), capture=cap)
    ret = conn._handle_wipe_device(
        {"device_id": "77", "confirm": "77", "device_type": "mobile", "pin": "123456", "obliteration_behavior": "Always"}
    )
    assert ret == phantom.APP_SUCCESS
    assert cap[ERASE_M]["json"] == {}


@pytest.mark.parametrize("value", [*consts.JAMF_OBLITERATION_BEHAVIORS, "Nuke"])
def test_handle_wipe_any_obliteration_on_a_computer_is_rejected_no_api_call(value):
    # No gateway equivalent: erasing anyway would silently use a different behavior than asked.
    conn = _connector()  # client raises if touched
    ret = conn._handle_wipe_device({"device_id": "234", "confirm": "234", "device_type": "computer", "obliteration_behavior": value})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert ar.get_message() == consts.JAMF_ERR_WIPE_OBLITERATION_UNSUPPORTED.format(value=value)
    assert ar.get_data() == []


def test_handle_wipe_blank_obliteration_is_not_rejected():
    conn = _connector(_computer())
    ret = conn._handle_wipe_device({"device_id": "234", "confirm": "234", "device_type": "computer", "obliteration_behavior": "  "})
    assert ret == phantom.APP_SUCCESS


def test_handle_wipe_invalid_device_type_rejected():
    conn = _connector()
    ret = conn._handle_wipe_device({"device_id": "5", "confirm": "5", "device_type": "tablet"})
    assert phantom.is_fail(ret)
    assert "tablet" in conn._captured["ar"].get_message()


@pytest.mark.parametrize(
    "body",
    [{}, {"deviceId": "234"}, {"commandUuid": "0d1e2f30-4152-4637-8899-aabbccddee01"}, {"deviceId": "234", "commandUuid": 7}],
)
def test_handle_wipe_needs_device_id_and_command_uuid_to_report_queued(body):
    # An irreversible erase is only reported as queued with proof: this device's id AND a
    # command UUID. A missing deviceId must not default to a match.
    conn = _connector(_computer(body))
    assert phantom.is_fail(conn._handle_wipe_device({"device_id": "234", "confirm": "234", "device_type": "computer"}))
    ar = conn._captured["ar"]
    assert ar.get_message() == consts.JAMF_ERR_WIPE_BAD_RESPONSE.format(device_type="computer", id="234")
    assert ar.get_data() == []


def test_handle_wipe_api_failure_writes_no_data_and_surfaces_detail():
    # A Jamf rejection (e.g. 403) writes no data AND the underlying detail + the capability
    # hint reach the action message, so an operator sees why the erase didn't queue.
    routes = _computer()
    routes[ERASE_C] = (phantom.APP_ERROR, None)
    conn = _connector(routes, errors={ERASE_C: "HTTP 403 BAD_PERMISSIONS"})
    ret = conn._handle_wipe_device({"device_id": "234", "confirm": "234", "device_type": "computer"})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert ar.get_data() == []
    assert "403" in ar.get_message() and "destructive-device-actions:execute" in ar.get_message()


# ============================ manifest-contract drift guard ============================


def test_manifest_wipe_device_matches_emitted_row():
    conn = _connector(_computer())
    conn._handle_wipe_device({"device_id": "234", "confirm": "234", "device_type": "computer"})
    row = conn._captured["ar"].get_data()[0]
    assert set(row.keys()) == _manifest_data_leaves("wipe_device")


def test_manifest_wipe_confirm_is_required():
    # The confirmation gate only holds if SOAR forces `confirm` to be supplied - a manifest
    # regression to required:false would let a playbook omit it (handler still rejects an empty
    # confirm, but the param contract must stay required). Also pin command_uuid carries the
    # `jamf command uuid` contains so the UUID can chain into flush mdm commands.
    action = next(a for a in json.loads(Path(MANIFEST).read_text())["actions"] if a["identifier"] == "wipe_device")
    assert action["parameters"]["confirm"]["required"] is True
    uuid_out = next(o for o in action["output"] if o["data_path"] == "action_result.data.*.command_uuid")
    assert "jamf command uuid" in uuid_out.get("contains", [])


def test_manifest_obliteration_value_list_matches_constant():
    # Kept in sync even though every value is now rejected through the gateway, so a playbook
    # built against the value_list gets the clear "not supported" error rather than a SOAR one.
    actions = json.loads(Path(MANIFEST).read_text())["actions"]
    action = next(a for a in actions if a["identifier"] == "wipe_device")
    assert action["parameters"]["obliteration_behavior"]["value_list"] == consts.JAMF_OBLITERATION_BEHAVIORS


def test_handle_wipe_default_device_type_is_computer():
    # device_type omitted -> defaults to computer. If the default ever flips, a no-device_type
    # wipe would target the wrong namespace.
    cap = {}
    conn = _connector(_computer(), capture=cap)
    ret = conn._handle_wipe_device({"device_id": "234", "confirm": "234"})  # no device_type
    assert ret == phantom.APP_SUCCESS
    assert ERASE_C in cap and conn._captured["ar"].get_data()[0]["device_type"] == "computer"


def test_handle_wipe_mixed_case_device_type():
    cap = {}
    conn = _connector(_mobile(), capture=cap)
    ret = conn._handle_wipe_device({"device_id": "77", "confirm": "77", "device_type": "MOBILE"})
    assert ret == phantom.APP_SUCCESS
    assert ERASE_M in cap  # "MOBILE" lowercased -> mobile endpoint


def test_handle_wipe_device_not_found_no_command_posted():
    # A bad device id must fail at the device GET BEFORE any erase is posted - the erase
    # endpoint is not in the routing map, so a stray POST would raise.
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_ERROR, None)}, errors={COMPUTER_DETAIL: "HTTP 404"})
    ret = conn._handle_wipe_device({"device_id": "234", "confirm": "234", "device_type": "computer"})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_data() == []
