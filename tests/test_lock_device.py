# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `lock device` action (#6) on the shared MDM-command engine.

lock device queues an Apple DEVICE_LOCK MDM command via POST /pro/v2/mdm/commands,
reusing send_mdm_command (resolve managementId -> POST commandType + commandData). MDM
commands are QUEUED, not synchronous, so the result reports the queued UUID(s), never
"locked". The platform split:
  - COMPUTER (macOS): a 6-digit unlock PIN is REQUIRED and surfaced prominently (the only
    way to unlock the Mac). commandData.pin carries it.
  - MOBILE (iOS/iPadOS): no PIN (existing passcode unlocks); optional message/phone_number.
Command fields verified vs the Jamf Pro API v11.29.0 MDM Commands spec (DeviceLockCommand:
pin / message / phoneNumber). Uses the phantom/requests stubs from conftest.py.
"""

import json
import os
from pathlib import Path

import phantom.app as phantom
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

VALID_PIN = "482913"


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


# ============================ client: lock_device ============================


def test_lock_device_computer_sends_pin_in_command_data():
    cap = {}
    client = _client_routing(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}]),
        },
        capture=cap,
    )
    ret, uuids, mid = client.lock_device(ActionResult(), "234", "computer", pin=VALID_PIN)
    assert ret == phantom.APP_SUCCESS
    assert uuids == ["00000000-0000-4000-8000-000000000001"] and mid == "MID-C"
    sent = cap[COMMANDS]
    assert sent["method"] == "post"
    # commandData carries DEVICE_LOCK + the camelCase pin; clientData targets the managementId.
    assert sent["json"] == {
        "commandData": {"commandType": "DEVICE_LOCK", "pin": VALID_PIN},
        "clientData": [{"managementId": "MID-C", "clientType": "COMPUTER"}],
    }


def test_lock_device_mobile_sends_message_and_phone_no_pin():
    cap = {}
    client = _client_routing(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000002"}])},
        capture=cap,
    )
    ret, uuids, _mid = client.lock_device(ActionResult(), "77", "mobile", message="Lost device", phone_number="+1-555-0100")
    assert ret == phantom.APP_SUCCESS and uuids == ["00000000-0000-4000-8000-000000000002"]
    data = cap[COMMANDS]["json"]["commandData"]
    assert data == {"commandType": "DEVICE_LOCK", "message": "Lost device", "phoneNumber": "+1-555-0100"}
    assert "pin" not in data
    assert cap[COMMANDS]["json"]["clientData"][0]["clientType"] == "MOBILE_DEVICE"


def test_lock_device_no_extra_fields_sends_bare_command():
    # No pin/message/phone -> commandData is just the commandType (e.g. a mobile lock with
    # nothing extra). command_data=None must not crash the merge.
    cap = {}
    client = _client_routing(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-0000000000c1"}])},
        capture=cap,
    )
    ret, _uuids, _mid = client.lock_device(ActionResult(), "77", "mobile")
    assert ret == phantom.APP_SUCCESS
    assert cap[COMMANDS]["json"]["commandData"] == {"commandType": "DEVICE_LOCK"}


def test_lock_device_non_list_body_fails_not_false_queued():
    # The 201 must be an ARRAY. A non-list 2xx body (empty/dict/non-JSON string) means the
    # command likely was NOT queued -> fail loudly, not a false "queued, UUID unknown".
    for body in (None, {}, "<html>error</html>"):
        client = _client_routing(
            {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_SUCCESS, body)},
        )
        ar = ActionResult()
        ret, uuids, mid = client.lock_device(ar, "234", "computer", pin=VALID_PIN)
        assert phantom.is_fail(ret), f"body {body!r} should fail"
        assert uuids is None and mid == "MID-C"
        assert ar.get_message() == consts.JAMF_ERR_MDM_COMMAND_BAD_RESPONSE.format(command="DEVICE_LOCK", device_type="computer", id="234")


def test_lock_device_post_error_returns_management_id():
    # 403 on the command POST (read-only role) still returns the resolved management_id.
    client = _client_routing(
        {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_ERROR, None)},
        errors={COMMANDS: "HTTP 403 - Forbidden"},
    )
    ret, uuids, mid = client.lock_device(ActionResult(), "234", "computer", pin=VALID_PIN)
    assert phantom.is_fail(ret) and uuids is None and mid == "MID-C"


# ============================ handler: computer ============================


def test_handle_lock_computer_happy_path_surfaces_pin():
    conn = _connector(
        {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}])}
    )
    ret = conn._handle_lock_device({"device_id": "234", "device_type": "computer", "pin": VALID_PIN})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    rows = ar.get_data()
    assert len(rows) == 1
    assert rows[0] == {
        "command_uuid": "00000000-0000-4000-8000-000000000001",
        "command_type": "DEVICE_LOCK",
        "management_id": "MID-C",
        "device_id": "234",
        "device_type": "computer",
        "pin": VALID_PIN,
    }
    assert ar.get_summary()["total"] == 1
    assert ar.get_summary()["pin"] == VALID_PIN
    # The PIN must be surfaced in the message (an operator can't unlock without it).
    assert VALID_PIN in ar.get_message() and "00000000-0000-4000-8000-000000000001" in ar.get_message()


def test_handle_lock_computer_queued_not_locked():
    # Containment semantics: report "queued", never "locked".
    conn = _connector(
        {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}])}
    )
    conn._handle_lock_device({"device_id": "234", "device_type": "computer", "pin": VALID_PIN})
    msg = conn._captured["ar"].get_message().lower()
    assert "queued" in msg and "locked" not in msg


def test_handle_lock_computer_no_uuid_is_not_reported_as_queued():
    # A 201 with no command id can't be confirmed as queued -> a loud failure, never a false "queued".
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_SUCCESS, [])})
    ret = conn._handle_lock_device({"device_id": "234", "device_type": "computer", "pin": VALID_PIN})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_ERROR
    assert ar.get_data() == []
    assert ar.get_message() == consts.JAMF_ERR_MDM_COMMAND_BAD_RESPONSE.format(
        command=consts.JAMF_COMMAND_DEVICE_LOCK, device_type="computer", id="234"
    )
    assert "before retrying" in ar.get_message()


def test_handle_lock_computer_requires_pin():
    # Computer lock with no PIN -> rejected up front, no API call (lock would be un-unlockable).
    conn = _connector({})
    ret = conn._handle_lock_device({"device_id": "234", "device_type": "computer"})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_LOCK_PIN_REQUIRED


def test_handle_lock_computer_rejects_bad_pin():
    # Non-6-digit / non-numeric PIN -> rejected (would not be a valid unlock code).
    for bad in ("12345", "1234567", "abcdef", "12 456"):
        conn = _connector({})
        ret = conn._handle_lock_device({"device_id": "234", "device_type": "computer", "pin": bad})
        assert phantom.is_fail(ret), f"pin {bad!r} should be rejected"
        assert conn._captured["ar"].get_message() == consts.JAMF_ERR_LOCK_PIN_INVALID.format(pin=bad)


def test_handle_lock_default_device_type_is_computer_needs_pin():
    # device_type omitted -> defaults to computer -> PIN becomes required.
    conn = _connector({})
    ret = conn._handle_lock_device({"device_id": "234"})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_LOCK_PIN_REQUIRED


def test_handle_lock_mixed_case_device_type():
    # "Computer" (mixed case) must route as computer (still requires a PIN, sends pin).
    cap = {}
    conn = _connector(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-0000000000a1"}]),
        },
        capture=cap,
    )
    ret = conn._handle_lock_device({"device_id": "234", "device_type": "Computer", "pin": VALID_PIN})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    assert ar.get_data()[0]["device_type"] == "computer"
    assert cap[COMMANDS]["json"]["commandData"]["pin"] == VALID_PIN


# ============================ handler: mobile ============================


def test_handle_lock_mobile_happy_path_with_message():
    cap = {}
    conn = _connector(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000004"}])},
        capture=cap,
    )
    ret = conn._handle_lock_device({"device_id": "77", "device_type": "mobile", "message": "Call IT", "phone_number": "+1-555-0100"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    rows = ar.get_data()
    assert rows[0]["device_type"] == "mobile" and rows[0]["command_uuid"] == "00000000-0000-4000-8000-000000000004"
    assert rows[0]["pin"] == ""  # mobile carries no PIN
    # The command body carried the lock-screen fields, no pin.
    data = cap[COMMANDS]["json"]["commandData"]
    assert data == {"commandType": "DEVICE_LOCK", "message": "Call IT", "phoneNumber": "+1-555-0100"}
    # mobile message must NOT claim a PIN; it explains the existing-passcode unlock.
    assert "passcode" in ar.get_message().lower() and "00000000-0000-4000-8000-000000000004" in ar.get_message()


def test_handle_lock_mobile_ignores_supplied_pin():
    # A pin supplied for mobile is ignored (not applicable) - not sent, not surfaced, and a
    # bad-format pin must NOT block a mobile lock (the computer-only PIN validation is skipped).
    cap = {}
    conn = _connector(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000004"}])},
        capture=cap,
    )
    ret = conn._handle_lock_device({"device_id": "77", "device_type": "mobile", "pin": "not-a-pin"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    assert "pin" not in cap[COMMANDS]["json"]["commandData"]
    assert ar.get_data()[0]["pin"] == ""
    assert "pin" not in ar.get_summary()
    assert "ignored" in ar.get_message().lower()  # the operator is told the supplied PIN was dropped


def test_handle_lock_mobile_bare_lock_no_fields():
    # Mobile lock with no message/phone -> still queues (commandType only).
    cap = {}
    conn = _connector(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000004"}])},
        capture=cap,
    )
    ret = conn._handle_lock_device({"device_id": "77", "device_type": "mobile"})
    assert ret == phantom.APP_SUCCESS
    assert cap[COMMANDS]["json"]["commandData"] == {"commandType": "DEVICE_LOCK"}


# ============================ handler: shared failures ============================


def test_handle_lock_missing_device_id():
    conn = _connector({})
    ret = conn._handle_lock_device({"device_id": "  ", "pin": VALID_PIN})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_DEVICE_ID


def test_handle_lock_surfaces_permission_failure():
    # 403 on the command POST (role lacks the Send MDM command privilege) -> action fails.
    conn = _connector(
        {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_ERROR, None)},
        errors={COMMANDS: "Jamf Pro API error: HTTP 403 - Forbidden"},
    )
    ret = conn._handle_lock_device({"device_id": "234", "device_type": "computer", "pin": VALID_PIN})
    assert phantom.is_fail(ret)
    assert "403" in conn._captured["ar"].get_message()


def test_handle_lock_invalid_device_type_no_command_posted():
    # An unsupported device_type reaches the client engine (handler defaults aside), which
    # rejects it before any command POST. A bare pin guard won't fire (not 'computer').
    conn = _connector({})
    conn._client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    ret = conn._handle_lock_device({"device_id": "1", "device_type": "tablet"})
    assert phantom.is_fail(ret)
    assert "tablet" in conn._captured["ar"].get_message()


# ============================ manifest-contract drift guard ============================
# The lock row is built INLINE in the handler (not a shared client normalizer), so pin the
# manifest's action_result.data.* leaves to the keys the handler actually emits.


def test_manifest_lock_device_matches_emitted_row():
    conn = _connector(
        {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}])}
    )
    conn._handle_lock_device({"device_id": "234", "device_type": "computer", "pin": VALID_PIN})
    row = conn._captured["ar"].get_data()[0]
    assert set(row.keys()) == _manifest_data_leaves("lock_device")


def test_handle_lock_multi_uuid_one_row_each():
    # A 201 with multiple queued UUIDs -> one data row per UUID, both in summary + message.
    conn = _connector(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}, {"id": "00000000-0000-4000-8000-000000000002"}]),
        }
    )
    ret = conn._handle_lock_device({"device_id": "234", "device_type": "computer", "pin": VALID_PIN})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    rows = ar.get_data()
    assert len(rows) == 2
    assert {r["command_uuid"] for r in rows} == {"00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"}
    assert ar.get_summary()["total"] == 2
    msg = ar.get_message()
    assert "00000000-0000-4000-8000-000000000001" in msg and "00000000-0000-4000-8000-000000000002" in msg


def test_handle_lock_device_not_found_fails_no_data_row():
    # Pre-resolution failure (unknown device / 404 on the inventory-detail lookup): the handler
    # fails before any command is posted and writes NO data row (the COMMANDS endpoint is not
    # even in the routing map, so a stray POST would raise).
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_ERROR, None)}, errors={COMPUTER_DETAIL: "HTTP 404 - not found"})
    ret = conn._handle_lock_device({"device_id": "234", "device_type": "computer", "pin": VALID_PIN})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert ar.get_data() == []


def test_handle_lock_computer_rejects_non_ascii_pin():
    # str.isdigit() is True for non-ASCII digits (fullwidth/Arabic-Indic), but Apple's keypad
    # needs ASCII 0-9 - a non-ASCII "6-digit" PIN must be rejected, not forwarded as an
    # untypeable unlock code (= bricked Mac). Empty routing map: any API call would raise.
    bad = "\uff11\uff12\uff13\uff14\uff15\uff16"  # fullwidth "123456"
    assert bad.isdigit() and not bad.isascii() and len(bad) == 6  # the trap this guards
    conn = _connector({})
    ret = conn._handle_lock_device({"device_id": "234", "device_type": "computer", "pin": bad})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_LOCK_PIN_INVALID.format(pin=bad)
