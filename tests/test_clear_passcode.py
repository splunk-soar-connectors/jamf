# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `clear passcode` action (#43).

clear passcode queues an Apple CLEAR_PASSCODE MDM command on a MOBILE device via the
shared send_mdm_command engine (resolve managementId -> POST to /pro/v2/mdm/commands), with
the device's escrowed unlock token read from the mobile detail record (Jamf Pro rejects the
command without it). The token is a secret: it must never reach the result or a message.
MDM commands are QUEUED, not synchronous, so the result reports the queued UUID(s), never
"passcode cleared". CLEAR_PASSCODE is mobile-only (a Mac has no equivalent clearable
passcode via this MDM command): an explicit non-mobile device_type is rejected up front,
in both the client and the handler, before any API call. device_type defaults to 'mobile'.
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


MOBILE_BASIC = consts.JAMF_MOBILE_DEVICE_ENDPOINT.format(id="77")
COMMANDS = consts.JAMF_MDM_COMMANDS_ENDPOINT

# get_device -> _normalize_device pulls managementId from the mobile top-level.
MOBILE_REC = {"id": "77", "name": "iPad", "managementId": "MID-M"}
# The detail record carries the escrowed unlock token clear passcode must send.
MOBILE_DETAIL = consts.JAMF_MOBILE_DEVICE_DETAIL_ENDPOINT.format(id="77")
UNLOCK_TOKEN = "UNLOCK-TOKEN-SECRET"  # pragma: allowlist secret
DETAIL_REC = {"id": "77", "ios": {"unlockToken": UNLOCK_TOKEN}}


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
    # Tests that don't care about the token get a detail record that has one.
    responses = {MOBILE_DETAIL: (phantom.APP_SUCCESS, DETAIL_REC), **responses}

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


# ============================ client: clear_passcode ============================


def test_clear_passcode_mobile_builds_correct_body():
    # The happy path posts CLEAR_PASSCODE with NO extra commandData and the MOBILE_DEVICE
    # clientType, resolving managementId via the basic mobile endpoint first.
    cap = {}
    client = _client_routing(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}])},
        capture=cap,
    )
    ret, uuids, mid = client.clear_passcode(ActionResult(), "77", "mobile")
    assert ret == phantom.APP_SUCCESS
    assert uuids == ["00000000-0000-4000-8000-000000000001"] and mid == "MID-M"
    sent = cap[COMMANDS]
    assert sent["method"] == "post"
    assert sent["json"] == {
        "commandData": {"commandType": "CLEAR_PASSCODE", "unlockToken": UNLOCK_TOKEN},  # the escrowed token
        "clientData": [{"managementId": "MID-M", "clientType": "MOBILE_DEVICE"}],
    }


def test_clear_passcode_defaults_to_mobile():
    # device_type omitted -> defaults to mobile -> resolves via the basic mobile endpoint.
    cap = {}
    client = _client_routing(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}])},
        capture=cap,
    )
    ret, uuids, _mid = client.clear_passcode(ActionResult(), "77")
    assert ret == phantom.APP_SUCCESS and uuids == ["00000000-0000-4000-8000-000000000001"]
    assert cap[COMMANDS]["json"]["clientData"][0]["clientType"] == "MOBILE_DEVICE"


def test_clear_passcode_mixed_case_mobile_normalizes():
    cap = {}
    client = _client_routing(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-0000000000b1"}])},
        capture=cap,
    )
    ret, uuids, _mid = client.clear_passcode(ActionResult(), "77", "MOBILE")
    assert ret == phantom.APP_SUCCESS and uuids == ["00000000-0000-4000-8000-0000000000b1"]


def test_clear_passcode_computer_rejected_no_api_call():
    # CLEAR_PASSCODE is mobile-only: an explicit 'computer' fails before any HTTP call.
    client = _client()
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    ar = ActionResult()
    ret, uuids, mid = client.clear_passcode(ar, "234", "computer")
    assert phantom.is_fail(ret) and uuids is None and mid is None
    assert ar.get_message() == consts.JAMF_ERR_CLEAR_PASSCODE_MOBILE_ONLY.format(device_type="computer")
    assert "mobile-only" in ar.get_message().lower()  # a reword of the rejection string is caught


def test_clear_passcode_non_list_body_fails_not_false_queued():
    # The 201 must be an ARRAY. A non-list 2xx body (empty/dict/non-JSON string) means the
    # command likely was NOT queued -> fail loudly via the engine, never a false "queued".
    for body in (None, {}, "<html>error</html>"):
        client = _client_routing(
            {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, body)},
        )
        ar = ActionResult()
        ret, uuids, mid = client.clear_passcode(ar, "77", "mobile")
        assert phantom.is_fail(ret), f"body {body!r} should fail"
        assert uuids is None and mid == "MID-M"
        assert ar.get_message() == consts.JAMF_ERR_MDM_COMMAND_BAD_RESPONSE.format(command="CLEAR_PASSCODE", device_type="mobile", id="77")


def test_clear_passcode_post_error_returns_management_id():
    # A 403 on the POST (read-only role lacking the v2 send-command privilege) still returns
    # the resolved management_id so the handler can record which device was targeted.
    client = _client_routing(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_ERROR, None)},
        errors={COMMANDS: "HTTP 403 - Forbidden"},
    )
    ret, uuids, mid = client.clear_passcode(ActionResult(), "77", "mobile")
    assert phantom.is_fail(ret) and uuids is None and mid == "MID-M"


# ============================ handler ============================


def test_handle_clear_passcode_happy_path():
    conn = _connector(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}])}
    )
    ret = conn._handle_clear_passcode({"device_id": "77", "device_type": "mobile"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    rows = ar.get_data()
    assert len(rows) == 1
    assert rows[0] == {
        "command_uuid": "00000000-0000-4000-8000-000000000001",
        "command_type": "CLEAR_PASSCODE",
        "management_id": "MID-M",
        "device_id": "77",
        "device_type": "mobile",
    }
    assert ar.get_summary()["total"] == 1
    assert "00000000-0000-4000-8000-000000000001" in ar.get_message()
    # Lock the async contract: the message must say "queued" (never "cleared") so a
    # future reword of the success string can't silently drop the queued semantics.
    assert "queued" in ar.get_message().lower()
    assert "cleared" not in ar.get_message().lower()


def test_handle_clear_passcode_default_device_type_is_mobile():
    # device_type omitted -> defaults to mobile -> resolves via the basic mobile endpoint.
    conn = _connector(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}])}
    )
    ret = conn._handle_clear_passcode({"device_id": "77"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    assert ar.get_data()[0]["device_type"] == "mobile"


def test_handle_clear_passcode_mixed_case_mobile():
    conn = _connector(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}])}
    )
    ret = conn._handle_clear_passcode({"device_id": "77", "device_type": "Mobile"})
    assert ret == phantom.APP_SUCCESS
    assert conn._captured["ar"].get_data()[0]["device_type"] == "mobile"


def test_handle_clear_passcode_computer_rejected_no_api_call():
    # An explicit non-mobile device_type is rejected in the handler before any API call.
    conn = JamfConnector()
    conn._client = _client()
    conn._client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    captured = {}
    base_add = conn.add_action_result
    conn.add_action_result = lambda ar: captured.setdefault("ar", ar) or base_add(ar)
    ret = conn._handle_clear_passcode({"device_id": "234", "device_type": "computer"})
    assert phantom.is_fail(ret)
    assert captured["ar"].get_message() == consts.JAMF_ERR_CLEAR_PASSCODE_MOBILE_ONLY.format(device_type="computer")
    assert "mobile-only" in captured["ar"].get_message().lower()  # a reword of the rejection string is caught


def test_handle_clear_passcode_no_uuid_is_not_reported_as_queued():
    # A 201 with no command id can't be confirmed as queued -> a loud failure, never a false "queued".
    conn = _connector({MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [])})
    ret = conn._handle_clear_passcode({"device_id": "77", "device_type": "mobile"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_ERROR
    assert ar.get_data() == []
    assert ar.get_message() == consts.JAMF_ERR_MDM_COMMAND_BAD_RESPONSE.format(
        command=consts.JAMF_COMMAND_CLEAR_PASSCODE, device_type="mobile", id="77"
    )
    assert "before retrying" in ar.get_message()


def test_handle_clear_passcode_missing_device_id():
    conn = _connector({})
    ret = conn._handle_clear_passcode({"device_id": "  "})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_DEVICE_ID


def test_handle_clear_passcode_surfaces_permission_failure():
    # 403 on the command POST (role lacking the v2 send-command privilege) -> action fails
    # with the API message surfaced.
    conn = _connector(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_ERROR, None)},
        errors={COMMANDS: "Jamf Pro API error: HTTP 403 - Forbidden"},
    )
    ret = conn._handle_clear_passcode({"device_id": "77", "device_type": "mobile"})
    assert phantom.is_fail(ret)
    assert "403" in conn._captured["ar"].get_message()


def test_handle_clear_passcode_non_list_body_loud_fail():
    # A non-list 2xx body propagates as a loud failure through the handler (no false success,
    # no data rows on a contain action).
    conn = _connector({MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, None)})
    ret = conn._handle_clear_passcode({"device_id": "77", "device_type": "mobile"})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert not ar.get_data()
    assert ar.get_message() == consts.JAMF_ERR_MDM_COMMAND_BAD_RESPONSE.format(command="CLEAR_PASSCODE", device_type="mobile", id="77")


def test_handle_clear_passcode_multiple_uuids_one_row_each():
    # Jamf normally queues one, but the handler loops per UUID — verify a 2-UUID response
    # emits two rows, total 2, and both UUIDs land in the message + summary.
    conn = _connector(
        {
            MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000005"}, {"id": "00000000-0000-4000-8000-000000000006"}]),
        }
    )
    ret = conn._handle_clear_passcode({"device_id": "77", "device_type": "mobile"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    assert [r["command_uuid"] for r in ar.get_data()] == ["00000000-0000-4000-8000-000000000005", "00000000-0000-4000-8000-000000000006"]
    assert ar.get_summary()["total"] == 2
    assert ar.get_summary()["command_uuids"] == "00000000-0000-4000-8000-000000000005, 00000000-0000-4000-8000-000000000006"
    assert "00000000-0000-4000-8000-000000000005" in ar.get_message() and "00000000-0000-4000-8000-000000000006" in ar.get_message()


# ============================ manifest-contract drift guard ============================
# The clear-passcode row is built INLINE in the handler (not a shared client normalizer),
# so pin the manifest's action_result.data.* leaves to the keys the handler actually emits.


def test_manifest_clear_passcode_matches_emitted_row():
    conn = _connector(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}])}
    )
    conn._handle_clear_passcode({"device_id": "77", "device_type": "mobile"})
    row = conn._captured["ar"].get_data()[0]
    assert set(row.keys()) == _manifest_data_leaves("clear_passcode")


def test_clear_passcode_not_enrolled_no_management_id_fails():
    # A mobile device that EXISTS but has no managementId (not MDM-enrolled) -> fail before
    # any POST, never target a null managementId. The all-MOBILE_REC mocks otherwise mask
    # this realistic input (an un-enrolled iPad). COMMANDS absent -> a stray POST would raise.
    client = _client_routing({MOBILE_BASIC: (phantom.APP_SUCCESS, {"id": "77", "name": "iPad"})})
    ar = ActionResult()
    ret, uuids, _mid = client.clear_passcode(ar, "77", "mobile")
    assert phantom.is_fail(ret)
    assert uuids is None
    assert ar.get_message() == consts.JAMF_ERR_NO_MANAGEMENT_ID.format(id="77", device_type="mobile")


def test_handle_clear_passcode_device_not_found_no_data_row():
    # A failed device-resolution lookup (e.g. 404 on the mobile-device GET) fails before any
    # POST and writes NO data row (COMMANDS absent from the routing map -> a stray POST raises).
    conn = _connector({MOBILE_BASIC: (phantom.APP_ERROR, None)}, errors={MOBILE_BASIC: "HTTP 404 - not found"})
    ret = conn._handle_clear_passcode({"device_id": "77", "device_type": "mobile"})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert ar.get_data() == []


# ----- the escrowed unlock token -----


def test_clear_passcode_sends_the_escrowed_unlock_token():
    cap = {}
    client = _client_routing(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}])},
        capture=cap,
    )
    ret, uuids, _ = client.clear_passcode(ActionResult(), "77")
    assert ret == phantom.APP_SUCCESS and uuids == ["00000000-0000-4000-8000-000000000001"]
    assert cap[COMMANDS]["json"]["commandData"] == {"commandType": "CLEAR_PASSCODE", "unlockToken": UNLOCK_TOKEN}


@pytest.mark.parametrize(
    "detail",
    [{"id": "77"}, {"ios": None}, {"ios": {"unlockToken": None}}, {"ios": {"unlockToken": "  "}}, {"ios": {"unlockToken": 5}}],
)
def test_clear_passcode_without_an_escrowed_token_sends_nothing(detail):
    cap = {}
    client = _client_routing({MOBILE_DETAIL: (phantom.APP_SUCCESS, detail), MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC)}, capture=cap)
    ar = ActionResult()
    ret, uuids, _ = client.clear_passcode(ar, "77")
    assert ret == phantom.APP_ERROR and uuids is None
    assert ar.get_message() == consts.JAMF_ERR_CLEAR_PASSCODE_NO_UNLOCK_TOKEN.format(id="77")
    assert COMMANDS not in cap


@pytest.mark.parametrize("detail", [[], None, "<html>oops</html>"])
def test_clear_passcode_with_an_unreadable_detail_body_says_so_and_sends_nothing(detail):
    # A non-object 2xx body says nothing about the token - don't claim "no escrowed token".
    cap = {}
    client = _client_routing({MOBILE_DETAIL: (phantom.APP_SUCCESS, detail), MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC)}, capture=cap)
    ar = ActionResult()
    ret, uuids, _ = client.clear_passcode(ar, "77")
    assert ret == phantom.APP_ERROR and uuids is None
    assert ar.get_message() == consts.JAMF_ERR_CLEAR_PASSCODE_UNREADABLE_DETAIL.format(id="77")
    assert COMMANDS not in cap


def test_clear_passcode_detail_read_failure_sends_nothing():
    cap = {}
    client = _client_routing({MOBILE_DETAIL: (phantom.APP_ERROR, None)}, errors={MOBILE_DETAIL: "HTTP 404 - not found"}, capture=cap)
    ar = ActionResult()
    ret, uuids, mid = client.clear_passcode(ar, "77")
    assert ret == phantom.APP_ERROR and uuids is None and mid is None
    assert "HTTP 404" in ar.get_message()
    assert COMMANDS not in cap


@pytest.mark.parametrize(
    "commands",
    [(phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}]), (phantom.APP_ERROR, None)],
)
def test_the_unlock_token_never_reaches_the_result(commands):
    conn = _connector({MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: commands}, errors={COMMANDS: "HTTP 400 - rejected"})
    conn._handle_clear_passcode({"device_id": "77"})
    ar = conn._captured["ar"]
    dumped = json.dumps([ar.get_message(), ar.get_data(), ar.get_summary(), ar.get_param()], default=str)
    assert UNLOCK_TOKEN not in dumped


def test_a_failure_message_that_echoes_the_token_is_redacted():
    client = _client_routing(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_ERROR, None)},
        errors={COMMANDS: f"HTTP 400 - invalid unlockToken {UNLOCK_TOKEN}"},
    )
    ar = ActionResult()
    ret, _, _ = client.clear_passcode(ar, "77")
    assert ret == phantom.APP_ERROR
    assert UNLOCK_TOKEN not in ar.get_message() and consts.REDACTED in ar.get_message()
