# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `send custom MDM command` action (#53) - the generic escape hatch.

send custom mdm command queues ANY MdmCommandType via POST /pro/v2/mdm/commands, reusing the
shared send_mdm_command engine (resolve managementId -> POST commandType + commandData). MDM
commands are QUEUED, not synchronous, so the result reports the queued UUID(s), never "done".

Safety guardrails this action adds on top of the engine (THIS connector's policy - a decided
two-tier gate, see the action verbose / consts):
  - command_type is validated against the MdmCommandType enum (Jamf Pro API v11.29.0) before any
    API call - an unknown/typo'd value is rejected, never forwarded.
  - a BLOCKED command_type (ERASE_DEVICE) is rejected outright, before the confirm-gate, so even
    confirm=true cannot send it through this generic action (use the dedicated wipe action, #7).
  - a confirm-gated command_type (CLEAR_PASSCODE / CLEAR_RESTRICTIONS_PASSWORD / DELETE_USER /
    LOG_OUT_USER / SET_AUTO_ADMIN_PASSWORD / SHUT_DOWN_DEVICE / RESTART_DEVICE) requires an
    explicit truthy `confirm`. BLOCKED and gated are disjoint sets.
  - command_data (optional) is a JSON object string the handler parses; a non-object / invalid
    JSON is rejected loudly. It is merged into commandData (commandType always wins).
Uses the phantom/requests stubs from conftest.py.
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


def _no_api_connector():
    """A connector whose client raises if any API call is attempted - for up-front rejections."""
    conn = JamfConnector()
    conn._client = _client()
    conn._client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    captured = {}
    base_add = conn.add_action_result

    def _capture(ar):
        captured["ar"] = ar
        return base_add(ar)

    conn.add_action_result = _capture
    conn._captured = captured
    return conn


# ====================== client: send_custom_mdm_command ======================


def test_client_non_destructive_happy_path_posts_command_body():
    # A non-destructive command needs no confirm; assert the exact POST body the engine sends.
    cap = {}
    client = _client_routing(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}]),
        },
        capture=cap,
    )
    ret, uuids, mid = client.send_custom_mdm_command(ActionResult(), "234", "computer", "DEVICE_INFORMATION")
    assert ret == phantom.APP_SUCCESS
    assert uuids == ["00000000-0000-4000-8000-000000000001"] and mid == "MID-C"
    sent = cap[COMMANDS]
    assert sent["method"] == "post"
    assert sent["json"] == {
        "commandData": {"commandType": "DEVICE_INFORMATION"},
        "clientData": [{"managementId": "MID-C", "clientType": "COMPUTER"}],
    }


def test_client_unknown_command_type_rejected_no_api_call():
    # An unknown/typo'd command_type is rejected up front - the COMMANDS endpoint is absent
    # from the routing map, so a stray POST would raise.
    client = _client_routing({COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC)})
    ar = ActionResult()
    ret, uuids, mid = client.send_custom_mdm_command(ar, "234", "computer", "RESTART_DEVIC")
    assert phantom.is_fail(ret)
    assert uuids is None and mid is None
    assert "RESTART_DEVIC" in ar.get_message() and "not a recognized" in ar.get_message()


def test_client_destructive_without_confirm_rejected_no_api_call():
    # A confirm-gated command (SHUT_DOWN_DEVICE) is rejected without confirm, before any read/POST.
    client = _client_routing({})  # empty map: any API call would raise
    ar = ActionResult()
    ret, uuids, mid = client.send_custom_mdm_command(ar, "234", "computer", "SHUT_DOWN_DEVICE")
    assert phantom.is_fail(ret)
    assert uuids is None and mid is None
    assert ar.get_message() == consts.JAMF_ERR_CUSTOM_COMMAND_NEEDS_CONFIRM.format(command="SHUT_DOWN_DEVICE")


def test_client_gated_with_confirm_proceeds():
    # A confirm-gated command (SHUT_DOWN_DEVICE) WITH confirm=True proceeds to resolve + POST.
    cap = {}
    client = _client_routing(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000007"}]),
        },
        capture=cap,
    )
    ret, uuids, _mid = client.send_custom_mdm_command(ActionResult(), "234", "computer", "SHUT_DOWN_DEVICE", confirm=True)
    assert ret == phantom.APP_SUCCESS and uuids == ["00000000-0000-4000-8000-000000000007"]
    assert cap[COMMANDS]["json"]["commandData"] == {"commandType": "SHUT_DOWN_DEVICE"}


def test_client_erase_blocked_even_with_confirm_no_api_call():
    # ERASE_DEVICE is BLOCKED outright (before the confirm-gate): even confirm=True must NOT
    # resolve or POST - the empty routing map makes any API call raise.
    client = _client_routing({})
    ar = ActionResult()
    ret, uuids, mid = client.send_custom_mdm_command(ar, "234", "computer", "ERASE_DEVICE", confirm=True)
    assert phantom.is_fail(ret)
    assert uuids is None and mid is None
    assert ar.get_message() == consts.JAMF_ERR_CUSTOM_COMMAND_BLOCKED.format(command="ERASE_DEVICE")
    assert "#7" in ar.get_message()


def test_client_command_data_merged_command_type_wins():
    # Extra commandData fields are merged in; commandType always wins (a caller can't override it).
    cap = {}
    client = _client_routing(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-0000000000c1"}])},
        capture=cap,
    )
    ret, _uuids, _mid = client.send_custom_mdm_command(
        ActionResult(),
        "77",
        "mobile",
        "SETTINGS",
        command_data={"DeviceName": "loaner-01", "commandType": "EVIL"},
    )
    assert ret == phantom.APP_SUCCESS
    data = cap[COMMANDS]["json"]["commandData"]
    assert data == {"DeviceName": "loaner-01", "commandType": "SETTINGS"}  # commandType not overridable
    assert cap[COMMANDS]["json"]["clientData"][0]["clientType"] == "MOBILE_DEVICE"


def test_client_non_list_body_fails_not_false_queued():
    # The 201 must be an ARRAY. A non-list 2xx body means the command likely was NOT queued ->
    # fail loudly via the shared engine, not a false "queued".
    for body in (None, {}, "<html>error</html>"):
        client = _client_routing(
            {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_SUCCESS, body)},
        )
        ar = ActionResult()
        ret, uuids, mid = client.send_custom_mdm_command(ar, "234", "computer", "DEVICE_INFORMATION")
        assert phantom.is_fail(ret), f"body {body!r} should fail"
        assert uuids is None and mid == "MID-C"
        assert ar.get_message() == consts.JAMF_ERR_MDM_COMMAND_BAD_RESPONSE.format(
            command="DEVICE_INFORMATION", device_type="computer", id="234"
        )


def test_client_invalid_device_type_rejected_no_api_call():
    # A bad device_type reaches the engine, which rejects it before any API call (valid command).
    client = _client_routing({})  # empty map: any API call would raise
    ar = ActionResult()
    ret, _uuids, _mid = client.send_custom_mdm_command(ar, "1", "tablet", "DEVICE_INFORMATION")
    assert phantom.is_fail(ret)
    assert "tablet" in ar.get_message()


# ====================== handler ======================


def test_handle_non_destructive_happy_path():
    conn = _connector(
        {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}])}
    )
    ret = conn._handle_send_custom_mdm_command({"device_id": "234", "device_type": "computer", "command_type": "DEVICE_INFORMATION"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    rows = ar.get_data()
    assert rows == [
        {
            "command_uuid": "00000000-0000-4000-8000-000000000001",
            "command_type": "DEVICE_INFORMATION",
            "management_id": "MID-C",
            "device_id": "234",
            "device_type": "computer",
        }
    ]
    assert ar.get_summary()["total"] == 1
    msg = ar.get_message()
    assert "queued" in msg.lower() and "DEVICE_INFORMATION" in msg and "00000000-0000-4000-8000-000000000001" in msg


def test_handle_command_type_case_insensitive():
    # A lower/mixed-case command_type is normalized to upper-case so it still matches the enum.
    cap = {}
    conn = _connector(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-0000000000a1"}]),
        },
        capture=cap,
    )
    ret = conn._handle_send_custom_mdm_command({"device_id": "234", "device_type": "computer", "command_type": "device_information"})
    assert ret == phantom.APP_SUCCESS
    assert cap[COMMANDS]["json"]["commandData"]["commandType"] == "DEVICE_INFORMATION"
    assert conn._captured["ar"].get_data()[0]["command_type"] == "DEVICE_INFORMATION"


def test_handle_default_device_type_is_computer():
    # device_type omitted -> defaults to computer.
    cap = {}
    conn = _connector(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-0000000000a1"}]),
        },
        capture=cap,
    )
    ret = conn._handle_send_custom_mdm_command({"device_id": "234", "command_type": "DEVICE_INFORMATION"})
    assert ret == phantom.APP_SUCCESS
    assert conn._captured["ar"].get_data()[0]["device_type"] == "computer"
    assert cap[COMMANDS]["json"]["clientData"][0]["clientType"] == "COMPUTER"


def test_handle_unknown_command_type_rejected_no_api_call():
    conn = _no_api_connector()
    ret = conn._handle_send_custom_mdm_command({"device_id": "234", "device_type": "computer", "command_type": "BOGUS_COMMAND"})
    assert phantom.is_fail(ret)
    assert "BOGUS_COMMAND" in conn._captured["ar"].get_message()
    assert conn._captured["ar"].get_data() == []


def test_handle_missing_command_type_rejected():
    conn = _no_api_connector()
    ret = conn._handle_send_custom_mdm_command({"device_id": "234", "device_type": "computer", "command_type": "   "})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_CUSTOM_COMMAND_REQUIRED


def test_handle_missing_device_id_rejected():
    conn = _no_api_connector()
    ret = conn._handle_send_custom_mdm_command({"device_id": "  ", "command_type": "DEVICE_INFORMATION"})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_DEVICE_ID


def test_handle_erase_without_confirm_blocked_no_api_call():
    # ERASE_DEVICE is BLOCKED outright now - rejected with the BLOCKED message (not NEEDS_CONFIRM),
    # no API call.
    conn = _no_api_connector()
    ret = conn._handle_send_custom_mdm_command({"device_id": "234", "device_type": "computer", "command_type": "ERASE_DEVICE"})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_CUSTOM_COMMAND_BLOCKED.format(command="ERASE_DEVICE")
    assert conn._captured["ar"].get_data() == []


def test_handle_erase_with_confirm_string_still_blocked():
    # confirm="true" must NOT unblock ERASE_DEVICE - it is blocked outright, no API call.
    conn = _no_api_connector()
    ret = conn._handle_send_custom_mdm_command(
        {"device_id": "234", "device_type": "computer", "command_type": "ERASE_DEVICE", "confirm": "true"}
    )
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_CUSTOM_COMMAND_BLOCKED.format(command="ERASE_DEVICE")
    assert "#7" in conn._captured["ar"].get_message()
    assert conn._captured["ar"].get_data() == []


def test_handle_erase_with_confirm_bool_still_blocked():
    # confirm=True (real bool) must NOT unblock ERASE_DEVICE either - blocked outright, no API call.
    conn = _no_api_connector()
    ret = conn._handle_send_custom_mdm_command({"device_id": "234", "device_type": "computer", "command_type": "ERASE_DEVICE", "confirm": True})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_CUSTOM_COMMAND_BLOCKED.format(command="ERASE_DEVICE")
    assert conn._captured["ar"].get_data() == []


def test_handle_gated_with_confirm_proceeds():
    # A confirm-gated command (SHUT_DOWN_DEVICE) WITH confirm=true proceeds to resolve + POST.
    cap = {}
    conn = _connector(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000007"}]),
        },
        capture=cap,
    )
    ret = conn._handle_send_custom_mdm_command(
        {"device_id": "234", "device_type": "computer", "command_type": "SHUT_DOWN_DEVICE", "confirm": True}
    )
    assert ret == phantom.APP_SUCCESS
    assert cap[COMMANDS]["json"]["commandData"] == {"commandType": "SHUT_DOWN_DEVICE"}
    assert conn._captured["ar"].get_data()[0]["command_type"] == "SHUT_DOWN_DEVICE"


def test_handle_command_data_parsed_and_merged():
    # command_data supplied as a JSON STRING (how SOAR passes it) is parsed + merged.
    cap = {}
    conn = _connector(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-0000000000c1"}])},
        capture=cap,
    )
    ret = conn._handle_send_custom_mdm_command(
        {
            "device_id": "77",
            "device_type": "mobile",
            "command_type": "SETTINGS",
            "command_data": '{"DeviceName": "loaner-01"}',
        }
    )
    assert ret == phantom.APP_SUCCESS
    assert cap[COMMANDS]["json"]["commandData"] == {"DeviceName": "loaner-01", "commandType": "SETTINGS"}


def test_handle_invalid_command_data_json_rejected_no_api_call():
    conn = _no_api_connector()
    ret = conn._handle_send_custom_mdm_command(
        {
            "device_id": "234",
            "device_type": "computer",
            "command_type": "SETTINGS",
            "command_data": "{not valid json",
        }
    )
    assert phantom.is_fail(ret)
    assert "command_data is not valid JSON" in conn._captured["ar"].get_message()
    assert conn._captured["ar"].get_data() == []


def test_handle_command_data_non_object_rejected_no_api_call():
    # A JSON array / scalar is valid JSON but not a commandData object -> rejected loudly.
    for bad in ("[1, 2, 3]", '"a string"', "42"):
        conn = _no_api_connector()
        ret = conn._handle_send_custom_mdm_command(
            {
                "device_id": "234",
                "device_type": "computer",
                "command_type": "SETTINGS",
                "command_data": bad,
            }
        )
        assert phantom.is_fail(ret), f"command_data {bad!r} should be rejected"
        assert "must be a JSON object" in conn._captured["ar"].get_message()


def test_handle_blank_command_data_is_ignored():
    # A blank/whitespace command_data means "no extra fields" - not a parse error.
    cap = {}
    conn = _connector(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-0000000000a1"}]),
        },
        capture=cap,
    )
    ret = conn._handle_send_custom_mdm_command(
        {
            "device_id": "234",
            "device_type": "computer",
            "command_type": "DEVICE_INFORMATION",
            "command_data": "   ",
        }
    )
    assert ret == phantom.APP_SUCCESS
    assert cap[COMMANDS]["json"]["commandData"] == {"commandType": "DEVICE_INFORMATION"}


def test_handle_non_list_body_loud_fail():
    # A non-list 2xx body fails loudly through the handler (no false-success row).
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_SUCCESS, None)})
    ret = conn._handle_send_custom_mdm_command({"device_id": "234", "device_type": "computer", "command_type": "DEVICE_INFORMATION"})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_data() == []


def test_handle_surfaces_permission_failure_403():
    # 403 on the command POST (role lacks the Send MDM command privilege) -> action fails.
    conn = _connector(
        {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_ERROR, None)},
        errors={COMMANDS: "Jamf Pro API error: HTTP 403 - Forbidden"},
    )
    ret = conn._handle_send_custom_mdm_command({"device_id": "234", "device_type": "computer", "command_type": "DEVICE_INFORMATION"})
    assert phantom.is_fail(ret)
    assert "403" in conn._captured["ar"].get_message()


def test_handle_device_not_found_fails_no_data_row():
    # Pre-resolution failure (404 on the inventory-detail lookup): fails before any POST, no row.
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_ERROR, None)}, errors={COMPUTER_DETAIL: "HTTP 404 - not found"})
    ret = conn._handle_send_custom_mdm_command({"device_id": "234", "device_type": "computer", "command_type": "DEVICE_INFORMATION"})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_data() == []


def test_handle_multi_uuid_one_row_each():
    conn = _connector(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}, {"id": "00000000-0000-4000-8000-000000000002"}]),
        }
    )
    ret = conn._handle_send_custom_mdm_command({"device_id": "234", "device_type": "computer", "command_type": "DEVICE_INFORMATION"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    rows = ar.get_data()
    assert len(rows) == 2 and {r["command_uuid"] for r in rows} == {
        "00000000-0000-4000-8000-000000000001",
        "00000000-0000-4000-8000-000000000002",
    }
    assert ar.get_summary()["total"] == 2
    msg = ar.get_message()
    assert "00000000-0000-4000-8000-000000000001" in msg and "00000000-0000-4000-8000-000000000002" in msg


def test_handle_no_uuid_is_not_reported_as_queued():
    # A 201 with no command id can't be confirmed as queued -> a loud failure, never a false "queued".
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_SUCCESS, [])})
    ret = conn._handle_send_custom_mdm_command({"device_id": "234", "device_type": "computer", "command_type": "DEVICE_INFORMATION"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_ERROR
    assert ar.get_data() == []
    assert ar.get_message() == consts.JAMF_ERR_MDM_COMMAND_BAD_RESPONSE.format(command="DEVICE_INFORMATION", device_type="computer", id="234")
    assert "before retrying" in ar.get_message()


# ====================== enum / manifest contract ======================


def test_command_type_enum_matches_manifest_value_list():
    # The manifest command_type value_list must equal the consts enum tuple (so the UI dropdown
    # and the validator can't drift). Order-insensitive set compare.
    actions = json.loads(Path(MANIFEST).read_text())["actions"]
    action = next(a for a in actions if a["identifier"] == "send_custom_mdm_command")
    manifest_list = set(action["parameters"]["command_type"]["value_list"])
    assert manifest_list == set(consts.JAMF_MDM_COMMAND_TYPES)


def test_manifest_send_custom_mdm_command_matches_emitted_row():
    # The row is assembled inline in the handler (not a shared client normalizer), so pin the
    # manifest data.* leaves to the keys the handler emits.
    emitted = {"command_uuid", "command_type", "management_id", "device_id", "device_type"}
    assert _manifest_data_leaves("send_custom_mdm_command") == emitted


def test_blocked_and_destructive_sets_are_disjoint_and_in_enum():
    # Policy invariant: BLOCKED is checked before the confirm-gate, so a command must not be in
    # BOTH sets (else the gated branch is dead for it); and every gated/blocked member must be a
    # real MdmCommandType the enum (and the runtime) will accept.
    assert consts.JAMF_BLOCKED_COMMAND_TYPES
    assert not (consts.JAMF_BLOCKED_COMMAND_TYPES & consts.JAMF_DESTRUCTIVE_COMMAND_TYPES)
    enum = set(consts.JAMF_MDM_COMMAND_TYPES)
    assert consts.JAMF_BLOCKED_COMMAND_TYPES <= enum
    assert consts.JAMF_DESTRUCTIVE_COMMAND_TYPES <= enum
    # ERASE_DEVICE is the blocked one; the widened gated set must include the new members.
    assert "ERASE_DEVICE" in consts.JAMF_BLOCKED_COMMAND_TYPES
    assert {
        "DELETE_USER",
        "LOG_OUT_USER",
        "SET_AUTO_ADMIN_PASSWORD",
        "SHUT_DOWN_DEVICE",
        "RESTART_DEVICE",
    } <= consts.JAMF_DESTRUCTIVE_COMMAND_TYPES


def test_handle_every_blocked_command_rejected_even_with_confirm_data_driven():
    # Data-driven over the ACTUAL blocked set: each blocked command_type is rejected EVEN WITH
    # confirm=true, with NO API call (the block sits before the confirm-gate). Mirrors the gated-set
    # test - guards SET MEMBERSHIP so a future edit that drops a member from
    # JAMF_BLOCKED_COMMAND_TYPES (silently un-blocking it) is caught here.
    for cmd in consts.JAMF_BLOCKED_COMMAND_TYPES:
        for confirm in (True, "true", False):
            conn = _no_api_connector()
            ret = conn._handle_send_custom_mdm_command({"device_id": "234", "device_type": "computer", "command_type": cmd, "confirm": confirm})
            assert phantom.is_fail(ret), f"{cmd} should be blocked (confirm={confirm!r})"
            assert conn._captured["ar"].get_message() == consts.JAMF_ERR_CUSTOM_COMMAND_BLOCKED.format(command=cmd)
            assert conn._captured["ar"].get_data() == []


def test_handle_every_destructive_command_is_gated_data_driven():
    # Data-driven over the ACTUAL set: each destructive command_type is rejected without a
    # truthy confirm (no API call) AND proceeds with confirm. Guards SET MEMBERSHIP - if a
    # future edit drops a member from JAMF_DESTRUCTIVE_COMMAND_TYPES it silently un-gates a
    # destructive command, which the hard-coded ERASE_DEVICE-only tests would not catch.
    assert consts.JAMF_DESTRUCTIVE_COMMAND_TYPES  # the set is non-empty
    for cmd in consts.JAMF_DESTRUCTIVE_COMMAND_TYPES:
        # (a) no confirm -> rejected, no API call
        conn = _no_api_connector()
        ret = conn._handle_send_custom_mdm_command({"device_id": "234", "device_type": "computer", "command_type": cmd})
        assert phantom.is_fail(ret), f"{cmd} should be gated without confirm"
        assert conn._captured["ar"].get_message() == consts.JAMF_ERR_CUSTOM_COMMAND_NEEDS_CONFIRM.format(command=cmd)
        assert conn._captured["ar"].get_data() == []
        # (b) with confirm -> proceeds, POSTing this exact commandType
        cap = {}
        conn2 = _connector(
            {
                COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
                COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000008"}]),
            },
            capture=cap,
        )
        ret2 = conn2._handle_send_custom_mdm_command({"device_id": "234", "device_type": "computer", "command_type": cmd, "confirm": True})
        assert ret2 == phantom.APP_SUCCESS, f"{cmd} should proceed with confirm"
        assert cap[COMMANDS]["json"]["commandData"]["commandType"] == cmd


def test_is_truthy_is_fail_closed():
    # The destructive confirm-gate depends on _is_truthy being fail-CLOSED: only genuine truthy
    # values open it. A regression that let a falsey string through would un-gate every
    # destructive command, so pin the contract directly.
    t = JamfConnector._is_truthy
    for v in (True, "true", "True", "TRUE", " true ", "yes", "1", 1):
        assert t(v) is True, f"{v!r} should be truthy"
    for v in (False, "false", "False", "no", "off", "0", "", None, "2", "t"):
        assert t(v) is False, f"{v!r} should be falsey"


def test_handle_destructive_with_falsey_confirm_string_rejected():
    # A SOAR bool param can arrive as the string "false" - it must NOT open the confirm-gate
    # for a gated command (use SHUT_DOWN_DEVICE; ERASE_DEVICE is blocked regardless of confirm).
    conn = _no_api_connector()
    ret = conn._handle_send_custom_mdm_command(
        {"device_id": "234", "device_type": "computer", "command_type": "SHUT_DOWN_DEVICE", "confirm": "false"}
    )
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_CUSTOM_COMMAND_NEEDS_CONFIRM.format(command="SHUT_DOWN_DEVICE")
    assert conn._captured["ar"].get_data() == []


# ====================== handler: command_data secret redaction ======================


def test_handler_redacts_secret_in_command_data_but_sends_real_value():
    # command_data can carry a secret (e.g. a password for SET_AUTO_ADMIN_PASSWORD). The copy
    # stored in the run record must have the secret redacted, while the REAL value is still
    # sent on the wire (functionality preserved) and non-secret keys stay visible.
    cap = {}
    conn = _connector(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}]),
        },
        capture=cap,
    )
    status = conn._handle_send_custom_mdm_command(
        {
            "device_id": "234",
            "device_type": "computer",
            "command_type": "SET_AUTO_ADMIN_PASSWORD",
            "command_data": '{"password": "hunter2", "guid": "abc"}',  # pragma: allowlist secret
            "confirm": "true",
        }
    )
    assert status == phantom.APP_SUCCESS
    # Real secret WAS sent on the wire (redaction is storage-only, not functional).
    assert cap[COMMANDS]["json"]["commandData"]["password"] == "hunter2"  # pragma: allowlist secret
    # Stored run-record param has the secret redacted; the non-secret key stays.
    stored = json.loads(conn._captured["ar"].get_param()[consts.JAMF_PARAM_COMMAND_DATA])
    assert stored["password"] == consts.REDACTED
    assert stored["guid"] == "abc"


def test_handler_redacts_whole_command_data_when_not_parseable():
    # Unparseable command_data could hide a secret in a blob we can't key-redact -> the stored
    # copy redacts the whole value (the handler still rejects the bad input loudly, no API call).
    conn = _no_api_connector()
    status = conn._handle_send_custom_mdm_command(
        {
            "device_id": "234",
            "device_type": "computer",
            "command_type": "DEVICE_INFORMATION",
            "command_data": '{"password": "secret" NOT JSON',  # pragma: allowlist secret
        }
    )
    assert phantom.is_fail(status)
    assert conn._captured["ar"].get_param()[consts.JAMF_PARAM_COMMAND_DATA] == consts.REDACTED


def test_handler_redacts_nested_secret_in_command_data():
    # Redaction recurses into nested dicts/lists (command_data is an arbitrary escape hatch).
    # SET_AUTO_ADMIN_PASSWORD is confirm-gated, so without confirm it's rejected BEFORE any API
    # call - but the param was already stored (redacted) at handler entry.
    conn = _no_api_connector()
    conn._handle_send_custom_mdm_command(
        {
            "device_id": "234",
            "device_type": "computer",
            "command_type": "SET_AUTO_ADMIN_PASSWORD",
            "command_data": '{"outer": {"newPassword": "x"}, "creds": [{"pin": "1234"}], "keep": "ok"}',
        }
    )
    stored = json.loads(conn._captured["ar"].get_param()[consts.JAMF_PARAM_COMMAND_DATA])
    assert stored["outer"]["newPassword"] == consts.REDACTED  # nested dict
    assert stored["creds"][0]["pin"] == consts.REDACTED  # nested inside a list
    assert stored["keep"] == "ok"  # non-secret preserved
