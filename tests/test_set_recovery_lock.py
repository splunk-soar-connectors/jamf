# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `set recovery lock` action (#46).

SET_RECOVERY_LOCK rides the shared send_mdm_command engine (tested in test_restart_device.py)
with an extra `newPassword` commandData field: a value SETS the recovery-lock password, an
empty string CLEARS it. COMPUTER-ONLY (Recovery Lock is macOS Apple Silicon). Uses the
phantom/requests stubs from conftest.py - no SOAR platform needed.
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
COMMANDS = consts.JAMF_MDM_COMMANDS_ENDPOINT

COMPUTER_REC = {"id": "234", "general": {"name": "Mac", "managementId": "MID-C"}}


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


# ============================ engine: command_data merge ============================


def test_send_mdm_command_merges_extra_command_data():
    # The shared engine must merge extra commandData (newPassword) alongside commandType,
    # with commandType always winning.
    cap = {}
    client = _client_routing(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}]),
        },
        capture=cap,
    )
    ret, uuids, _mid = client.send_mdm_command(
        ActionResult(),
        "234",
        "computer",
        consts.JAMF_COMMAND_SET_RECOVERY_LOCK,
        command_data={"newPassword": "s3cret", "commandType": "IGNORED"},  # pragma: allowlist secret
    )
    assert ret == phantom.APP_SUCCESS and uuids == ["00000000-0000-4000-8000-000000000001"]
    assert cap[COMMANDS]["json"]["commandData"] == {"commandType": "SET_RECOVERY_LOCK", "newPassword": "s3cret"}  # pragma: allowlist secret
    assert cap[COMMANDS]["json"]["clientData"] == [{"managementId": "MID-C", "clientType": "COMPUTER"}]


def test_send_mdm_command_without_command_data_unchanged():
    # Omitting command_data still sends just the commandType (e.g. disable lost mode).
    cap = {}
    client = _client_routing(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-0000000000a1"}]),
        },
        capture=cap,
    )
    client.send_mdm_command(ActionResult(), "234", "computer", consts.JAMF_COMMAND_DISABLE_LOST_MODE)
    assert cap[COMMANDS]["json"]["commandData"] == {"commandType": "DISABLE_LOST_MODE"}


# ============================ handler: set ============================


def test_handle_set_recovery_lock_sets_password():
    cap = {}
    conn = _connector(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}]),
        },
        capture=cap,
    )
    ret = conn._handle_set_recovery_lock({"device_id": "234", "password": "s3cret"})  # pragma: allowlist secret
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    assert cap[COMMANDS]["json"]["commandData"]["newPassword"] == "s3cret"  # pragma: allowlist secret
    row = ar.get_data()[0]
    assert row == {
        "command_uuid": "00000000-0000-4000-8000-000000000001",
        "command_type": "SET_RECOVERY_LOCK",
        "management_id": "MID-C",
        "device_id": "234",
        "device_type": "computer",
        "cleared": False,
    }
    assert ar.get_summary()["cleared"] is False and ar.get_summary()["total"] == 1
    # the secret must never be echoed into the result row/summary/param/message
    assert "s3cret" not in json.dumps([ar.get_param(), ar.get_data(), ar.get_summary(), ar.get_message()])  # pragma: allowlist secret
    # pin the with-UUID success message template (drift guard on {id}/{uuids})
    assert ar.get_message() == consts.JAMF_SUCC_SET_RECOVERY_LOCK.format(id="234", uuids="00000000-0000-4000-8000-000000000001")


def test_handle_set_recovery_lock_password_redacted_in_stored_params():
    # The cleartext password must NOT be persisted in the action result's parameter block
    # (action_result.parameter), but the REAL value must still reach the command body.
    cap = {}
    conn = _connector(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}]),
        },
        capture=cap,
    )
    conn._handle_set_recovery_lock({"device_id": "234", "operation": "set", "password": "s3cret"})  # pragma: allowlist secret
    ar = conn._captured["ar"]
    # real password went to Jamf...
    assert cap[COMMANDS]["json"]["commandData"]["newPassword"] == "s3cret"  # pragma: allowlist secret
    # ...but the stored param is redacted, and the secret appears nowhere in the result
    assert ar._param.get("password") == consts.REDACTED
    assert "s3cret" not in json.dumps([ar._param, ar.get_data(), ar.get_summary(), ar.get_message()])  # pragma: allowlist secret


def test_handle_set_recovery_lock_clear_operation():
    # operation=clear sends newPassword="" (removes the lock) and ignores any supplied password.
    cap = {}
    conn = _connector(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000002"}]),
        },
        capture=cap,
    )
    ret = conn._handle_set_recovery_lock({"device_id": "234", "operation": "clear", "password": "ignored"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    assert cap[COMMANDS]["json"]["commandData"]["newPassword"] == ""  # cleared, supplied pw ignored
    assert ar.get_data()[0]["cleared"] is True
    assert ar.get_summary()["cleared"] is True
    # even an "ignored" password supplied on a clear must be redacted from the stored param
    # and absent from every part of the result (the realistic leak vector: paste a value, pick clear)
    assert ar.get_param().get("password") == consts.REDACTED
    assert "ignored" not in json.dumps([ar.get_param(), ar.get_data(), ar.get_summary(), ar.get_message()])


def test_handle_set_recovery_lock_clear_needs_no_password():
    # clear works with no password at all.
    cap = {}
    conn = _connector(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-0000000000c1"}]),
        },
        capture=cap,
    )
    ret = conn._handle_set_recovery_lock({"device_id": "234", "operation": "clear"})
    assert ret == phantom.APP_SUCCESS
    assert cap[COMMANDS]["json"]["commandData"]["newPassword"] == ""
    assert conn._captured["ar"].get_data()[0]["cleared"] is True


def test_handle_set_recovery_lock_set_is_default_operation():
    # operation omitted -> defaults to "set"; a password sets the lock, cleared=False.
    cap = {}
    conn = _connector(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000003"}]),
        },
        capture=cap,
    )
    ret = conn._handle_set_recovery_lock({"device_id": "234", "password": "s3cret"})  # pragma: allowlist secret
    assert ret == phantom.APP_SUCCESS
    assert cap[COMMANDS]["json"]["commandData"]["newPassword"] == "s3cret"  # pragma: allowlist secret
    assert conn._captured["ar"].get_data()[0]["cleared"] is False


def test_handle_set_recovery_lock_no_uuid_is_not_reported_as_queued():
    # A 201 with no command id can't be confirmed as queued -> a loud failure, never a false "queued".
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_SUCCESS, [])})
    ret = conn._handle_set_recovery_lock({"device_id": "234", "password": "x"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_ERROR
    assert ar.get_data() == []
    assert ar.get_message() == consts.JAMF_ERR_MDM_COMMAND_BAD_RESPONSE.format(
        command=consts.JAMF_COMMAND_SET_RECOVERY_LOCK, device_type="computer", id="234"
    )
    assert "before retrying" in ar.get_message()


# ============================ handler: guards ============================


def test_handle_set_recovery_lock_missing_device_id():
    conn = _connector({})
    ret = conn._handle_set_recovery_lock({"password": "x"})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_DEVICE_ID


def test_handle_set_recovery_lock_set_without_password_rejected_before_api():
    # operation=set (default) with no/blank password is rejected with NO API call - we must
    # never send newPassword="" on a set (that would CLEAR the lock, the opposite of intent).
    for params in ({"device_id": "234"}, {"device_id": "234", "password": ""}, {"device_id": "234", "operation": "set"}):
        conn = _connector({})  # empty -> any API call raises
        ret = conn._handle_set_recovery_lock(params)
        ar = conn._captured["ar"]
        assert phantom.is_fail(ret), f"params {params!r} should fail"
        assert ar.get_message() == consts.JAMF_ERR_RECOVERY_PASSWORD_REQUIRED
        assert ar.get_data() == []


def test_handle_set_recovery_lock_invalid_operation_rejected_before_api():
    conn = _connector({})
    ret = conn._handle_set_recovery_lock({"device_id": "234", "operation": "wipe", "password": "x"})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert ar.get_message() == consts.JAMF_ERR_RECOVERY_INVALID_OPERATION.format(operation="wipe", allowed=", ".join(consts.RECOVERY_OP_VALUES))
    assert ar.get_data() == []


def test_handle_set_recovery_lock_clear_is_case_insensitive():
    # operation normalizes case ("CLEAR" -> clear).
    cap = {}
    conn = _connector(
        {
            COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-0000000000c1"}]),
        },
        capture=cap,
    )
    ret = conn._handle_set_recovery_lock({"device_id": "234", "operation": "CLEAR"})
    assert ret == phantom.APP_SUCCESS and cap[COMMANDS]["json"]["commandData"]["newPassword"] == ""


def test_handle_set_recovery_lock_mobile_rejected_before_api():
    # Computer-only: an explicit mobile device_type fails up front with no API call.
    conn = _connector({})
    ret = conn._handle_set_recovery_lock({"device_id": "234", "password": "x", "device_type": "mobile"})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert ar.get_message() == consts.JAMF_ERR_RECOVERY_LOCK_COMPUTER_ONLY.format(device_type="mobile")
    assert ar.get_data() == []


def test_handle_set_recovery_lock_mixed_case_computer_ok():
    # "Computer" normalizes and is accepted (the lowercase-keyed guard must not reject it).
    conn = _connector(
        {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-0000000000c1"}])}
    )
    ret = conn._handle_set_recovery_lock({"device_id": "234", "password": "x", "device_type": "Computer"})
    assert ret == phantom.APP_SUCCESS
    assert conn._captured["ar"].get_data()[0]["device_type"] == "computer"


def test_handle_set_recovery_lock_surfaces_permission_failure():
    conn = _connector(
        {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_ERROR, None)},
        errors={COMMANDS: "Jamf Pro API error: HTTP 403 - Forbidden"},
    )
    ret = conn._handle_set_recovery_lock({"device_id": "234", "password": "x"})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert "403" in ar.get_message()
    assert ar.get_data() == []  # fatal failure writes no row


def test_handle_set_recovery_lock_failure_message_never_echoes_the_password():
    # Mirrors clear passcode's unlockToken scrub: Jamf's reply is quoted in the message.
    conn = _connector(
        {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_ERROR, None)},
        errors={COMMANDS: "Jamf Pro API error: HTTP 400 - invalid newPassword 's3cret-pw'"},  # pragma: allowlist secret
    )
    ret = conn._handle_set_recovery_lock({"device_id": "234", "password": "s3cret-pw"})  # pragma: allowlist secret
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert "s3cret-pw" not in ar.get_message()
    assert consts.REDACTED in ar.get_message() and "HTTP 400" in ar.get_message()


# ============================ manifest-contract drift guard ============================


def test_manifest_set_recovery_lock_matches_emitted_row():
    conn = _connector(
        {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}])}
    )
    conn._handle_set_recovery_lock({"device_id": "234", "password": "x"})
    row = conn._captured["ar"].get_data()[0]
    assert set(row.keys()) == _manifest_data_leaves("set_recovery_lock")
