# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `disable lost mode` action (#49).

disable lost mode is the mobile-only reversal of enable lost mode (#45): it reuses the
shared send_mdm_command engine with the DISABLE_LOST_MODE commandType and, unlike enable,
sends NO extra commandData fields. The engine itself (managementId resolution, the
non-list-body guard, the actionable 4xx/5xx failure message) is covered in
test_restart_device.py / test_enable_lost_mode.py; this file focuses on the handler: the
mobile-only guard, the queued reporting (one row per UUID + NO_UUID fallback), the
per-UUID fan-out, and the manifest-contract guard. Uses the phantom/requests stubs from
conftest.py - never touches a live tenant.
"""

import json
import os
from pathlib import Path

import phantom.app as phantom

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


def test_handle_disable_lost_mode_happy_path():
    conn = _connector(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}])}
    )
    ret = conn._handle_disable_lost_mode({"device_id": "77"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    rows = ar.get_data()
    assert len(rows) == 1
    assert rows[0] == {
        "command_uuid": "00000000-0000-4000-8000-000000000001",
        "command_type": "DISABLE_LOST_MODE",
        "management_id": "MID-M",
        "device_id": "77",
        "device_type": "mobile",
    }
    assert ar.get_summary()["total"] == 1
    assert "00000000-0000-4000-8000-000000000001" in ar.get_message()
    assert "queued" in ar.get_message().lower()  # async contract: queued, never "disabled"


def test_disable_lost_mode_sends_no_command_data():
    # Unlike enable, disable carries NO extra commandData fields - just the commandType,
    # targeting the resolved managementId with clientType MOBILE_DEVICE.
    capture = {}
    conn = _connector(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}])},
        capture=capture,
    )
    conn._handle_disable_lost_mode({"device_id": "77"})
    body = capture[COMMANDS]["json"]
    assert capture[COMMANDS]["method"] == "post"
    assert body["commandData"] == {"commandType": "DISABLE_LOST_MODE"}
    assert body["clientData"] == [{"managementId": "MID-M", "clientType": "MOBILE_DEVICE"}]


def test_disable_lost_mode_rejects_non_mobile():
    # Mobile-only: an explicit computer device_type is rejected before any API call
    # (empty `responses` means a stray request would raise).
    conn = _connector({})
    ret = conn._handle_disable_lost_mode({"device_id": "77", "device_type": "computer"})
    assert phantom.is_fail(ret)
    assert "mobile" in conn._captured["ar"].get_message().lower()


def test_disable_lost_mode_default_device_type_is_mobile():
    conn = _connector(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}])}
    )
    ret = conn._handle_disable_lost_mode({"device_id": "77"})
    assert ret == phantom.APP_SUCCESS
    assert conn._captured["ar"].get_data()[0]["device_type"] == "mobile"


def test_disable_lost_mode_mixed_case_mobile_accepted():
    # The handler guard lowercases device_type before comparing, so "Mobile" passes and the
    # emitted row carries the normalized "mobile" (matches the manifest contract).
    conn = _connector(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}])}
    )
    ret = conn._handle_disable_lost_mode({"device_id": "77", "device_type": "Mobile"})
    assert ret == phantom.APP_SUCCESS
    assert conn._captured["ar"].get_data()[0]["device_type"] == "mobile"


def test_disable_lost_mode_multi_uuid_fans_out_rows_and_summary():
    # This handler's own per-UUID loop + ", ".join -> summary.command_uuids.
    conn = _connector(
        {
            MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC),
            COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000005"}, {"id": "00000000-0000-4000-8000-000000000006"}]),
        }
    )
    ret = conn._handle_disable_lost_mode({"device_id": "77"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    assert [r["command_uuid"] for r in ar.get_data()] == ["00000000-0000-4000-8000-000000000005", "00000000-0000-4000-8000-000000000006"]
    assert ar.get_summary()["total"] == 2
    assert ar.get_summary()["command_uuids"] == "00000000-0000-4000-8000-000000000005, 00000000-0000-4000-8000-000000000006"
    assert "00000000-0000-4000-8000-000000000005, 00000000-0000-4000-8000-000000000006" in ar.get_message()


def test_disable_lost_mode_no_uuid_is_not_reported_as_queued():
    # A 201 with no command id can't be confirmed as queued -> a loud failure, never a false "queued".
    conn = _connector({MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [])})
    ret = conn._handle_disable_lost_mode({"device_id": "77"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_ERROR
    assert ar.get_data() == []
    assert ar.get_message() == consts.JAMF_ERR_MDM_COMMAND_BAD_RESPONSE.format(
        command=consts.JAMF_COMMAND_DISABLE_LOST_MODE, device_type="mobile", id="77"
    )
    assert "before retrying" in ar.get_message()


def test_disable_lost_mode_missing_device_id():
    conn = _connector({})
    ret = conn._handle_disable_lost_mode({"device_id": "  "})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_DEVICE_ID


def test_disable_lost_mode_absent_device_id_key():
    # A fully ABSENT device_id key (not just blank) is rejected via the `or ""` coalesce -
    # a distinct path from the .strip()-to-empty case above (#40 precedent treats it so).
    conn = _connector({})
    ret = conn._handle_disable_lost_mode({})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_DEVICE_ID


def test_disable_lost_mode_resolve_failure_writes_no_data():
    # If managementId resolution fails (device not found), the handler must return the
    # engine error BEFORE building any row - never a false "queued". COMMANDS is absent
    # from `responses`, so a regression that fell through to the POST would raise.
    conn = _connector({MOBILE_BASIC: (phantom.APP_ERROR, None)}, errors={MOBILE_BASIC: "device 77 not found"})
    ret = conn._handle_disable_lost_mode({"device_id": "77"})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_data() == []  # no data row written on resolve failure


def test_disable_lost_mode_surfaces_permission_failure():
    # A rejected POST keeps the raw HTTP status AND adds actionable context (the shared
    # engine's JAMF_ERR_MDM_COMMAND_FAILED), never a false "queued".
    conn = _connector(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_ERROR, None)},
        errors={COMMANDS: "Jamf Pro API error: HTTP 403 - Forbidden"},
    )
    ret = conn._handle_disable_lost_mode({"device_id": "77"})
    assert phantom.is_fail(ret)
    msg = conn._captured["ar"].get_message()
    assert "403" in msg  # original detail preserved
    assert "capability" in msg.lower()  # actionable context added (gateway capability, not a Jamf Pro privilege)
    assert "queued" not in msg.lower()  # no false success


def test_manifest_disable_lost_mode_matches_emitted_row():
    conn = _connector(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMANDS: (phantom.APP_SUCCESS, [{"id": "00000000-0000-4000-8000-000000000001"}])}
    )
    conn._handle_disable_lost_mode({"device_id": "77"})
    row = conn._captured["ar"].get_data()[0]
    assert set(row.keys()) == _manifest_data_leaves("disable_lost_mode")
