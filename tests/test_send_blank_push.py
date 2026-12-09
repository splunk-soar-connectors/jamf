# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `send blank push` action (#52).

A blank push is a no-op MDM wake via the dedicated /pro/v2/mdm/blank-push endpoint
(NOT a commandType on /mdm/commands). Success is INVERTED: the 200 body's errorUuids
lists only the devices that errored, so success = our managementId is absent from it.
Reuses the shared _resolve_management_id engine (tested in test_restart_device.py).
Uses the phantom/requests stubs from conftest.py - no SOAR platform needed.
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
BLANK_PUSH = consts.JAMF_MDM_BLANK_PUSH_ENDPOINT
MOBILE_BASIC = consts.JAMF_MOBILE_DEVICE_ENDPOINT.format(id="77")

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


def _connector(responses, errors=None):
    conn = JamfConnector()
    conn._client = _client_routing(responses, errors=errors)
    captured = {}
    base_add = conn.add_action_result

    def _capture(ar):
        captured["ar"] = ar
        return base_add(ar)

    conn.add_action_result = _capture
    conn._captured = captured
    return conn


# ============================ client: send_blank_push ============================


def test_send_blank_push_success_empty_error_list():
    cap = {}
    client = _client_routing(
        {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), BLANK_PUSH: (phantom.APP_SUCCESS, {"errorUuids": []})},
        capture=cap,
    )
    ret, errored, mid = client.send_blank_push(ActionResult(), "234", "computer")
    assert ret == phantom.APP_SUCCESS and errored is False and mid == "MID-C"
    assert cap[BLANK_PUSH]["json"] == {"clientManagementIds": ["MID-C"]}


def test_send_blank_push_errored_when_mid_in_error_list():
    client = _client_routing(
        {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), BLANK_PUSH: (phantom.APP_SUCCESS, {"errorUuids": ["MID-C"]})},
    )
    ret, errored, _mid = client.send_blank_push(ActionResult(), "234", "computer")
    assert ret == phantom.APP_SUCCESS and errored is True


def test_send_blank_push_other_device_error_is_not_ours():
    # errorUuids carries a DIFFERENT id -> our push did not error.
    client = _client_routing(
        {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), BLANK_PUSH: (phantom.APP_SUCCESS, {"errorUuids": ["OTHER"]})},
    )
    ret, errored, _mid = client.send_blank_push(ActionResult(), "234", "computer")
    assert ret == phantom.APP_SUCCESS and errored is False


def test_send_blank_push_non_dict_body_fails_not_false_success():
    # A non-dict 200 (empty body / non-JSON string / HTML gateway page) must FAIL, not be
    # read as "absent from errorUuids = success" — else an unconfirmable push reports success.
    for body in ("", None, []):
        client = _client_routing(
            {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), BLANK_PUSH: (phantom.APP_SUCCESS, body)},
        )
        ret, errored, mid = client.send_blank_push(ActionResult(), "234", "computer")
        assert phantom.is_fail(ret), f"body {body!r} should fail"
        assert errored is None and mid == "MID-C"


def test_send_blank_push_mobile_mixed_case_normalizes():
    # blank push has its OWN device_type guard/lowercasing (not the shared engine's), so
    # exercise a mixed-case mobile type end to end: it must resolve via the mobile endpoint.
    cap = {}
    client = _client_routing(
        {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), BLANK_PUSH: (phantom.APP_SUCCESS, {"errorUuids": []})},
        capture=cap,
    )
    ret, errored, mid = client.send_blank_push(ActionResult(), "77", "MOBILE")
    assert ret == phantom.APP_SUCCESS and errored is False and mid == "MID-M"
    assert cap[BLANK_PUSH]["json"] == {"clientManagementIds": ["MID-M"]}


def test_send_blank_push_dict_missing_errorUuids_fails_loudly():
    # errorUuids is a REQUIRED field on BlankPushResponse (Jamf v11.29.0). A 200 dict that
    # lacks it (an error envelope / future key rename) is malformed, not a legitimate
    # success — fail loudly rather than let `mid in []` collapse to a false "push sent".
    for body in ({}, {"someOtherKey": 1}, {"errorUuids": "not-a-list"}):
        client = _client_routing(
            {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), BLANK_PUSH: (phantom.APP_SUCCESS, body)},
        )
        ar = ActionResult()
        ret, errored, mid = client.send_blank_push(ar, "234", "computer")
        assert phantom.is_fail(ret), f"body {body!r} should fail"
        assert errored is None and mid == "MID-C"
        assert ar.get_message() == consts.JAMF_ERR_BLANK_PUSH_BAD_RESPONSE.format(device_type="computer", id="234")


def test_send_blank_push_invalid_device_type():
    client = _client()
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    ret, errored, mid = client.send_blank_push(ActionResult(), "1", "tablet")
    assert phantom.is_fail(ret) and errored is None and mid is None


def test_send_blank_push_resolve_failure_short_circuits():
    client = _client_routing({COMPUTER_DETAIL: (phantom.APP_ERROR, None)}, errors={COMPUTER_DETAIL: "HTTP 404"})
    ret, errored, mid = client.send_blank_push(ActionResult(), "234", "computer")
    assert phantom.is_fail(ret) and errored is None and mid is None


def test_send_blank_push_post_failure_returns_management_id():
    # POST fails AFTER a successful resolve -> management_id is returned (so the caller can
    # record which device was targeted), errored is None. Mirrors send_mdm_command.
    client = _client_routing(
        {COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), BLANK_PUSH: (phantom.APP_ERROR, None)},
        errors={BLANK_PUSH: "HTTP 503 - Service Unavailable"},
    )
    ret, errored, mid = client.send_blank_push(ActionResult(), "234", "computer")
    assert phantom.is_fail(ret) and errored is None and mid == "MID-C"


# ============================ handler ============================


def test_handle_blank_push_success():
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), BLANK_PUSH: (phantom.APP_SUCCESS, {"errorUuids": []})})
    ret = conn._handle_send_blank_push({"device_id": "234", "device_type": "computer"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    assert ar.get_data()[0] == {"management_id": "MID-C", "errored": False, "device_id": "234", "device_type": "computer"}
    assert ar.get_summary()["errored"] is False


def test_handle_blank_push_errored_fails_action():
    # Jamf reported our device errored -> the action must FAIL, not report a false success,
    # AND still leave the full evidence row + summary.errored for a playbook to branch on.
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), BLANK_PUSH: (phantom.APP_SUCCESS, {"errorUuids": ["MID-C"]})})
    ret = conn._handle_send_blank_push({"device_id": "234", "device_type": "computer"})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert ar.get_message() == consts.JAMF_ERR_BLANK_PUSH_FAILED.format(id="234", device_type="computer")
    # full evidence row recorded despite the failure (these are the fields a playbook reads)
    assert ar.get_data()[0] == {"management_id": "MID-C", "errored": True, "device_id": "234", "device_type": "computer"}
    assert ar.get_summary()["errored"] is True


def test_handle_blank_push_default_device_type_is_computer():
    # device_type omitted -> the handler defaults to computer -> resolves via computer endpoint
    # and records "computer" in the row.
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), BLANK_PUSH: (phantom.APP_SUCCESS, {"errorUuids": []})})
    ret = conn._handle_send_blank_push({"device_id": "234"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    assert ar.get_data()[0]["device_type"] == "computer"


def test_handle_blank_push_missing_device_id():
    conn = _connector({})
    ret = conn._handle_send_blank_push({})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_DEVICE_ID


# ============================ manifest-contract drift guard ============================


def test_manifest_blank_push_matches_emitted_row():
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_REC), BLANK_PUSH: (phantom.APP_SUCCESS, {"errorUuids": []})})
    conn._handle_send_blank_push({"device_id": "234", "device_type": "computer"})
    row = conn._captured["ar"].get_data()[0]
    assert set(row.keys()) == _manifest_data_leaves("send_blank_push")


def test_manifest_documents_the_gateway_capability():
    """Through the gateway, blank push needs device-actions:execute (x-required-privileges on
    POST /v2/mdm/blank-push in the gateway's Jamf Pro spec; live-verified 2026-10-15).

    Blank push was once documented with the wrong Jamf Pro privilege, and a 403 never names
    what's missing - so the verbose must name the capability, and must not send customers
    looking for a Jamf Pro API Role privilege the gateway doesn't use."""
    action = next(a for a in json.loads(Path(MANIFEST).read_text())["actions"] if a["action"] == "send blank push")
    verbose = action["verbose"]
    assert "device-actions:execute" in verbose
    assert "MDM command information in Jamf Pro API" not in verbose
