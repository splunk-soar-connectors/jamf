# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `flush mdm commands` action (#50).

Flushes a device's pending/failed MDM command queue. Classic-API ONLY (the Jamf Pro API
has no equivalent), via DELETE /proclassic/commandflush/{type}/id/{id}/status/{status} —
the Classic path uses the Jamf integer ID, not the managementId, so there's no
managementId resolution. Uses the phantom/requests stubs from conftest.py.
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
            capture[endpoint] = {"method": method}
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


# ============================ client: flush_command_queue ============================


def test_flush_command_queue_computer_endpoint_and_method():
    cap = {}
    ep = consts.JAMF_COMMAND_FLUSH_ENDPOINT.format(id_type="computers", id="234", status="Pending+Failed")
    client = _client_routing({ep: (phantom.APP_SUCCESS, {"commandUuids": []})}, capture=cap)
    ret, ok = client.flush_command_queue(ActionResult(), "234", "computer", "Pending+Failed")
    assert ret == phantom.APP_SUCCESS and ok is True
    assert cap[ep]["method"] == "delete"


def test_flush_command_queue_mobile_uses_mobiledevices_path():
    ep = consts.JAMF_COMMAND_FLUSH_ENDPOINT.format(id_type="mobiledevices", id="77", status="Failed")
    client = _client_routing({ep: (phantom.APP_SUCCESS, {})})
    ret, ok = client.flush_command_queue(ActionResult(), "77", "mobile", "Failed")
    assert ret == phantom.APP_SUCCESS and ok is True


def test_flush_command_queue_invalid_device_type():
    client = _client()
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    ret, ok = client.flush_command_queue(ActionResult(), "1", "tablet", "Pending")
    assert phantom.is_fail(ret) and ok is None


def test_flush_command_queue_api_error_propagates():
    ep = consts.JAMF_COMMAND_FLUSH_ENDPOINT.format(id_type="computers", id="234", status="Pending+Failed")
    client = _client_routing({ep: (phantom.APP_ERROR, None)}, errors={ep: "HTTP 404"})
    ret, ok = client.flush_command_queue(ActionResult(), "234", "computer", "Pending+Failed")
    assert phantom.is_fail(ret) and ok is None


def test_flush_command_queue_error_wrapping_2xx_fails():
    # A Classic 2xx can WRAP an error instead of an acknowledgment - an <errors> XML body, a
    # JSON error-ish body, or an HTML error page (proxy/gateway). None may be reported as
    # "flushed". Uses the shared _looks_like_command_error detector (same as update inventory).
    ep = consts.JAMF_COMMAND_FLUSH_ENDPOINT.format(id_type="computers", id="234", status="Pending+Failed")
    for body in (
        "<html><body>502 Bad Gateway</body></html>",
        "<errors><error>Device is not managed</error></errors>",
        {"httpStatus": 400, "errors": [{"code": "INVALID"}]},
        {"error": "not applicable"},
    ):
        client = _client_routing({ep: (phantom.APP_SUCCESS, body)})
        ar = ActionResult()
        ret, ok = client.flush_command_queue(ar, "234", "computer", "Pending+Failed")
        assert phantom.is_fail(ret), f"body {body!r} should fail"
        assert ok is None
        assert ar.get_message() == consts.JAMF_ERR_FLUSH_BAD_RESPONSE.format(device_type="computer", id="234")


def test_flush_command_queue_xml_or_empty_body_succeeds():
    # Classic commandflush success may be XML, JSON, or empty — the html-error guard must
    # NOT false-fail any of these legitimate success bodies.
    for body in (None, "<?xml version='1.0'?><commandflush><count>3</count></commandflush>", {"commandflush": {}}):
        ep = consts.JAMF_COMMAND_FLUSH_ENDPOINT.format(id_type="computers", id="234", status="Failed")
        client = _client_routing({ep: (phantom.APP_SUCCESS, body)})
        ret, ok = client.flush_command_queue(ActionResult(), "234", "computer", "Failed")
        assert ret == phantom.APP_SUCCESS and ok is True, f"body {body!r} should succeed"


# ============================ handler ============================


def test_handle_flush_default_status():
    ep = consts.JAMF_COMMAND_FLUSH_ENDPOINT.format(id_type="computers", id="234", status="Pending+Failed")
    cap = {}
    conn = _connector({ep: (phantom.APP_SUCCESS, {})}, capture=cap)
    ret = conn._handle_flush_mdm_commands({"device_id": "234", "device_type": "computer"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    assert ar.get_data()[0] == {"device_id": "234", "device_type": "computer", "status_flushed": "Pending+Failed"}
    assert ar.get_summary()["status_flushed"] == "Pending+Failed"
    # pin the success message's {status}/{device_type}/{id} interpolation (arg-order drift guard)
    assert ar.get_message() == consts.JAMF_SUCC_FLUSH.format(status="Pending+Failed", device_type="computer", id="234")
    assert cap[ep]["method"] == "delete"


def test_handle_flush_explicit_status():
    ep = consts.JAMF_COMMAND_FLUSH_ENDPOINT.format(id_type="mobiledevices", id="77", status="Pending")
    conn = _connector({ep: (phantom.APP_SUCCESS, {})})
    ret = conn._handle_flush_mdm_commands({"device_id": "77", "device_type": "mobile", "status": "Pending"})
    assert ret == phantom.APP_SUCCESS
    assert conn._captured["ar"].get_data()[0]["status_flushed"] == "Pending"


def test_handle_flush_mixed_case_device_type_routes_correctly():
    # CLASSIC_DEVICE_PATH is lowercase-keyed; a mixed-case "Computer" must normalize and
    # route to the `computers` segment (the bug-class the sibling suites guard).
    ep = consts.JAMF_COMMAND_FLUSH_ENDPOINT.format(id_type="computers", id="234", status="Pending+Failed")
    cap = {}
    conn = _connector({ep: (phantom.APP_SUCCESS, {})}, capture=cap)
    ret = conn._handle_flush_mdm_commands({"device_id": "234", "device_type": "Computer"})
    assert ret == phantom.APP_SUCCESS
    assert conn._captured["ar"].get_data()[0]["device_type"] == "computer"
    assert cap[ep]["method"] == "delete"


def test_handle_flush_invalid_device_type_rejected_before_api():
    conn = _connector({})  # empty -> any API call would raise
    ret = conn._handle_flush_mdm_commands({"device_id": "234", "device_type": "tablet"})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert ar.get_data() == [] and "tablet" in ar.get_message()


def test_handle_flush_api_failure_writes_no_data():
    # A fatal client failure must leave no data/summary row (never report a flush that
    # didn't happen).
    ep = consts.JAMF_COMMAND_FLUSH_ENDPOINT.format(id_type="computers", id="234", status="Pending+Failed")
    conn = _connector({ep: (phantom.APP_ERROR, None)}, errors={ep: "HTTP 404"})
    ret = conn._handle_flush_mdm_commands({"device_id": "234", "device_type": "computer"})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert ar.get_data() == [] and "status_flushed" not in ar.get_summary()


def test_handle_flush_invalid_status_rejected_before_api():
    conn = _connector({})  # empty -> any API call would raise
    ret = conn._handle_flush_mdm_commands({"device_id": "234", "status": "Everything"})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert ar.get_message() == consts.JAMF_ERR_INVALID_FLUSH_STATUS.format(status="Everything", allowed=", ".join(consts.FLUSH_STATUS_VALUES))


def test_handle_flush_missing_device_id():
    conn = _connector({})
    ret = conn._handle_flush_mdm_commands({"device_id": ""})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_DEVICE_ID


# ============================ manifest-contract drift guards ============================


def test_manifest_flush_matches_emitted_row():
    ep = consts.JAMF_COMMAND_FLUSH_ENDPOINT.format(id_type="computers", id="234", status="Pending+Failed")
    conn = _connector({ep: (phantom.APP_SUCCESS, {})})
    conn._handle_flush_mdm_commands({"device_id": "234", "device_type": "computer"})
    row = conn._captured["ar"].get_data()[0]
    assert set(row.keys()) == _manifest_data_leaves("flush_mdm_commands")


def test_manifest_flush_status_value_list_matches_consts():
    # The manifest's status value_list and consts.FLUSH_STATUS_VALUES are two copies of the
    # same enum; if they drift, SOAR's dropdown offers a value the handler then rejects.
    flush = next(a for a in json.loads(Path(MANIFEST).read_text())["actions"] if a["identifier"] == "flush_mdm_commands")
    assert set(flush["parameters"]["status"]["value_list"]) == set(consts.FLUSH_STATUS_VALUES)
