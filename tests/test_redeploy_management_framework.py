# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `redeploy management framework` action (#51).

Computer-only remediation: a single POST (no body) to the dedicated Pro endpoint
`/pro/v1/jamf-management-framework/redeploy/{id}` (NOT the shared MDM-command engine). A
202 returns {deviceId, commandUuid} - the redeploy is QUEUED, so the action reports the
command UUID, never "redeployed". Uses the phantom/requests stubs from conftest.py - never
touches a live tenant.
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


def _manifest_summary_leaves(identifier):
    actions = json.loads(Path(MANIFEST).read_text())["actions"]
    action = next(a for a in actions if a["identifier"] == identifier)
    prefix = "action_result.summary."
    return {o["data_path"][len(prefix) :] for o in action["output"] if o["data_path"].startswith(prefix)}


REDEPLOY = consts.JAMF_REDEPLOY_FRAMEWORK_ENDPOINT.format(id="1")
UUID = "f5965c4f-0db4-4dc4-9f37-6f1dad4e939c"
OK_RESP = {"deviceId": "1", "commandUuid": UUID}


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


def test_redeploy_happy_path():
    conn = _connector({REDEPLOY: (phantom.APP_SUCCESS, OK_RESP)})
    ret = conn._handle_redeploy_management_framework({"device_id": "1"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    assert ar.get_data() == [{"command_uuid": UUID, "device_id": "1"}]
    assert ar.get_summary() == {"total": 1, "command_uuid": UUID}
    assert UUID in ar.get_message()
    assert "queued" in ar.get_message().lower()  # async contract: queued, never "redeployed"
    assert "redeployed" not in ar.get_message().lower()


def test_redeploy_posts_no_body_to_the_dedicated_endpoint():
    # Single POST, no request body, to the framework-redeploy endpoint (NOT the MDM engine).
    capture = {}
    conn = _connector({REDEPLOY: (phantom.APP_SUCCESS, OK_RESP)}, capture=capture)
    conn._handle_redeploy_management_framework({"device_id": "1"})
    assert list(capture.keys()) == [REDEPLOY]
    assert capture[REDEPLOY]["method"] == "post"
    assert capture[REDEPLOY]["json"] is None  # no body


def test_redeploy_no_uuid_2xx_fails_loudly():
    # The 202 spec guarantees a commandUuid; a 2xx dict WITHOUT a usable one is off-spec on
    # this single-command endpoint, so it must fail loudly (no false "queued" on a
    # remediation), not report a queued success - and write no data row. Parametrized over
    # ALL three falsy shapes the `if not command_uuid` guard protects (absent / "" / null),
    # so a future refactor to `"commandUuid" not in resp` (which would leak an empty-string
    # UUID through as a false "queued") fails this test. (Per the #94 review.)
    for body in ({"deviceId": "1"}, {"commandUuid": "", "deviceId": "1"}, {"commandUuid": None, "deviceId": "1"}):
        conn = _connector({REDEPLOY: (phantom.APP_SUCCESS, body)})
        ret = conn._handle_redeploy_management_framework({"device_id": "1"})
        ar = conn._captured["ar"]
        assert phantom.is_fail(ret), body
        assert ar.get_message() == consts.JAMF_ERR_REDEPLOY_NO_UUID.format(id="1"), body
        assert ar.get_data() == [] and not ar.get_summary(), body  # no false "queued" success row


def test_redeploy_uses_input_id_when_response_omits_deviceId():
    # If the 2xx body omits deviceId (but has a UUID), the row falls back to the input id.
    conn = _connector({REDEPLOY: (phantom.APP_SUCCESS, {"commandUuid": UUID})})
    conn._handle_redeploy_management_framework({"device_id": "1"})
    assert conn._captured["ar"].get_data()[0]["device_id"] == "1"


def test_redeploy_coerces_integer_deviceId_to_string():
    # Jamf Pro commonly returns numeric IDs; the deviceId must be str()-coerced so the row
    # honors the manifest's data_type:string / contains:jamf device id contract.
    conn = _connector({REDEPLOY: (phantom.APP_SUCCESS, {"deviceId": 1, "commandUuid": UUID})})
    conn._handle_redeploy_management_framework({"device_id": "1"})
    row = conn._captured["ar"].get_data()[0]
    assert row["device_id"] == "1" and isinstance(row["device_id"], str)


def test_redeploy_non_dict_body_is_device_not_found():
    # A non-dict 2xx body must fail loudly, never read as a false "queued" on a remediation.
    for body in (None, "<html>gateway</html>", []):
        conn = _connector({REDEPLOY: (phantom.APP_SUCCESS, body)})
        ret = conn._handle_redeploy_management_framework({"device_id": "1"})
        ar = conn._captured["ar"]
        assert phantom.is_fail(ret)
        assert ar.get_message() == consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type="computer", id="1")
        assert ar.get_data() == [] and not ar.get_summary()


def test_redeploy_missing_device_id():
    conn = _connector({})
    ret = conn._handle_redeploy_management_framework({"device_id": "  "})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_DEVICE_ID


def test_redeploy_api_error_surfaced_no_data():
    # 404 (unknown computer) or 403 (role missing the install-package / check-in privilege)
    # is surfaced; no data row, no false "queued".
    conn = _connector(
        {REDEPLOY: (phantom.APP_ERROR, None)},
        errors={REDEPLOY: "Jamf Pro API error: HTTP 404 - Computer with given id does not exist"},
    )
    ret = conn._handle_redeploy_management_framework({"device_id": "1"})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert "404" in ar.get_message()
    assert ar.get_data() == [] and not ar.get_summary()


def test_redeploy_403_missing_privilege_surfaced_no_data():
    # Self-documents the privilege contract: a role missing the install-package / check-in
    # privilege gets HTTP 403, surfaced verbatim, with no data row and no false "queued".
    conn = _connector(
        {REDEPLOY: (phantom.APP_ERROR, None)},
        errors={REDEPLOY: "Jamf Pro API error: HTTP 403 - Forbidden"},
    )
    ret = conn._handle_redeploy_management_framework({"device_id": "1"})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert "403" in ar.get_message()
    assert ar.get_data() == [] and not ar.get_summary()


def test_manifest_redeploy_matches_emitted_row():
    conn = _connector({REDEPLOY: (phantom.APP_SUCCESS, OK_RESP)})
    conn._handle_redeploy_management_framework({"device_id": "1"})
    row = conn._captured["ar"].get_data()[0]
    assert set(row.keys()) == _manifest_data_leaves("redeploy_management_framework")


def test_manifest_redeploy_summary_matches_emitted():
    # Pin the summary contract too (not just data.* leaves): the emitted summary keys must
    # match the manifest's declared summary.* datapaths. Catches a rename like the sibling
    # clear_passcode's `command_uuids` (plural) drifting against our `command_uuid` (singular).
    conn = _connector({REDEPLOY: (phantom.APP_SUCCESS, OK_RESP)})
    conn._handle_redeploy_management_framework({"device_id": "1"})
    summary = conn._captured["ar"].get_summary()
    assert set(summary.keys()) == _manifest_summary_leaves("redeploy_management_framework")
