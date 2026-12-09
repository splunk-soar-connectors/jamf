# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `update extension attribute` action (issue #12, `correct`).

The Jamf API is mocked - these never hit a live tenant. We exercise the client's
EA write: the computer-vs-mobile endpoint/body branch (computer = Pro PATCH JSON,
mobile = Classic API PUT XML), value coercion (incl. clearing with ""), the
invalid-device-type and API-error paths, and the connector handler (input
validation + success/failure wiring). Pairs with the #36 read action.
"""

import phantom.app as phantom
from phantom.action_result import ActionResult

import jamf_consts as consts
from jamf_client import JamfClient
from jamf_connector import JamfConnector


def _client():
    config = {
        consts.JAMF_CONFIG_REGION: "eu",
        consts.JAMF_CONFIG_TENANT_ID: "e77c1408-10c8-4007-b177-abc9157fbcaa",
        consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
        consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
    }
    return JamfClient(connector=object(), config=config)


# ----- client: update_extension_attribute -----


def test_update_computer_uses_pro_patch_with_json_body():
    client = _client()
    captured = {}

    def fake(endpoint, action_result, method="get", **kwargs):
        captured["endpoint"] = endpoint
        captured["method"] = method
        captured["kwargs"] = kwargs
        return phantom.APP_SUCCESS, {}

    client.make_request = fake
    ret_val, info = client.update_extension_attribute(
        ActionResult(), "234", "1", "high", device_type=consts.DEVICE_TYPE_COMPUTER, ea_name="Risk Score"
    )
    assert ret_val == phantom.APP_SUCCESS
    assert captured["endpoint"] == "/pro/v4/computers-inventory-detail/234"
    assert captured["method"] == "patch"
    # Pro body: value under general.extensionAttributes keyed by definitionId.
    assert captured["kwargs"]["json"] == {"general": {"extensionAttributes": [{"definitionId": "1", "values": ["high"]}]}}
    assert captured["kwargs"]["headers"]["Content-Type"] == "application/json"
    assert info == {"device_id": "234", "device_type": "computer", "ea_id": "1", "ea_name": "Risk Score", "requested_value": "high"}


def test_update_mobile_uses_classic_put_with_xml_body():
    client = _client()
    captured = {}

    def fake(endpoint, action_result, method="get", **kwargs):
        captured["endpoint"] = endpoint
        captured["method"] = method
        captured["kwargs"] = kwargs
        return phantom.APP_SUCCESS, "<mobile_device/>"  # Classic returns XML text

    client.make_request = fake
    ret_val, info = client.update_extension_attribute(ActionResult(), "77", "7", "compliant", device_type=consts.DEVICE_TYPE_MOBILE)
    assert ret_val == phantom.APP_SUCCESS
    assert captured["endpoint"] == "/proclassic/mobiledevices/id/77"
    assert captured["method"] == "put"
    body = captured["kwargs"]["data"]
    assert "<extension_attribute><id>7</id><value>compliant</value></extension_attribute>" in body
    assert captured["kwargs"]["headers"]["Content-Type"] == "text/xml"
    assert info["device_type"] == "mobile"
    assert info["ea_name"] is None


def test_update_mobile_xml_escapes_value():
    # A value with XML metachars must be escaped so it can't break the document.
    client = _client()
    captured = {}
    client.make_request = lambda endpoint, ar, method="get", **kw: (captured.update(kw), (phantom.APP_SUCCESS, ""))[1]
    client.update_extension_attribute(ActionResult(), "5", "3", "a < b & c", device_type=consts.DEVICE_TYPE_MOBILE)
    assert "<value>a &lt; b &amp; c</value>" in captured["data"]


def test_update_device_type_is_case_insensitive_and_defaults():
    # value_list params aren't guaranteed normalized; mixed case must route, and an
    # omitted device_type defaults to computer.
    client = _client()
    calls = []
    client.make_request = lambda endpoint, ar, method="get", **kw: (calls.append((endpoint, method)), (phantom.APP_SUCCESS, {}))[1]
    client.update_extension_attribute(ActionResult(), "1", "9", "x", device_type="Mobile")
    client.update_extension_attribute(ActionResult(), "2", "9", "x")  # default -> computer
    assert calls == [
        ("/proclassic/mobiledevices/id/1", "put"),
        ("/pro/v4/computers-inventory-detail/2", "patch"),
    ]


def test_update_invalid_device_type_is_clean_error():
    client = _client()
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    ar = ActionResult()
    ret_val, info = client.update_extension_attribute(ar, "1", "1", "v", device_type="tablet")
    assert phantom.is_fail(ret_val)
    assert info is None
    assert "tablet" in ar.get_message()  # the offending type is named


def test_update_empty_value_is_sent_as_empty_string():
    # Clearing an attribute: "" is a legitimate value, not a missing one.
    client = _client()
    captured = {}
    client.make_request = lambda endpoint, ar, method="get", **kw: (captured.update(kw), (phantom.APP_SUCCESS, {}))[1]
    ret_val, info = client.update_extension_attribute(ActionResult(), "1", "1", "", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    assert captured["json"] == {"general": {"extensionAttributes": [{"definitionId": "1", "values": [""]}]}}
    assert info["requested_value"] == ""


def test_update_coerces_non_string_value():
    # A numeric value (Jamf stores EA values as text) is stringified before sending.
    client = _client()
    captured = {}
    client.make_request = lambda endpoint, ar, method="get", **kw: (captured.update(kw), (phantom.APP_SUCCESS, {}))[1]
    client.update_extension_attribute(ActionResult(), "1", "1", 42, device_type=consts.DEVICE_TYPE_COMPUTER)
    assert captured["json"]["general"]["extensionAttributes"][0]["values"] == ["42"]


def test_update_propagates_api_failure():
    # A Jamf rejection (4xx/5xx surfaced by make_request) must fail, not report success.
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (ar.set_status(phantom.APP_ERROR, "HTTP 404"), None)
    ret_val, info = client.update_extension_attribute(ActionResult(), "999", "1", "v", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert info is None


# ----- handler: _handle_update_extension_attribute -----


class _FakeClient:
    """Stand-in for JamfClient returning a canned (status, info)."""

    def __init__(self, result):
        self._result = result
        self.called_with = None

    def update_extension_attribute(self, action_result, device_id, ea_id, value, device_type=consts.DEFAULT_DEVICE_TYPE, ea_name=None):
        self.called_with = (device_id, ea_id, value, device_type, ea_name)
        status, _ = self._result
        if phantom.is_fail(status):  # mimic the real client setting the error status
            action_result.set_status(status, "client error")
        return self._result


def _run_handler(result, param):
    conn = JamfConnector()
    conn._client = _FakeClient(result)
    captured = {}

    def capture(ar):
        captured["ar"] = ar
        return ar

    conn.add_action_result = capture
    conn._handle_update_extension_attribute(dict(param))
    return captured["ar"], conn._client


_OK_INFO = {"device_id": "234", "device_type": "computer", "ea_id": "1", "ea_name": "Risk Score", "requested_value": "high"}


def test_handler_rejects_blank_device_id():
    for param in ({"device_id": "  ", "ea_id": "1", "value": "v"}, {"ea_id": "1", "value": "v"}):
        ar, client = _run_handler((phantom.APP_SUCCESS, _OK_INFO), param)
        assert phantom.is_fail(ar.get_status())
        assert client.called_with is None  # never reached the API


def test_handler_rejects_blank_ea_id():
    for param in ({"device_id": "234", "ea_id": " ", "value": "v"}, {"device_id": "234", "value": "v"}):
        ar, client = _run_handler((phantom.APP_SUCCESS, _OK_INFO), param)
        assert phantom.is_fail(ar.get_status())
        assert client.called_with is None


def test_handler_rejects_missing_value():
    # A missing value key is an error; but an empty string is NOT (it clears the EA).
    ar, client = _run_handler((phantom.APP_SUCCESS, _OK_INFO), {"device_id": "234", "ea_id": "1"})
    assert phantom.is_fail(ar.get_status())
    assert client.called_with is None


def test_handler_allows_empty_string_value():
    info = dict(_OK_INFO, requested_value="")
    ar, client = _run_handler((phantom.APP_SUCCESS, info), {"device_id": "234", "ea_id": "1", "value": ""})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert client.called_with == ("234", "1", "", "computer", None)


def test_handler_success_sets_summary_and_message():
    ar, client = _run_handler(
        (phantom.APP_SUCCESS, _OK_INFO),
        {"device_id": "234", "device_type": "computer", "ea_id": "1", "ea_name": "Risk Score", "value": "high"},
    )
    assert ar.get_status() == phantom.APP_SUCCESS
    assert len(ar.get_data()) == 1
    assert ar.get_summary() == {"ea_id": "1", "device_id": "234"}
    assert "234" in ar.get_message()
    assert client.called_with == ("234", "1", "high", "computer", "Risk Score")


def test_handler_propagates_client_failure():
    ar, _ = _run_handler((phantom.APP_ERROR, None), {"device_id": "999", "ea_id": "1", "value": "v"})
    assert phantom.is_fail(ar.get_status())


def test_update_mobile_propagates_api_failure():
    # The mobile (Classic PUT) path must also fail loudly on a rejection - not only the
    # computer path (guards against a future refactor that checks failure per-branch).
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (ar.set_status(phantom.APP_ERROR, "HTTP 404"), None)
    ret_val, info = client.update_extension_attribute(ActionResult(), "77", "7", "v", device_type=consts.DEVICE_TYPE_MOBILE)
    assert phantom.is_fail(ret_val)
    assert info is None


def test_update_mobile_fails_on_classic_errors_body():
    # The Classic PUT can return a 2xx wrapping an <errors> element (device unmanaged /
    # EA not applicable); that must fail loudly, not report "accepted" (mirrors #13).
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (
        phantom.APP_SUCCESS,
        "<?xml version='1.0'?><errors><error><description>Device is not managed</description></error></errors>",
    )
    ret_val, info = client.update_extension_attribute(ActionResult(), "77", "7", "v", device_type=consts.DEVICE_TYPE_MOBILE)
    assert phantom.is_fail(ret_val)
    assert info is None


def test_update_computer_does_not_run_errors_guard():
    # The <errors> guard is mobile (Classic) only - the computer Pro PATCH returns 2xx on
    # a real apply, so its body is not error-scanned even if it looks error-ish.
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (phantom.APP_SUCCESS, "<errors/>")
    ret_val, info = client.update_extension_attribute(ActionResult(), "1", "1", "v", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    assert info["device_type"] == "computer"


def test_update_mobile_xml_escapes_gt_and_leaves_quotes():
    # xml.sax.saxutils.escape covers < > & (the document-breaking trio); quotes are left
    # as-is (harmless in element text). ea_id is escaped too (defensive).
    client = _client()
    captured = {}
    client.make_request = lambda endpoint, ar, method="get", **kw: (captured.update(kw), (phantom.APP_SUCCESS, ""))[1]
    client.update_extension_attribute(ActionResult(), "5", "3", 'a > b "q"', device_type=consts.DEVICE_TYPE_MOBILE)
    assert '<value>a &gt; b "q"</value>' in captured["data"]


def test_make_request_returns_raw_xml_string_for_classic_body():
    # Contract the mobile <errors> guard depends on: make_request returns the RAW XML
    # STRING (not a parsed object) for a non-JSON (text/xml) 2xx body, so
    # _looks_like_command_error's string branch keeps firing. A future "parse every body"
    # change would silently turn the guard into a no-op - this pins it.
    client = _client()
    client.get_token = lambda ar, force=False: (phantom.APP_SUCCESS, "tok")

    class _Resp:
        status_code = 200
        text = "<?xml version='1.0'?><errors><error><description>nope</description></error></errors>"

        def json(self):
            raise ValueError("not json")

    client._send = lambda method, url, headers, kwargs, ar: _Resp()
    ret_val, body = client.make_request("/proclassic/mobiledevices/id/1", ActionResult(), method="put")
    assert ret_val == phantom.APP_SUCCESS
    assert isinstance(body, str) and "<errors" in body
    assert JamfClient._looks_like_command_error(body) is True


def test_update_mobile_not_applied_message_carries_body_snippet():
    # The not-applied error must surface the response body so an operator can see WHY
    # (device unmanaged / EA not applicable), not just a bare "not applied".
    client = _client()
    ar = ActionResult()
    client.make_request = lambda endpoint, a, method="get", **kw: (
        phantom.APP_SUCCESS,
        "<errors><error><description>Device is not managed</description></error></errors>",
    )
    ret_val, info = client.update_extension_attribute(ar, "77", "7", "v", device_type=consts.DEVICE_TYPE_MOBILE)
    assert phantom.is_fail(ret_val)
    assert info is None
    assert "not managed" in ar.get_message()
