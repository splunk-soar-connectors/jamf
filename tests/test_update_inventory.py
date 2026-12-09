# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `update inventory` action (issue #13, corrective, MOBILE-ONLY).

The Jamf API is mocked - these never hit a live tenant. update inventory is an
MDM-QUEUED command (the device may be offline), so the assertions focus on the
"queued" semantics: a 2xx means the command was queued, NOT that inventory was
updated. The action is mobile-only - `UpdateInventory` is only a valid command on
the Classic API mobile-device commands endpoint; macOS recon is the on-device
`jamf` binary via a policy, not an MDM command - so an explicit `computer`
device_type is rejected before any API call (mirrors get lost mode location). We
exercise the client's recon trigger (the mobile Classic endpoint, the POST method,
device_type defaulting/case-insensitivity, the computer-rejection and API-error
paths) and the connector handler (queued data/summary, missing-input, computer
rejection, failure propagation).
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


# ----- client: update_inventory -----


def test_update_inventory_mobile_uses_classic_command_endpoint_and_posts():
    client = _client()
    calls = {}

    def fake(endpoint, action_result, method="get", **kwargs):
        calls["endpoint"] = endpoint
        calls["method"] = method
        calls["kwargs"] = kwargs
        return phantom.APP_SUCCESS, ""  # Classic returns XML/text; we don't parse it

    client.make_request = fake
    ret_val, data = client.update_inventory(ActionResult(), "234", consts.DEVICE_TYPE_MOBILE)
    assert ret_val == phantom.APP_SUCCESS
    assert calls["endpoint"] == "/proclassic/mobiledevicecommands/command/UpdateInventory/id/234"
    assert calls["method"] == "post"
    # path-param-only command: no request body must be sent (a stray data=/json= would
    # mean we are POSTing an unintended payload to a write endpoint).
    assert "data" not in calls["kwargs"] and "json" not in calls["kwargs"]
    assert data == {"device_id": "234", "device_type": "mobile", "command": "UpdateInventory"}


def test_update_inventory_device_type_is_case_insensitive_and_defaults():
    # value_list params aren't guaranteed normalized; mixed case must still route,
    # and an omitted device_type defaults to mobile.
    client = _client()
    calls = []
    client.make_request = lambda endpoint, ar, method="get", **kw: (calls.append(endpoint), (phantom.APP_SUCCESS, ""))[1]
    client.update_inventory(ActionResult(), "1", "Mobile")
    client.update_inventory(ActionResult(), "2")  # default -> mobile
    assert calls == [
        "/proclassic/mobiledevicecommands/command/UpdateInventory/id/1",
        "/proclassic/mobiledevicecommands/command/UpdateInventory/id/2",
    ]


def test_update_inventory_rejects_computer_without_api_call():
    # Mobile-only: an explicit 'computer' is a clean error, naming the bad type, and
    # never reaches the API (mirrors get lost mode location's computer rejection).
    client = _client()
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    ar = ActionResult()
    ret_val, data = client.update_inventory(ar, "1", consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None
    assert "computer" in ar.get_message()  # the offending type is named
    assert "mobile-only" in ar.get_message().lower()


def test_update_inventory_propagates_api_failure():
    # A failed POST (e.g. 404 unknown id, 403 missing privilege) must surface as a
    # failure with no data - never a false "queued".
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (ar.set_status(phantom.APP_ERROR, "HTTP 404"), None)
    ret_val, data = client.update_inventory(ActionResult(), "999999", consts.DEVICE_TYPE_MOBILE)
    assert phantom.is_fail(ret_val)
    assert data is None


# ----- handler: _handle_update_inventory -----


class _FakeClient:
    """Stand-in for JamfClient returning a canned (status, data)."""

    def __init__(self, result):
        self._result = result
        self.called_with = None

    def update_inventory(self, action_result, device_id, device_type):
        self.called_with = (device_id, device_type)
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
    conn._handle_update_inventory(dict(param))
    return captured["ar"], conn._client


def test_handler_reports_queued_not_updated():
    # The headline contract: success says QUEUED, and the data/summary carry
    # status="queued" - never "updated" (the device may be offline).
    data = {"device_id": "234", "device_type": "mobile", "command": "UpdateInventory"}
    ar, client = _run_handler((phantom.APP_SUCCESS, dict(data)), {"device_id": "234", "device_type": "mobile"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert "queued" in ar.get_message().lower()
    assert "updated" not in ar.get_message().lower()
    row = ar.get_data()[0]
    assert row["status"] == "queued"
    assert row["command"] == "UpdateInventory"
    assert ar.get_summary()["status"] == "queued"
    assert ar.get_summary()["command"] == "UpdateInventory"
    assert client.called_with == ("234", "mobile")


def test_handler_rejects_blank_device_id():
    for param in ({"device_id": "  "}, {}):  # whitespace-only and missing-key both rejected
        ar, client = _run_handler((phantom.APP_SUCCESS, {}), param)
        assert phantom.is_fail(ar.get_status())
        assert client.called_with is None  # never reaches the API


def test_handler_rejects_computer_before_api_call():
    # Mobile-only: an explicit 'computer' is rejected in the handler itself, before
    # the client is ever called (mirrors get lost mode location).
    ar, client = _run_handler((phantom.APP_SUCCESS, {}), {"device_id": "5", "device_type": "computer"})
    assert phantom.is_fail(ar.get_status())
    assert "mobile-only" in ar.get_message().lower()
    assert client.called_with is None  # never reaches the client/API
    assert ar.get_data() == []  # failure writes no data


def test_handler_defaults_device_type_to_mobile():
    data = {"device_id": "5", "device_type": "mobile", "command": "UpdateInventory"}
    ar, client = _run_handler((phantom.APP_SUCCESS, dict(data)), {"device_id": "5"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert client.called_with == ("5", "mobile")


def test_handler_propagates_client_failure_writes_no_data():
    # Client error (e.g. 404) -> handler returns failed, no crash, and writes no
    # data/summary (a failed corrective action must not leave a phantom row).
    ar, _ = _run_handler((phantom.APP_ERROR, None), {"device_id": "999", "device_type": "mobile"})
    assert phantom.is_fail(ar.get_status())
    assert ar.get_data() == []
    assert ar.get_summary() == {}


def test_update_inventory_fails_on_classic_errors_body():
    # A 2xx whose body wraps a Classic <errors> element means the command was NOT
    # queued (device unmanaged / not applicable) - must fail loudly, never a false
    # "queued".
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (
        phantom.APP_SUCCESS,
        "<?xml version='1.0'?><errors><error><description>Device is not managed</description></error></errors>",
    )
    ret_val, data = client.update_inventory(ActionResult(), "234", consts.DEVICE_TYPE_MOBILE)
    assert phantom.is_fail(ret_val)
    assert data is None


def test_update_inventory_fails_on_json_error_body():
    # Same guard for a JSON error body (Accept: application/json): an error-ish key in
    # a parsed dict is not a successful queue.
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (
        phantom.APP_SUCCESS,
        {"httpStatus": 400, "errors": [{"description": "command not applicable"}]},
    )
    ret_val, data = client.update_inventory(ActionResult(), "234", consts.DEVICE_TYPE_MOBILE)
    assert phantom.is_fail(ret_val)
    assert data is None


def test_update_inventory_queues_on_non_error_body():
    # The success shape: a bare/empty 201 (or a benign acknowledgment) with no error
    # wrapper is a genuine queue - None, "", and a non-error dict all succeed.
    client = _client()
    for body in (None, "", {"command": {"id": 1}}):
        client.make_request = lambda endpoint, ar, method="get", _b=body, **kw: (phantom.APP_SUCCESS, _b)
        ret_val, data = client.update_inventory(ActionResult(), "234", consts.DEVICE_TYPE_MOBILE)
        assert ret_val == phantom.APP_SUCCESS, f"body={body!r} should queue"
        assert data["command"] == "UpdateInventory"
