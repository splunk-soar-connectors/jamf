# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `get compliance status` action (issue #34).

The Jamf API is mocked - these never hit a live tenant. We exercise the client's
conditional-access compliance fetch: the computer-vs-mobile endpoint branch (the two
share an identical array response shape, so device_type only picks the path segment),
normalization of a DeviceComplianceInformation record, the device-existence pre-check
(the conditional-access endpoint returns 200 [] for BOTH an unknown device and one with
no vendor, so existence is confirmed first via get_device), the empty-array success vs
not-found distinction, the invalid-type / API-error paths, and the connector handler.

Because get_compliance_status now calls self.get_device(...) before self.make_request(...),
tests monkeypatch get_device to control existence and make_request for the compliance call.
"""

import phantom.app as phantom
from phantom.action_result import ActionResult

import jamf_consts as consts
from jamf_client import JamfClient
from jamf_connector import JamfConnector


INVALID_ID_BODY = {"httpStatus": 404, "errors": [{"code": "INVALID_ID", "description": "not found"}]}


def _client(device_exists=True, fail_message=None, status=404, body=INVALID_ID_BODY):
    config = {
        consts.JAMF_CONFIG_REGION: "eu",
        consts.JAMF_CONFIG_TENANT_ID: "e77c1408-10c8-4007-b177-abc9157fbcaa",
        consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
        consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
    }
    client = JamfClient(connector=object(), config=config)
    # The existence pre-check calls self.get_device; default it to "device exists" so
    # tests focused on the compliance endpoint don't have to stub it every time. Pass
    # device_exists=False to simulate a failed lookup; fail_message is the message get_device
    # sets on action_result, and status/body are what make_request records for the failed
    # call (_last_status / _last_error_body - the parsed JSON, None if it wasn't JSON).
    # Defaults: a real missing device (404 with a populated `errors` list).
    if device_exists:
        client.get_device = lambda ar, device_id, device_type=consts.DEFAULT_DEVICE_TYPE: (phantom.APP_SUCCESS, {})
    else:
        msg = fail_message or f"Jamf Pro API error on /pro/v4/computers-inventory-detail/999999: HTTP {status} - {body}"

        def failed_get_device(ar, device_id, device_type=consts.DEFAULT_DEVICE_TYPE):
            client._last_status, client._last_error_body = status, body
            return ar.set_status(phantom.APP_ERROR, msg), None

        client.get_device = failed_get_device
    return client


# Trimmed real-shape DeviceComplianceInformation records (verified vs Jamf Pro API v11.28.0).
COMPLIANT_REC = {
    "deviceId": "1",
    "applicable": True,
    "complianceState": "COMPLIANT",
    "complianceVendor": "Microsoft Intune",
    "complianceVendorDeviceInformation": [{"deviceIds": ["intune-1", "intune-2"]}],
}
NONCOMPLIANT_REC = {
    "deviceId": "1",
    "applicable": False,
    "complianceState": "NON_COMPLIANT",
    "complianceVendor": "Vendor B",
    "complianceVendorDeviceInformation": [{"deviceIds": []}],
}


# ----- normalizer -----


def test_normalize_compliance_record():
    rec = JamfClient._normalize_compliance_record(COMPLIANT_REC)
    assert rec == {
        "device_id": "1",
        "applicable": True,
        "compliance_state": "COMPLIANT",
        "compliance_vendor": "Microsoft Intune",
        "vendor_device_ids": ["intune-1", "intune-2"],
    }


def test_normalize_preserves_false_applicable():
    # applicable: False must survive as False, not collapse to None/"".
    rec = JamfClient._normalize_compliance_record(NONCOMPLIANT_REC)
    assert rec["applicable"] is False
    assert rec["compliance_state"] == "NON_COMPLIANT"
    assert rec["vendor_device_ids"] == []


def test_normalize_coerces_device_id_to_string():
    rec = JamfClient._normalize_compliance_record({"deviceId": 7, "complianceState": "UNKNOWN"})
    assert rec["device_id"] == "7"
    assert rec["vendor_device_ids"] == []


def test_normalize_coerces_vendor_device_ids_to_strings():
    # Integer vendor-side device IDs must be str-coerced for datapath consistency.
    rec = JamfClient._normalize_compliance_record({"complianceVendorDeviceInformation": [{"deviceIds": [5, 6]}]})
    assert rec["vendor_device_ids"] == ["5", "6"]


def test_normalize_tolerates_non_dict_element():
    # A malformed (non-dict) array element must yield the empty shape, not crash.
    rec = JamfClient._normalize_compliance_record("junk")
    assert rec["device_id"] is None
    assert rec["compliance_state"] is None
    assert rec["vendor_device_ids"] == []


def test_normalize_flattens_multiple_vendor_information_blocks():
    rec = JamfClient._normalize_compliance_record(
        {
            "deviceId": "3",
            "complianceVendorDeviceInformation": [{"deviceIds": ["a"]}, {"deviceIds": ["b", "c"]}, "junk"],
        }
    )
    assert rec["vendor_device_ids"] == ["a", "b", "c"]


# ----- client.get_compliance_status -----


def test_get_compliance_status_computer_uses_computer_endpoint():
    client = _client()
    calls = {}

    def fake(endpoint, action_result, method="get", **kwargs):
        calls["endpoint"] = endpoint
        return phantom.APP_SUCCESS, [COMPLIANT_REC]

    client.make_request = fake
    ret_val, recs = client.get_compliance_status(ActionResult(), "1", consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    assert calls["endpoint"] == "/pro/v1/conditional-access/device-compliance-information/computer/1"
    assert recs[0]["compliance_state"] == "COMPLIANT"


def test_get_compliance_status_mobile_uses_mobile_endpoint():
    client = _client()
    calls = {}

    def fake(endpoint, action_result, method="get", **kwargs):
        calls["endpoint"] = endpoint
        return phantom.APP_SUCCESS, [NONCOMPLIANT_REC]

    client.make_request = fake
    ret_val, recs = client.get_compliance_status(ActionResult(), "1", consts.DEVICE_TYPE_MOBILE)
    assert ret_val == phantom.APP_SUCCESS
    assert calls["endpoint"] == "/pro/v1/conditional-access/device-compliance-information/mobile/1"
    assert recs[0]["compliance_state"] == "NON_COMPLIANT"


def test_get_compliance_status_device_type_is_case_insensitive_and_defaults():
    # value_list params aren't guaranteed normalized; mixed case must still route,
    # and an omitted device_type defaults to computer.
    client = _client()
    calls = []
    client.make_request = lambda endpoint, ar, method="get", **kw: (calls.append(endpoint), (phantom.APP_SUCCESS, []))[1]
    client.get_compliance_status(ActionResult(), "1", "Mobile")
    client.get_compliance_status(ActionResult(), "2")  # default -> computer
    assert calls == [
        "/pro/v1/conditional-access/device-compliance-information/mobile/1",
        "/pro/v1/conditional-access/device-compliance-information/computer/2",
    ]


def test_get_compliance_status_empty_array_is_success():
    # Device exists + no compliance vendor applies -> empty list, NOT an error.
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (phantom.APP_SUCCESS, [])
    ret_val, recs = client.get_compliance_status(ActionResult(), "9", consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    assert recs == []


def test_get_compliance_status_invalid_type_is_clean_error():
    # Invalid type is rejected before any API call: neither get_device nor make_request runs.
    client = _client()
    client.get_device = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not pre-check"))
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    ar = ActionResult()
    ret_val, recs = client.get_compliance_status(ar, "1", "tablet")
    assert phantom.is_fail(ret_val)
    assert recs is None
    assert "tablet" in ar.get_message()  # the offending type is named


def test_get_compliance_status_unknown_device_is_not_found_and_skips_compliance_call():
    # The existence pre-check (get_device) fails with a true 404 on an unknown ID -> the
    # failure maps to JAMF_ERR_DEVICE_NOT_FOUND, AND the compliance endpoint (make_request)
    # is never called.
    client = _client(device_exists=False)  # default fail_message is a "HTTP 404" message
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("compliance call must be skipped"))
    ar = ActionResult()
    ret_val, recs = client.get_compliance_status(ar, "999999", consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert recs is None
    assert ar.get_message() == consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type=consts.DEVICE_TYPE_COMPUTER, id="999999")


def test_get_compliance_status_non_404_precheck_failure_is_preserved():
    # A non-404 pre-check failure (e.g. 403 - insufficient privilege) is a REAL error
    # get_device already set on action_result; it must be propagated unchanged, NOT
    # masked as device-not-found, and the compliance call must still be skipped.
    real_msg = "Jamf Pro API error on /computers-inventory-detail/1: HTTP 403 - Forbidden"
    client = _client(device_exists=False, fail_message=real_msg, status=403, body=None)
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("compliance call must be skipped"))
    ar = ActionResult()
    ret_val, recs = client.get_compliance_status(ar, "1", consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert recs is None
    # the real 403 message is preserved, not overwritten with not-found
    assert ar.get_message() == real_msg
    assert "HTTP 403" in ar.get_message()
    assert consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type=consts.DEVICE_TYPE_COMPUTER, id="1") not in ar.get_message()


def test_get_compliance_status_precheck_failure_writes_no_data_or_summary():
    # On a pre-check failure the action result carries no data rows and no summary total.
    client = _client(device_exists=False)
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("compliance call must be skipped"))
    ar = ActionResult()
    client.get_compliance_status(ar, "999999", consts.DEVICE_TYPE_COMPUTER)
    assert ar.get_data() == []
    assert "total" not in (ar.get_summary() or {})


def test_get_compliance_status_precheck_forwards_device_type():
    # The pre-check must forward the caller's device_type to get_device (not the default),
    # so a mobile lookup hits the mobile inventory path.
    client = _client()
    seen = {}

    def fake_get_device(ar, device_id, device_type=consts.DEFAULT_DEVICE_TYPE):
        seen["device_type"] = device_type
        return phantom.APP_SUCCESS, {}

    client.get_device = fake_get_device
    client.make_request = lambda endpoint, ar, method="get", **kw: (phantom.APP_SUCCESS, [])
    client.get_compliance_status(ActionResult(), "1", consts.DEVICE_TYPE_MOBILE)
    assert seen["device_type"] == consts.DEVICE_TYPE_MOBILE


def test_get_compliance_status_existing_device_empty_body_loud_fails():
    # Device confirmed to exist, but the compliance endpoint returns a non-list (empty/None)
    # 2xx body -> unexpected/malformed, fail loudly rather than masquerade as 0 records.
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (phantom.APP_SUCCESS, None)
    ar = ActionResult()
    ret_val, recs = client.get_compliance_status(ar, "9", consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert recs is None
    assert ar.get_message() == consts.JAMF_ERR_UNEXPECTED_COMPLIANCE_RESPONSE.format(device_type=consts.DEVICE_TYPE_COMPUTER, id="9")


def test_get_compliance_status_existing_device_non_json_body_loud_fails():
    # make_request returns (SUCCESS, <str>) for a non-JSON 2xx body; with existence
    # confirmed, a non-list body is unexpected and must fail loudly (not silently iterate
    # a string into "0 records").
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (phantom.APP_SUCCESS, "Not Found")
    ar = ActionResult()
    ret_val, recs = client.get_compliance_status(ar, "42", consts.DEVICE_TYPE_MOBILE)
    assert phantom.is_fail(ret_val)
    assert recs is None
    assert ar.get_message() == consts.JAMF_ERR_UNEXPECTED_COMPLIANCE_RESPONSE.format(device_type=consts.DEVICE_TYPE_MOBILE, id="42")


def test_get_compliance_status_propagates_api_failure():
    # Device exists, but the compliance endpoint itself errors -> failure propagated.
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (ar.set_status(phantom.APP_ERROR, "HTTP 500"), None)
    ar = ActionResult()
    ret_val, recs = client.get_compliance_status(ar, "9", consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert recs is None


# ----- handler: _handle_get_compliance_status -----


class _FakeClient:
    """Stand-in for JamfClient returning a canned (status, records)."""

    def __init__(self, result):
        self._result = result
        self.called_with = None

    def get_compliance_status(self, action_result, device_id, device_type):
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
    conn._handle_get_compliance_status(dict(param))
    return captured["ar"], conn._client


def test_handler_rejects_blank_device_id():
    for param in ({"device_id": "  "}, {}):  # whitespace-only and missing-key both rejected
        ar, client = _run_handler((phantom.APP_SUCCESS, []), param)
        assert phantom.is_fail(ar.get_status())
        assert client.called_with is None


def test_handler_success_sets_total_and_message():
    recs = [
        {
            "device_id": "1",
            "applicable": True,
            "compliance_state": "COMPLIANT",
            "compliance_vendor": "Microsoft Intune",
            "vendor_device_ids": ["x"],
        },
    ]
    ar, client = _run_handler((phantom.APP_SUCCESS, recs), {"device_id": "1", "device_type": "computer"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert ar.get_summary()["total"] == 1
    assert len(ar.get_data()) == 1
    assert "1" in ar.get_message()
    assert client.called_with == ("1", "computer")


def test_handler_empty_is_success():
    ar, _ = _run_handler((phantom.APP_SUCCESS, []), {"device_id": "9"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert ar.get_summary()["total"] == 0


def test_handler_propagates_client_failure():
    # Client error (e.g. 404/not-found/invalid type) -> handler returns failed, no crash.
    ar, _ = _run_handler((phantom.APP_ERROR, None), {"device_id": "999"})
    assert phantom.is_fail(ar.get_status())


# ---- #112: a wrong-API-version 404 must not be relabeled "device not found" ----


def test_too_old_jamf_pro_404_is_not_relabeled_as_device_not_found():
    """The pre-check calls Pro v4 computers-inventory-detail (#112), which 404s for EVERY
    device id on a Jamf Pro too old to publish v4. Relabeling that as "no such device"
    would send an operator hunting a device id mid-incident when the real cause is the
    Jamf Pro version - so the original endpoint/status must survive.

    Jamf's own body is the discriminator: empty `errors: []` = the PATH is absent;
    populated `errors: [{code}]` = path resolved, RESOURCE missing.
    """
    v4_absent = "Jamf Pro API error on /pro/v4/computers-inventory-detail/1: HTTP 404 - {'httpStatus': 404, 'errors': []}"
    client = _client(device_exists=False, fail_message=v4_absent, body={"httpStatus": 404, "errors": []})
    ar = ActionResult()
    ret_val, records = client.get_compliance_status(ar, "1", consts.DEVICE_TYPE_COMPUTER)

    assert phantom.is_fail(ret_val)
    assert records is None
    # The diagnosis an operator needs must still be there...
    assert "/pro/v4/computers-inventory-detail/1" in ar.get_message()
    assert "404" in ar.get_message()
    # ...and it must NOT have been flattened into the not-found wording.
    assert "No computer found with ID" not in ar.get_message()


def test_missing_device_404_with_populated_errors_is_still_device_not_found():
    """The inverse: a real missing device (Jamf returns a populated errors list) keeps the
    friendly not-found message, so this fix doesn't regress the #34 behaviour."""
    real_missing = (
        "Jamf Pro API error on /pro/v4/computers-inventory-detail/999: HTTP 404 - "
        "{'httpStatus': 404, 'errors': [{'code': 'INVALID_ID', 'description': 'not found'}]}"
    )
    client = _client(device_exists=False, fail_message=real_missing)
    ar = ActionResult()
    ret_val, _records = client.get_compliance_status(ar, "999", consts.DEVICE_TYPE_COMPUTER)

    assert phantom.is_fail(ret_val)
    assert ar.get_message() == consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type=consts.DEVICE_TYPE_COMPUTER, id="999")


def test_computer_404_with_an_unparseable_body_is_not_relabeled():
    # A non-JSON (or otherwise unreadable) 404 body can't prove the RESOURCE is missing, so the
    # original message is kept rather than guessing "device not found".
    original = "Jamf Pro API error on /pro/v4/computers-inventory-detail/1: HTTP 404 - <html>Not Found</html>"
    client = _client(device_exists=False, fail_message=original, body=None)
    ar = ActionResult()
    client.get_compliance_status(ar, "1", consts.DEVICE_TYPE_COMPUTER)
    assert ar.get_message() == original


def test_a_long_populated_404_body_is_still_device_not_found():
    # The old substring check read the 500-char-truncated message; the parsed body has no limit.
    body = {"httpStatus": 404, "errors": [{"code": "INVALID_ID", "description": "x" * 600}]}
    client = _client(device_exists=False, body=body)
    ar = ActionResult()
    client.get_compliance_status(ar, "999", consts.DEVICE_TYPE_COMPUTER)
    assert ar.get_message() == consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type=consts.DEVICE_TYPE_COMPUTER, id="999")


def test_mobile_404_is_device_not_found_whatever_the_body():
    # The mobile pre-check is still v2, where a 404 only ever means the device is missing.
    client = _client(device_exists=False, body=None)
    ar = ActionResult()
    client.get_compliance_status(ar, "5", consts.DEVICE_TYPE_MOBILE)
    assert ar.get_message() == consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type=consts.DEVICE_TYPE_MOBILE, id="5")
