# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `get device` action (issue #3).

The Jamf API is mocked - these never hit a live tenant. We exercise the client's
device lookup directly: the computer-vs-mobile endpoint branch, the field
normalization for each shape, and the error / invalid-input paths.
"""

import phantom.app as phantom
from phantom.action_result import ActionResult

import jamf_consts as consts
from jamf_client import JamfClient


def _client():
    config = {
        consts.JAMF_CONFIG_REGION: "eu",
        consts.JAMF_CONFIG_TENANT_ID: "e77c1408-10c8-4007-b177-abc9157fbcaa",
        consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
        consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
    }
    return JamfClient(connector=object(), config=config)


# Trimmed real-shape payloads (verified against Jamf Pro API v11.28.0).
COMPUTER_RAW = {
    "id": "234",
    "udid": "EBBFENThis-is-a-udid",
    "general": {"name": "MacBook-Pro-001", "managementId": "abc-123-mgmt-uuid"},
    "hardware": {"serialNumber": "C02ABC123", "macAddress": "AA:BB:CC:DD:EE:FF"},
    "userAndLocation": {"username": "jdoe", "email": "jdoe@example.com"},
}
MOBILE_RAW = {
    "id": "77",
    "udid": "0dad565fmobiledudid",
    "name": "Field iPad",
    "serialNumber": "DMQVGC0DHLA0",
    "wifiMacAddress": "C4:84:66:92:78:00",
    "username": "fieldtech",
    "managementId": "73226fb6-61df-4c10-9552-eb9bc353d507",
}


def test_normalize_computer_maps_sectioned_fields():
    rec = JamfClient._normalize_device(COMPUTER_RAW, consts.DEVICE_TYPE_COMPUTER)
    assert rec["id"] == "234"
    assert rec["type"] == "computer"
    assert rec["udid"] == "EBBFENThis-is-a-udid"
    assert rec["management_id"] == "abc-123-mgmt-uuid"
    assert rec["serial_number"] == "C02ABC123"
    assert rec["mac_address"] == "AA:BB:CC:DD:EE:FF"
    assert rec["username"] == "jdoe"
    assert rec["email"] == "jdoe@example.com"
    assert rec["general"]["name"] == "MacBook-Pro-001"


def test_normalize_mobile_maps_flat_fields():
    rec = JamfClient._normalize_device(MOBILE_RAW, consts.DEVICE_TYPE_MOBILE)
    assert rec["id"] == "77"
    assert rec["type"] == "mobile"
    # managementId / wifiMacAddress / name live at the top level on the basic endpoint
    assert rec["management_id"] == "73226fb6-61df-4c10-9552-eb9bc353d507"
    assert rec["mac_address"] == "C4:84:66:92:78:00"
    assert rec["serial_number"] == "DMQVGC0DHLA0"
    assert rec["username"] == "fieldtech"
    assert rec["general"]["name"] == "Field iPad"
    assert rec["email"] is None


def test_normalize_tolerates_missing_sections():
    # A sparse record must not raise - every field falls back to None.
    rec = JamfClient._normalize_device({}, consts.DEVICE_TYPE_COMPUTER)
    assert rec["management_id"] is None
    assert rec["general"]["name"] is None


def test_get_device_computer_uses_computer_endpoint():
    client = _client()
    calls = {}

    def fake_make_request(endpoint, action_result, method="get", **kwargs):
        calls["endpoint"] = endpoint
        return phantom.APP_SUCCESS, COMPUTER_RAW

    client.make_request = fake_make_request
    ret_val, rec = client.get_device(ActionResult(), "234", consts.DEVICE_TYPE_COMPUTER)

    assert ret_val == phantom.APP_SUCCESS
    assert calls["endpoint"] == "/pro/v4/computers-inventory-detail/234"
    assert rec["management_id"] == "abc-123-mgmt-uuid"


def test_get_device_mobile_uses_mobile_endpoint():
    client = _client()
    calls = {}

    def fake_make_request(endpoint, action_result, method="get", **kwargs):
        calls["endpoint"] = endpoint
        return phantom.APP_SUCCESS, MOBILE_RAW

    client.make_request = fake_make_request
    ret_val, rec = client.get_device(ActionResult(), "77", consts.DEVICE_TYPE_MOBILE)

    assert ret_val == phantom.APP_SUCCESS
    assert calls["endpoint"] == "/pro/v2/mobile-devices/77"
    assert rec["type"] == "mobile"


def test_get_device_invalid_type_is_clean_error():
    client = _client()
    # Should not even attempt a request for an unknown device type.
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    ret_val, rec = client.get_device(ActionResult(), "1", "tablet")

    assert phantom.is_fail(ret_val)
    assert rec is None


def test_get_device_propagates_api_failure():
    client = _client()

    def fake_make_request(endpoint, action_result, method="get", **kwargs):
        # Mimic a 404/5xx: make_request sets the error status and returns no body.
        return action_result.set_status(phantom.APP_ERROR, "HTTP 404"), None

    client.make_request = fake_make_request
    ret_val, rec = client.get_device(ActionResult(), "999999", consts.DEVICE_TYPE_COMPUTER)

    assert phantom.is_fail(ret_val)
    assert rec is None
