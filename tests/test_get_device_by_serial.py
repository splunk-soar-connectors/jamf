# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `get device by serial` action (issue #30).

The Jamf API is mocked - these never hit a live tenant. Covers:
- `_normalize_device` against BOTH mobile shapes: the flat basic endpoint (used by
  `get device`) and the NESTED `/mobile-devices/detail` search shape this action
  actually queries (mobileDeviceId / general.* / hardware.* / userAndLocation.*).
  The nested case is the C1 regression guard - the old code read flat and returned
  null id/serial/management_id for a successful mobile match.
- the client search: computer + best-effort mobile, the (status, devices, skipped)
  contract, 0-match, and fatal-vs-non-fatal.
- the `_handle_get_device_by_serial` handler: blank input, success/no-match
  messages, summary.total, multi-match, and skipped surfacing.
"""

import phantom.app as phantom
from phantom.action_result import ActionResult
from phantom.base_connector import BaseConnector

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
    return JamfClient(connector=BaseConnector(), config=config)


# Computer search result (computers-inventory, sectioned).
COMPUTER_RESULT = {
    "id": "234",
    "udid": "EBBFENNL-AABB-CCDD-EEFF-001122334455",
    "general": {"name": "MacBook-Pro-001", "managementId": "abc-123-mgmt-uuid"},
    "hardware": {"serialNumber": "C02ABC123XYZ", "macAddress": "AA:BB:CC:DD:EE:FF"},
    "userAndLocation": {"username": "jdoe", "email": "jdoe@example.com"},
}
# Mobile result from the /mobile-devices/detail SEARCH endpoint - NESTED shape
# (verified vs Jamf Pro API v11.28.0). id is mobileDeviceId; name/udid/managementId
# under general; serial/mac under hardware; user under userAndLocation.
MOBILE_DETAIL_RESULT = {
    "mobileDeviceId": "77",
    "general": {
        "displayName": "Field iPad",
        "udid": "0dad565fmobiledudid",
        "managementId": "73226fb6-61df-4c10-9552-eb9bc353d507",
    },
    "hardware": {"serialNumber": "DMQVGC0DHLA0", "wifiMacAddress": "C4:84:66:92:78:00"},
    "userAndLocation": {"username": "fieldtech", "emailAddress": "fieldtech@example.com"},
}
# Mobile result from the basic GET /mobile-devices/{id} endpoint - FLAT shape
# (what `get device` uses); the shared normalizer must still handle it.
MOBILE_BASIC_RESULT = {
    "id": "77",
    "name": "Field iPad",
    "udid": "0dad565fmobiledudid",
    "serialNumber": "DMQVGC0DHLA0",
    "wifiMacAddress": "C4:84:66:92:78:00",
    "managementId": "73226fb6-61df-4c10-9552-eb9bc353d507",
    "username": "fieldtech",
}


def _fake_make_request(computer_results=None, mobile=None):
    """make_request stub dispatching on endpoint. `mobile` is a list of results or
    the sentinel "FAIL" to simulate a denied/failed mobile read."""

    def fake(endpoint, action_result, method="get", **kwargs):
        if endpoint == consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT:
            return phantom.APP_SUCCESS, {"results": computer_results or []}
        if endpoint == consts.JAMF_MOBILE_DEVICES_DETAIL_ENDPOINT:
            if mobile == "FAIL":
                return action_result.set_status(phantom.APP_ERROR, "HTTP 403 - read mobile devices"), None
            return phantom.APP_SUCCESS, {"results": mobile or []}
        raise AssertionError(f"unexpected endpoint: {endpoint}")

    return fake


# ----- normalizer (both mobile shapes) -----


def test_normalize_mobile_detail_nested_populates_all_fields():
    # C1 regression guard: the nested search shape must populate id/serial/mac/
    # management_id (the old flat reads returned None for all of these).
    rec = JamfClient._normalize_device(MOBILE_DETAIL_RESULT, consts.DEVICE_TYPE_MOBILE)
    assert rec == {
        "id": "77",
        "type": "mobile",
        "udid": "0dad565fmobiledudid",
        "management_id": "73226fb6-61df-4c10-9552-eb9bc353d507",
        "serial_number": "DMQVGC0DHLA0",
        "mac_address": "C4:84:66:92:78:00",
        "username": "fieldtech",
        "email": "fieldtech@example.com",
        "general": {"name": "Field iPad"},
    }


def test_normalize_mobile_basic_flat_still_works():
    # The shared normalizer must keep working for the basic endpoint (`get device`).
    rec = JamfClient._normalize_device(MOBILE_BASIC_RESULT, consts.DEVICE_TYPE_MOBILE)
    assert rec["id"] == "77"
    assert rec["management_id"] == "73226fb6-61df-4c10-9552-eb9bc353d507"
    assert rec["serial_number"] == "DMQVGC0DHLA0"
    assert rec["mac_address"] == "C4:84:66:92:78:00"
    assert rec["username"] == "fieldtech"
    assert rec["email"] is None  # basic endpoint carries no email
    assert rec["general"]["name"] == "Field iPad"


def test_normalize_coerces_integer_id_to_string():
    # Manifest declares data.*.id as string; coerce so an int id from the API holds.
    comp = JamfClient._normalize_device({"id": 234, "general": {}}, consts.DEVICE_TYPE_COMPUTER)
    mob = JamfClient._normalize_device({"mobileDeviceId": 77}, consts.DEVICE_TYPE_MOBILE)
    assert comp["id"] == "234" and isinstance(comp["id"], str)
    assert mob["id"] == "77" and isinstance(mob["id"], str)


# ----- client: get_devices_by_serial -----


def test_get_devices_by_serial_computer_match():
    client = _client()
    client.make_request = _fake_make_request(computer_results=[COMPUTER_RESULT], mobile=[])
    ret_val, devices, skipped = client.get_devices_by_serial(ActionResult(), "C02ABC123XYZ")
    assert ret_val == phantom.APP_SUCCESS
    assert skipped == []
    assert len(devices) == 1
    assert devices[0]["id"] == "234"
    assert devices[0]["type"] == "computer"
    assert devices[0]["management_id"] == "abc-123-mgmt-uuid"


def test_get_devices_by_serial_mobile_match_is_normalized():
    client = _client()
    client.make_request = _fake_make_request(computer_results=[], mobile=[MOBILE_DETAIL_RESULT])
    ret_val, devices, skipped = client.get_devices_by_serial(ActionResult(), "DMQVGC0DHLA0")
    assert ret_val == phantom.APP_SUCCESS
    assert skipped == []
    assert len(devices) == 1
    assert devices[0]["type"] == "mobile"
    # the fields that were null under the bug:
    assert devices[0]["management_id"] == "73226fb6-61df-4c10-9552-eb9bc353d507"
    assert devices[0]["serial_number"] == "DMQVGC0DHLA0"
    assert devices[0]["general"]["name"] == "Field iPad"


def test_get_devices_by_serial_mobile_failure_is_non_fatal_and_surfaced():
    client = _client()
    client.make_request = _fake_make_request(computer_results=[COMPUTER_RESULT], mobile="FAIL")
    ret_val, devices, skipped = client.get_devices_by_serial(ActionResult(), "C02ABC123XYZ")
    assert ret_val == phantom.APP_SUCCESS
    assert len(devices) == 1 and devices[0]["type"] == "computer"
    # I1: the denied mobile read is recorded, not swallowed.
    assert len(skipped) == 1
    assert skipped[0].startswith("mobile devices:") and "403" in skipped[0]


def test_get_devices_by_serial_no_match_is_empty_success():
    client = _client()
    client.make_request = _fake_make_request(computer_results=[], mobile=[])
    ret_val, devices, skipped = client.get_devices_by_serial(ActionResult(), "NOSUCHSERIAL")
    assert ret_val == phantom.APP_SUCCESS
    assert devices == [] and skipped == []


def test_get_devices_by_serial_computer_error_is_fatal():
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (ar.set_status(phantom.APP_ERROR, "HTTP 500"), None)
    ret_val, devices, _skipped = client.get_devices_by_serial(ActionResult(), "C02ABC123XYZ")
    assert phantom.is_fail(ret_val)
    assert devices is None


# ----- handler: _handle_get_device_by_serial -----


class _FakeClient:
    """Stand-in for JamfClient returning a canned (status, devices, skipped)."""

    def __init__(self, result):
        self._result = result
        self.called_with = None

    def get_devices_by_serial(self, action_result, serial):
        self.called_with = serial
        return self._result


def _run_handler(result, param):
    """Drive _handle_get_device_by_serial with a fake client; return the captured
    ActionResult so tests can inspect status/message/summary/data."""
    conn = JamfConnector()
    conn._client = _FakeClient(result)
    captured = {}

    def capture(ar):
        captured["ar"] = ar
        return ar

    conn.add_action_result = capture
    conn._handle_get_device_by_serial(dict(param))
    return captured["ar"], conn._client


def test_handler_rejects_blank_serial():
    ar, client = _run_handler((phantom.APP_SUCCESS, [], []), {"serial_number": "   "})
    assert phantom.is_fail(ar.get_status())
    assert client.called_with is None  # never reached the client


def test_handler_strips_rsql_metachars_from_serial():
    # A serial carrying the RSQL string delimiter (") / wildcard (*) must be sanitized before
    # it's built into hardware.serialNumber=="..." (parity with the name/username lookups),
    # so it can't break out of the quoted value or broaden the match.
    _ar, client = _run_handler((phantom.APP_SUCCESS, [], []), {"serial_number": 'C02" or general.name=="*'})
    assert client.called_with is not None  # not rejected (there's real content left)
    assert '"' not in client.called_with and "*" not in client.called_with


def test_handler_rejects_metachar_only_serial():
    # Input that is ONLY metacharacters strips to empty -> would be a match-all filter; reject
    # it and never call the client.
    ar, client = _run_handler((phantom.APP_SUCCESS, [], []), {"serial_number": '*"*'})
    assert phantom.is_fail(ar.get_status())
    assert client.called_with is None


def test_handler_success_sets_total_and_message():
    dev = {"id": "234", "type": "computer"}
    ar, _ = _run_handler((phantom.APP_SUCCESS, [dev], []), {"serial_number": "C02ABC123XYZ"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert ar.get_summary()["total"] == 1
    assert ar.get_data() == [dev]
    assert "C02ABC123XYZ" in ar.get_message()


def test_handler_no_match_message():
    ar, _ = _run_handler((phantom.APP_SUCCESS, [], []), {"serial_number": "NOPE"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert ar.get_summary()["total"] == 0
    assert "No device found" in ar.get_message()


def test_handler_multi_match_returns_all():
    devs = [{"id": "1", "type": "computer"}, {"id": "2", "type": "mobile"}]
    ar, _ = _run_handler((phantom.APP_SUCCESS, devs, []), {"serial_number": "DUP"})
    assert ar.get_summary()["total"] == 2
    assert len(ar.get_data()) == 2


def test_handler_surfaces_skipped():
    ar, _ = _run_handler(
        (phantom.APP_SUCCESS, [{"id": "234", "type": "computer"}], ["mobile devices: HTTP 403 - read mobile devices"]),
        {"serial_number": "C02ABC123XYZ"},
    )
    assert ar.get_summary()["skipped"] == "mobile devices: HTTP 403 - read mobile devices"
    assert "skipped" in ar.get_message()


# ---- #112 review: the serial lookup was left out of the fail-closed fix ----
#
# Its COMPUTER leg is fatal, so the v4-404 case was already loud. The inverse was not: a
# denied mobile leg with no computer match returned APP_SUCCESS + "No device found for
# serial X". An analyst pasting a stolen iPad's serial into a containment playbook would
# get a confident negative for a device Jamf actually holds - the same unprovable-negative
# class fixed for the name/username/MAC lookups, and the four siblings must agree.


def test_no_match_with_denied_mobile_leg_fails_closed():
    client = _client()
    client.make_request = _fake_make_request(computer_results=[], mobile="FAIL")
    ar = ActionResult()
    ret_val, devices, skipped = client.get_devices_by_serial(ar, "C02ABC123XYZ")

    assert phantom.is_fail(ret_val), "0 matches + an unsearchable platform is not a provable negative"
    assert devices is None
    assert len(skipped) == 1 and "mobile devices" in skipped[0]
    assert "INCONCLUSIVE" in ar.get_message()
    assert "No device found" not in ar.get_message()


def test_match_found_with_denied_mobile_leg_still_succeeds():
    """A positive answer stays useful even when a platform was unavailable - only the
    negative is unprovable. (Pins that the fail-closed rule didn't over-correct.)"""
    client = _client()
    client.make_request = _fake_make_request(computer_results=[COMPUTER_RESULT], mobile="FAIL")
    ret_val, devices, skipped = client.get_devices_by_serial(ActionResult(), "C02ABC123XYZ")

    assert ret_val == phantom.APP_SUCCESS
    assert len(devices) == 1
    assert len(skipped) == 1


# ---- #114 review: the unreadable-2xx guard on BOTH legs ----
#
# The mobile leg got this guard first and the COMPUTER leg was missed — reintroducing the
# exact false "No device found for serial X" the fail-closed rule exists to prevent, because
# an unreadable computer body yields 0 matches with an EMPTY `skipped`, so the gate can't
# fire. A str body additionally raised AttributeError out of handle_action. Both legs now go
# through JamfClient.read_search_results().


def _legs(computer_body=None, mobile_body=None):
    """make_request stub returning a chosen body per platform."""

    def fake(endpoint, ar, method="get", **kw):
        if consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT in endpoint:
            return phantom.APP_SUCCESS, computer_body
        return phantom.APP_SUCCESS, mobile_body

    return fake


def test_computer_leg_unreadable_2xx_fails_loudly():
    """The computer leg is the reliable one (fatal on error), so an unreadable 2xx is an
    error — not an empty fleet. Parametrised over every shape make_request can hand back."""
    for label, body in [
        ("empty body", None),
        ("non-JSON string", "<html>gateway timeout</html>"),
        ("neither known key", {"unexpected": True}),
        ("non-list results", {"results": "nope"}),
        ("renamed wrapper", {"totalCount": 3, "computers": [{"id": "1"}]}),
    ]:
        client = _client()
        client.make_request = _legs(computer_body=body, mobile_body={"results": []})
        ar = ActionResult()
        ret_val, devices, _skipped = client.get_devices_by_serial(ar, "C02ABC123XYZ")

        assert phantom.is_fail(ret_val), f"{label}: must not read as an empty fleet"
        assert devices is None, label
        assert "No device found" not in (ar.get_message() or ""), label
        assert consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT in ar.get_message(), label


def test_mobile_leg_unreadable_2xx_is_a_skip_then_fails_closed():
    """Best-effort leg, so an unreadable body is recorded as a SKIP — which then trips the
    fail-closed rule because nothing matched. (Deleting this guard previously left all
    tests green.)"""
    client = _client()
    client.make_request = _legs(computer_body={"results": []}, mobile_body=None)
    ar = ActionResult()
    ret_val, devices, skipped = client.get_devices_by_serial(ar, "C02ABC123XYZ")

    assert phantom.is_fail(ret_val)
    assert devices is None
    assert len(skipped) == 1 and "mobile devices" in skipped[0]
    assert "INCONCLUSIVE" in ar.get_message()


def test_mobile_leg_unreadable_but_computer_matched_still_succeeds():
    """A positive answer stays useful — only the negative is unprovable."""
    client = _client()
    client.make_request = _legs(computer_body={"results": [COMPUTER_RESULT]}, mobile_body=None)
    ret_val, devices, skipped = client.get_devices_by_serial(ActionResult(), "C02ABC123XYZ")

    assert ret_val == phantom.APP_SUCCESS
    assert len(devices) == 1
    assert len(skipped) == 1


def test_total_count_zero_without_results_key_is_a_valid_empty_search():
    """Guards over-correction on both legs: `{"totalCount": 0}` is a REAL empty result set
    (neither field is required by the v4 search schema), so it must stay a clean success."""
    client = _client()
    client.make_request = _legs(computer_body={"totalCount": 0}, mobile_body={"totalCount": 0})
    ret_val, devices, skipped = client.get_devices_by_serial(ActionResult(), "NOSUCHSERIAL")

    assert ret_val == phantom.APP_SUCCESS
    assert devices == [] and skipped == []


def test_computer_leg_is_FATAL_not_a_skip_when_unreadable():
    """Pins the per-leg policy, which nothing covered: the computer leg is documented as the
    reliable one, so an unreadable body must FAIL the action — not be softened into a skip.

    Without this, the natural "make it symmetric" cleanup (swapping the computer leg's
    `return APP_ERROR` for a `skipped.append(...)`) leaves the whole suite green while
    producing APP_SUCCESS with a mobile match and the computer platform never searched — a
    partial answer presented as a complete one. Confirmed by mutation (#114 review round 2).
    """
    client = _client()
    client.make_request = _legs(
        computer_body=None,  # unreadable
        mobile_body={"results": [MOBILE_DETAIL_RESULT]},  # a real mobile match
    )
    ar = ActionResult()
    ret_val, devices, _skipped = client.get_devices_by_serial(ar, "C02ABC123XYZ")

    assert phantom.is_fail(ret_val), "a mobile match must not mask an unsearched computer platform - the computer leg is fatal"
    assert devices is None
    assert consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT in (ar.get_message() or "")
