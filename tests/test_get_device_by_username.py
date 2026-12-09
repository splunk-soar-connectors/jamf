# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `get_device_by_username` action (#32).

Reuses the shared _search_devices/_query_platform + normalizers (covered by the
get_device_by_name tests); these focus on the handler: exact username filters per
platform, input sanitization, and the best-effort / no-match behavior.
"""

import phantom.app as phantom

import jamf_consts as consts
from jamf_connector import JamfConnector


COMPUTERS = consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT
MOBILE = consts.JAMF_MOBILE_DEVICES_DETAIL_ENDPOINT

COMPUTER_REC = {
    "id": "1",
    "udid": "UDID-C",
    "general": {"name": "host-a", "managementId": "mgmt-c"},
    "hardware": {"serialNumber": "SER-C", "macAddress": "AA:BB:CC:DD:EE:01"},
    "userAndLocation": {"username": "jdoe", "email": "jdoe@example.com"},
}
MOBILE_REC = {
    "mobileDeviceId": 2,
    "general": {"displayName": "host-b", "udid": "UDID-M", "managementId": "mgmt-m"},
    "hardware": {"serialNumber": "SER-M", "wifiMacAddress": "AA:BB:CC:DD:EE:02"},
    "userAndLocation": {"username": "jdoe", "emailAddress": "jdoe@example.com"},
}


class _FakeClient:
    def __init__(self, responses, errors=None):
        self._responses = responses
        self._errors = errors or {}
        self.calls = []

    def make_request(self, endpoint, action_result, **kwargs):
        self.calls.append((endpoint, kwargs))
        status, body = self._responses[endpoint]
        if status == phantom.APP_ERROR:
            action_result.set_status(phantom.APP_ERROR, self._errors.get(endpoint, "query failed"))
        return status, body


def _connector(responses, errors=None):
    conn = JamfConnector()
    conn._client = _FakeClient(responses, errors)
    captured = {}
    base_add = conn.add_action_result

    def _capture(ar):
        captured["ar"] = ar
        return base_add(ar)

    conn.add_action_result = _capture
    conn._captured = captured
    return conn


def _filter_for(conn, endpoint):
    return next(c[1]["params"]["filter"] for c in conn._client.calls if c[0] == endpoint)


def test_handler_builds_exact_per_platform_username_filters():
    responses = {
        COMPUTERS: (phantom.APP_SUCCESS, {"results": [COMPUTER_REC]}),
        MOBILE: (phantom.APP_SUCCESS, {"results": [MOBILE_REC]}),
    }
    conn = _connector(responses)
    ret_val = conn._handle_get_device_by_username({"username": "jdoe"})

    assert ret_val == phantom.APP_SUCCESS
    # exact match (NO wildcards); computer vs mobile use different field names
    assert _filter_for(conn, COMPUTERS) == 'userAndLocation.username=="jdoe"'
    assert _filter_for(conn, MOBILE) == 'username=="jdoe"'

    ar = conn._captured["ar"]
    assert ar.get_summary()["total"] == 2
    # results carry the shared device-record shape across both platforms
    assert [d["type"] for d in ar.get_data()] == ["computer", "mobile"]
    assert ar.get_data()[0]["username"] == "jdoe"


def test_handler_sanitizes_rsql_metachars():
    responses = {
        COMPUTERS: (phantom.APP_SUCCESS, {"results": []}),
        MOBILE: (phantom.APP_SUCCESS, {"results": []}),
    }
    conn = _connector(responses)
    conn._handle_get_device_by_username({"username": 'jd*oe"'})
    # both the wildcard and the quote must be stripped (exact-match contract)
    assert _filter_for(conn, COMPUTERS) == 'userAndLocation.username=="jdoe"'
    assert _filter_for(conn, MOBILE) == 'username=="jdoe"'


def test_handler_rejects_blank_input():
    conn = _connector({})
    assert conn._handle_get_device_by_username({"username": "   "}) == phantom.APP_ERROR


def test_handler_rejects_missing_username_key():
    # entirely absent key hits the `(param.get(...) or "")` None branch, not the blank-string branch
    conn = _connector({})
    assert conn._handle_get_device_by_username({}) == phantom.APP_ERROR


def test_handler_rejects_metachar_only_input():
    conn = _connector({})
    assert conn._handle_get_device_by_username({"username": '"*'}) == phantom.APP_ERROR
    assert conn._client.calls == []


def test_handler_returns_full_record_for_each_platform():
    responses = {
        COMPUTERS: (phantom.APP_SUCCESS, {"results": [COMPUTER_REC]}),
        MOBILE: (phantom.APP_SUCCESS, {"results": [MOBILE_REC]}),
    }
    conn = _connector(responses)
    conn._handle_get_device_by_username({"username": "jdoe"})
    comp, mob = conn._captured["ar"].get_data()
    assert comp == {
        "id": "1",
        "type": "computer",
        "udid": "UDID-C",
        "management_id": "mgmt-c",
        "serial_number": "SER-C",
        "mac_address": "AA:BB:CC:DD:EE:01",
        "username": "jdoe",
        "email": "jdoe@example.com",
        "general": {"name": "host-a"},
    }
    assert mob == {
        "id": "2",
        "type": "mobile",
        "udid": "UDID-M",
        "management_id": "mgmt-m",
        "serial_number": "SER-M",
        "mac_address": "AA:BB:CC:DD:EE:02",
        "username": "jdoe",
        "email": "jdoe@example.com",
        "general": {"name": "host-b"},
    }


def test_handler_returns_all_matches_within_a_platform():
    rec2 = {**COMPUTER_REC, "id": "3", "general": {**COMPUTER_REC["general"], "name": "host-c"}}
    responses = {
        COMPUTERS: (phantom.APP_SUCCESS, {"results": [COMPUTER_REC, rec2]}),
        MOBILE: (phantom.APP_SUCCESS, {"results": [MOBILE_REC]}),
    }
    conn = _connector(responses)
    conn._handle_get_device_by_username({"username": "jdoe"})
    ar = conn._captured["ar"]
    assert ar.get_summary()["total"] == 3
    assert len(ar.get_data()) == 3


def test_handler_both_platforms_fail_surfaces_every_reason():
    # both-fail must report EVERY platform's reason, not just the last (mobile) one.
    responses = {COMPUTERS: (phantom.APP_ERROR, None), MOBILE: (phantom.APP_ERROR, None)}
    errors = {COMPUTERS: "HTTP 401 - bad token", MOBILE: "HTTP 403 - forbidden"}
    conn = _connector(responses, errors)
    ret_val = conn._handle_get_device_by_username({"username": "jdoe"})
    assert ret_val == phantom.APP_ERROR
    msg = conn._captured["ar"].get_message()
    assert "computers" in msg and "401" in msg
    assert "mobile devices" in msg and "403" in msg


def test_handler_no_match_succeeds_clean():
    responses = {
        COMPUTERS: (phantom.APP_SUCCESS, {"results": []}),
        MOBILE: (phantom.APP_SUCCESS, {"results": []}),
    }
    conn = _connector(responses)
    ret_val = conn._handle_get_device_by_username({"username": "ghost"})
    assert ret_val == phantom.APP_SUCCESS
    ar = conn._captured["ar"]
    assert ar.get_summary()["total"] == 0
    assert "No device found" in ar.get_message()


def test_handler_partial_success_surfaces_skipped():
    responses = {
        COMPUTERS: (phantom.APP_SUCCESS, {"results": [COMPUTER_REC]}),
        MOBILE: (phantom.APP_ERROR, None),
    }
    errors = {MOBILE: "HTTP 403 - Forbidden"}
    conn = _connector(responses, errors)
    ret_val = conn._handle_get_device_by_username({"username": "jdoe"})

    assert ret_val == phantom.APP_SUCCESS
    ar = conn._captured["ar"]
    assert ar.get_summary()["total"] == 1
    assert "mobile devices" in ar.get_summary()["skipped"]
    assert "skipped" in ar.get_message()


# ---- #112 fail-closed: unreachable computer fleet must not read as "no match" ----


def test_username_lookup_fails_closed_when_computers_unreachable_and_no_match():
    """#112: the Pro v4 computer endpoint 404s on Jamf Pro versions that predate it while the v2
    mobile query returns 0. A username lookup is often the FIRST step of a stolen-device
    playbook, so a false 'no device for this user' is the worst possible answer here."""
    responses = {
        COMPUTERS: (phantom.APP_ERROR, None),
        MOBILE: (phantom.APP_SUCCESS, {"results": []}),
    }
    v4_404 = f"Jamf Pro API error on {COMPUTERS}: HTTP 404 - {{'httpStatus': 404, 'errors': []}}"
    conn = _connector(responses, {COMPUTERS: v4_404})
    ret_val = conn._handle_get_device_by_username({"username": "jdoe"})

    assert phantom.is_fail(ret_val)
    ar = conn._captured["ar"]
    assert "No device found" not in ar.get_message()
    assert "INCONCLUSIVE" in ar.get_message()
    assert not ar.get_data()


def test_username_lookup_genuine_no_match_still_succeeds():
    responses = {
        COMPUTERS: (phantom.APP_SUCCESS, {"results": []}),
        MOBILE: (phantom.APP_SUCCESS, {"results": []}),
    }
    conn = _connector(responses)
    ret_val = conn._handle_get_device_by_username({"username": "nobody"})

    assert ret_val == phantom.APP_SUCCESS
    assert conn._captured["ar"].get_summary()["total"] == 0
