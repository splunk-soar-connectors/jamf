# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `get_device_by_name` action (#31).

Uses the phantom/requests stubs from conftest.py - no SOAR platform needed.
The action searches computers (computers-inventory, general.name) and mobile
devices (mobile-devices/detail, displayName) by a wildcard RSQL filter. Computer
records are normalized through the shared JamfClient._normalize_device; mobile
/detail records through JamfConnector._normalize_mobile_detail - both emit the
same device-record shape as get_device / get_device_by_serial.
"""

import phantom.app as phantom
from phantom.action_result import ActionResult

import jamf_consts as consts
from jamf_client import JamfClient
from jamf_connector import JamfConnector


COMPUTERS = consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT
MOBILE = consts.JAMF_MOBILE_DEVICES_DETAIL_ENDPOINT

# Real (sectioned) response shapes the action normalizes into one device record:
# - computers-inventory: general / hardware / userAndLocation; id at top level
# - mobile-devices/detail: same sections but name=general.displayName,
#   mac=hardware.wifiMacAddress, id=mobileDeviceId, email=userAndLocation.emailAddress
COMPUTER_REC = {
    "id": "1",
    "udid": "UDID-C",
    "general": {"name": "host-a", "managementId": "mgmt-c"},
    "hardware": {"serialNumber": "SER-C", "macAddress": "AA:BB:CC:DD:EE:01"},
    "userAndLocation": {"username": "jdoe", "email": "jdoe@example.com"},
}
MOBILE_REC = {
    "mobileDeviceId": 2,
    "general": {"displayName": "host-a", "udid": "UDID-M", "managementId": "mgmt-m"},
    "hardware": {"serialNumber": "SER-M", "wifiMacAddress": "AA:BB:CC:DD:EE:02"},
    "userAndLocation": {"username": "jrow", "emailAddress": "jrow@example.com"},
}


class _FakeClient:
    """Returns canned (status, body) per endpoint and records calls made.
    Mirrors jamf_client.make_request, which sets an error message on the
    action_result when a request fails - so partial-success notes are realistic."""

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


# ---- search/merge + shared-normalizer shape ----


def test_search_merges_and_normalizes_both_platforms():
    responses = {
        COMPUTERS: (phantom.APP_SUCCESS, {"results": [COMPUTER_REC]}),
        MOBILE: (phantom.APP_SUCCESS, {"results": [MOBILE_REC]}),
    }
    conn = _connector(responses)
    ret_val, devices, skipped = conn._search_devices(ActionResult(), 'general.name=="*host*"', 'displayName=="*host*"')

    assert ret_val == phantom.APP_SUCCESS
    assert skipped == []
    assert [d["type"] for d in devices] == ["computer", "mobile"]
    assert [d["id"] for d in devices] == ["1", "2"]

    comp = devices[0]
    assert comp["general"]["name"] == "host-a"
    assert comp["serial_number"] == "SER-C"
    assert comp["mac_address"] == "AA:BB:CC:DD:EE:01"
    assert comp["management_id"] == "mgmt-c"
    assert comp["email"] == "jdoe@example.com"

    mob = devices[1]
    assert mob["general"]["name"] == "host-a"
    assert mob["serial_number"] == "SER-M"
    assert mob["management_id"] == "mgmt-m"


def test_normalize_mobile_detail_emits_full_shared_shape():
    # The /detail mobile normalizer must produce the complete device-record contract.
    out = JamfConnector._normalize_mobile_detail(MOBILE_REC)
    assert out == {
        "id": "2",
        "type": "mobile",
        "udid": "UDID-M",
        "management_id": "mgmt-m",
        "serial_number": "SER-M",
        "mac_address": "AA:BB:CC:DD:EE:02",
        "username": "jrow",
        "email": "jrow@example.com",
        "general": {"name": "host-a"},
    }


def test_mobile_and_computer_normalizers_emit_identical_key_set():
    # Drift guard: the mobile (/detail) and shared computer normalizers must expose
    # the exact same keys, so playbooks see one consistent record shape.
    mob_keys = set(JamfConnector._normalize_mobile_detail(MOBILE_REC).keys())
    comp_keys = set(JamfClient._normalize_device(COMPUTER_REC, consts.DEVICE_TYPE_COMPUTER).keys())
    assert mob_keys == comp_keys


def test_search_returns_empty_when_no_match():
    responses = {
        COMPUTERS: (phantom.APP_SUCCESS, {"results": []}),
        MOBILE: (phantom.APP_SUCCESS, {"totalCount": 0}),
    }
    conn = _connector(responses)
    ret_val, devices, skipped = conn._search_devices(ActionResult(), 'general.name=="*nope*"', 'displayName=="*nope*"')
    assert ret_val == phantom.APP_SUCCESS
    assert devices == []
    assert skipped == []


# ---- best-effort / partial success ----


def test_search_partial_success_when_mobile_fails():
    responses = {
        COMPUTERS: (phantom.APP_SUCCESS, {"results": [COMPUTER_REC]}),
        MOBILE: (phantom.APP_ERROR, None),
    }
    errors = {MOBILE: "HTTP 403 - Forbidden"}
    conn = _connector(responses, errors)
    ret_val, devices, skipped = conn._search_devices(ActionResult(), 'general.name=="*host*"', 'displayName=="*host*"')

    assert ret_val == phantom.APP_SUCCESS
    assert [d["id"] for d in devices] == ["1"]
    assert len(skipped) == 1 and skipped[0].startswith("mobile devices:") and "403" in skipped[0]
    # both platforms attempted - mobile failure does not abort the computer query
    assert [c[0] for c in conn._client.calls] == [COMPUTERS, MOBILE]


def test_search_errors_only_when_both_platforms_fail():
    responses = {COMPUTERS: (phantom.APP_ERROR, None), MOBILE: (phantom.APP_ERROR, None)}
    conn = _connector(responses)
    ret_val, devices, skipped = conn._search_devices(ActionResult(), 'general.name=="*x*"', 'displayName=="*x*"')
    assert ret_val == phantom.APP_ERROR
    assert devices is None
    assert len(skipped) == 2


# ---- wildcard filter construction ----


def test_handler_builds_wildcard_filters():
    responses = {
        COMPUTERS: (phantom.APP_SUCCESS, {"results": [COMPUTER_REC]}),
        MOBILE: (phantom.APP_SUCCESS, {"results": []}),
    }
    conn = _connector(responses)
    ret_val = conn._handle_get_device_by_name({"device_name": "host"})
    assert ret_val == phantom.APP_SUCCESS
    assert _filter_for(conn, COMPUTERS) == 'general.name=="*host*"'
    assert _filter_for(conn, MOBILE) == 'displayName=="*host*"'
    assert conn._captured["ar"].get_summary()["total"] == 1


def test_handler_sanitizes_rsql_metachars_from_input():
    responses = {
        COMPUTERS: (phantom.APP_SUCCESS, {"results": []}),
        MOBILE: (phantom.APP_SUCCESS, {"results": []}),
    }
    conn = _connector(responses)
    # a stray " could break out of the quoted value; a stray * would broaden the
    # match (match-all) - both must be stripped before interpolation.
    conn._handle_get_device_by_name({"device_name": 'a*b"c'})
    assert _filter_for(conn, COMPUTERS) == 'general.name=="*abc*"'
    assert _filter_for(conn, MOBILE) == 'displayName=="*abc*"'


def test_handler_rejects_metachar_only_input():
    # input of only quotes/wildcards strips to "" -> must error, not become match-all
    conn = _connector({})
    assert conn._handle_get_device_by_name({"device_name": '*"'}) == phantom.APP_ERROR
    assert conn._client.calls == []  # no query issued


def test_handler_preserves_apostrophe_and_partial_in_filter():
    # the curly apostrophe (U+2019, how macOS auto-names devices) must NOT be stripped,
    # and a partial term must be wrapped as a contains filter.
    responses = {
        COMPUTERS: (phantom.APP_SUCCESS, {"results": []}),
        MOBILE: (phantom.APP_SUCCESS, {"results": []}),
    }
    conn = _connector(responses)
    conn._handle_get_device_by_name({"device_name": "Jdoe’s iP"})
    assert _filter_for(conn, COMPUTERS) == 'general.name=="*Jdoe’s iP*"'
    assert _filter_for(conn, MOBILE) == 'displayName=="*Jdoe’s iP*"'


def test_handler_returns_all_matches_within_a_platform():
    rec2 = {**COMPUTER_REC, "id": "9", "general": {**COMPUTER_REC["general"], "name": "host-z"}}
    responses = {
        COMPUTERS: (phantom.APP_SUCCESS, {"results": [COMPUTER_REC, rec2]}),
        MOBILE: (phantom.APP_SUCCESS, {"results": [MOBILE_REC]}),
    }
    conn = _connector(responses)
    conn._handle_get_device_by_name({"device_name": "host"})
    ar = conn._captured["ar"]
    assert ar.get_summary()["total"] == 3
    assert len(ar.get_data()) == 3


def test_handler_both_platforms_fail_surfaces_every_reason():
    # both-fail must report EVERY platform's reason, not just the last (mobile) one.
    responses = {COMPUTERS: (phantom.APP_ERROR, None), MOBILE: (phantom.APP_ERROR, None)}
    errors = {COMPUTERS: "HTTP 401 - bad token", MOBILE: "HTTP 403 - forbidden"}
    conn = _connector(responses, errors)
    ret_val = conn._handle_get_device_by_name({"device_name": "host"})
    assert ret_val == phantom.APP_ERROR
    msg = conn._captured["ar"].get_message()
    assert "computers" in msg and "401" in msg
    assert "mobile devices" in msg and "403" in msg


# ---- handler input / partial-success surfacing ----


def test_handler_rejects_blank_input():
    conn = _connector({})
    assert conn._handle_get_device_by_name({"device_name": "   "}) == phantom.APP_ERROR


def test_handler_partial_success_surfaces_skipped():
    responses = {
        COMPUTERS: (phantom.APP_SUCCESS, {"results": [COMPUTER_REC]}),
        MOBILE: (phantom.APP_ERROR, None),
    }
    errors = {MOBILE: "HTTP 403 - Forbidden"}
    conn = _connector(responses, errors)
    ret_val = conn._handle_get_device_by_name({"device_name": "host"})

    assert ret_val == phantom.APP_SUCCESS
    ar = conn._captured["ar"]
    assert ar.get_summary()["total"] == 1
    assert "mobile devices" in ar.get_summary()["skipped"]
    assert "skipped" in ar.get_message()


# ---- #112 fail-closed: an unprovable negative must never read as "no device found" ----
#
# The scenario is the one the #112 live run actually hit: the computer endpoint moved to
# Pro v4, which returns HTTP 404 on Jamf Pro versions that predate it, while the v2 mobile query
# still succeeds with 0 matches. Before this guard that combination produced APP_SUCCESS
# with a confident "No device found matching name ..." for an entire unreachable fleet -
# a false negative a containment playbook could branch on. Reproduced with the exact 404
# body Jamf returned on the older fleet tenants.

V4_404 = f"Jamf Pro API error on {COMPUTERS}: HTTP 404 - {{'httpStatus': 404, 'errors': []}}"


def test_search_zero_matches_with_unsearchable_platform_fails_closed():
    responses = {
        COMPUTERS: (phantom.APP_ERROR, None),  # v4 absent on this Jamf Pro
        MOBILE: (phantom.APP_SUCCESS, {"results": []}),  # searched fine, genuinely 0
    }
    conn = _connector(responses, {COMPUTERS: V4_404})
    ar = ActionResult()
    ret_val, devices, skipped = conn._search_devices(ar, 'general.name=="*host*"', 'displayName=="*host*"')

    assert ret_val == phantom.APP_ERROR, "0 matches + an unsearchable platform is not a provable negative"
    assert devices is None
    assert len(skipped) == 1 and "404" in skipped[0]
    # Must name the real cause and must NOT assert the device is absent.
    assert "INCONCLUSIVE" in ar.get_message()
    assert "computers-inventory" in ar.get_message()


def test_search_genuine_no_match_stays_success():
    """Guards against over-correcting: both platforms searched, nothing matched, that IS
    a provable negative and must stay a clean success with 0 devices."""
    responses = {
        COMPUTERS: (phantom.APP_SUCCESS, {"results": []}),
        MOBILE: (phantom.APP_SUCCESS, {"results": []}),
    }
    conn = _connector(responses)
    ret_val, devices, skipped = conn._search_devices(ActionResult(), 'general.name=="*none*"', 'displayName=="*none*"')

    assert ret_val == phantom.APP_SUCCESS
    assert devices == []
    assert skipped == []


def test_search_partial_success_with_a_match_still_succeeds():
    """A platform failing is tolerable when the other one produced a POSITIVE answer -
    that result is still useful. Only the negative is unprovable."""
    responses = {
        COMPUTERS: (phantom.APP_ERROR, None),
        MOBILE: (phantom.APP_SUCCESS, {"results": [MOBILE_REC]}),
    }
    conn = _connector(responses, {COMPUTERS: V4_404})
    ret_val, devices, skipped = conn._search_devices(ActionResult(), 'general.name=="*host*"', 'displayName=="*host*"')

    assert ret_val == phantom.APP_SUCCESS
    assert [d["id"] for d in devices] == ["2"]
    assert len(skipped) == 1


def test_handler_by_name_does_not_claim_no_device_when_fleet_unreachable():
    responses = {
        COMPUTERS: (phantom.APP_ERROR, None),
        MOBILE: (phantom.APP_SUCCESS, {"results": []}),
    }
    conn = _connector(responses, {COMPUTERS: V4_404})
    ret_val = conn._handle_get_device_by_name({"device_name": "host"})

    assert phantom.is_fail(ret_val)
    ar = conn._captured["ar"]
    assert "No device found" not in ar.get_message(), "must not assert absence it cannot prove"
    assert "INCONCLUSIVE" in ar.get_message()
    assert not ar.get_data(), "no data rows on an inconclusive search"


# ---- #112 review: a 2xx we cannot READ is not "searched, found nothing" ----
#
# make_request passes an empty 2xx through as (SUCCESS, None) and a non-JSON one as
# (SUCCESS, "<str>"). Treating those as an empty result set reaches the SAME false
# "No device found" the fail-closed rule exists to stop, just by another route (a
# proxy/gateway 200, a 204, or a renamed results wrapper) - and `.get()` on a str body
# would raise. Each must be recorded as a SKIP so the fail-closed rule catches it.


def test_unreadable_2xx_body_is_a_skip_not_an_empty_result():
    for label, bad_body in [
        ("empty body", None),
        ("non-JSON string", "<html>gateway timeout</html>"),
        ("dict with neither key", {"unexpected": True}),
        ("non-list results", {"results": "nope"}),
    ]:
        responses = {
            COMPUTERS: (phantom.APP_SUCCESS, bad_body),
            MOBILE: (phantom.APP_SUCCESS, {"results": []}),
        }
        conn = _connector(responses)
        ar = ActionResult()
        ret_val, devices, skipped = conn._search_devices(ar, 'general.name=="*x*"', 'displayName=="*x*"')

        assert ret_val == phantom.APP_ERROR, f"{label}: must not read as a provable negative"
        assert devices is None
        assert len(skipped) == 1 and "computers" in skipped[0], label
        assert "INCONCLUSIVE" in ar.get_message(), label


def test_total_count_without_records_is_a_skip():
    """`totalCount: 3` with no records means we're reading the wrong wrapper (e.g. a renamed
    results key) - a contradiction, not an empty fleet."""
    responses = {
        COMPUTERS: (phantom.APP_SUCCESS, {"totalCount": 3, "computers": [COMPUTER_REC]}),
        MOBILE: (phantom.APP_SUCCESS, {"results": []}),
    }
    conn = _connector(responses)
    ar = ActionResult()
    ret_val, devices, _skipped = conn._search_devices(ar, 'general.name=="*x*"', 'displayName=="*x*"')

    assert ret_val == phantom.APP_ERROR
    assert devices is None
    assert "INCONCLUSIVE" in ar.get_message()


def test_total_count_zero_without_results_key_is_a_valid_empty_search():
    """Guards the other direction: neither `results` nor `totalCount` is required by the v4
    search schema, so `{"totalCount": 0}` is a REAL empty result set and must stay a success -
    otherwise every genuine no-match breaks."""
    responses = {
        COMPUTERS: (phantom.APP_SUCCESS, {"totalCount": 0}),
        MOBILE: (phantom.APP_SUCCESS, {"totalCount": 0}),
    }
    conn = _connector(responses)
    ret_val, devices, skipped = conn._search_devices(ActionResult(), 'general.name=="*x*"', 'displayName=="*x*"')

    assert ret_val == phantom.APP_SUCCESS
    assert devices == []
    assert skipped == []


def test_partial_success_leaves_action_result_agreeing_with_the_returned_status():
    """A skipped platform sets APP_ERROR on action_result via make_request. On the success
    path that must be cleared, or a caller propagating get_status() would fail a successful
    action with a stale per-platform message."""
    responses = {
        COMPUTERS: (phantom.APP_ERROR, None),
        MOBILE: (phantom.APP_SUCCESS, {"results": [MOBILE_REC]}),
    }
    conn = _connector(responses, {COMPUTERS: "HTTP 403 - Forbidden"})
    ar = ActionResult()
    ret_val, _devices, _skipped = conn._search_devices(ar, 'general.name=="*h*"', 'displayName=="*h*"')

    assert ret_val == phantom.APP_SUCCESS
    assert ar.get_status() == phantom.APP_SUCCESS, "action_result must agree with the return"


def test_inconclusive_search_surfaces_the_reason_in_the_summary():
    """troubleshooting.md tells operators to read summary.skipped - so it has to be there,
    and a playbook should be able to branch on the reason without regex-ing the message."""
    responses = {
        COMPUTERS: (phantom.APP_ERROR, None),
        MOBILE: (phantom.APP_SUCCESS, {"results": []}),
    }
    conn = _connector(responses, {COMPUTERS: V4_404})
    ar = ActionResult()
    conn._search_devices(ar, 'general.name=="*x*"', 'displayName=="*x*"')

    assert "404" in ar.get_summary().get("skipped", "")
