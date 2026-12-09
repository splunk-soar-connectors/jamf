# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `get device by mac address` action.

Mocks the Jamf Pro API via a fake jamf_client — never hits a live tenant.
Covers: happy path (resolves MAC -> device and surfaces the device NAME in the
result), clean error on missing input, fatal computer-API error, and the
best-effort/non-fatal mobile lookup.
"""

import phantom.app as phantom

import jamf_consts as consts
from jamf_client import JamfClient
from jamf_connector import JamfConnector


class _AR:
    """Capturing ActionResult so tests can assert on message / summary / data."""

    def __init__(self):
        self.data = []
        self.summary = {}
        self.status = None
        self.message = ""

    def set_status(self, status, msg=""):
        self.status = status
        self.message = msg
        return status

    def get_status(self):
        return self.status

    def get_message(self):
        return self.message

    def add_data(self, d):
        self.data.append(d)

    def update_summary(self, s):
        self.summary.update(s)


class _Client:
    """Fake jamf_client.JamfClient: returns canned (status, body) per endpoint."""

    def __init__(self, computers=None, mobiles=None, fail_computers=False):
        self._computers = computers or []
        self._mobiles = mobiles  # None => mobile lookup errors (best-effort path)
        self._fail_computers = fail_computers
        self.calls = []

    def make_request(self, endpoint, action_result, method="get", **kwargs):
        self.calls.append((endpoint, kwargs.get("params")))
        if consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT in endpoint:
            if self._fail_computers:
                action_result.set_status(phantom.APP_ERROR, "HTTP 403 - forbidden")
                return phantom.APP_ERROR, None
            return phantom.APP_SUCCESS, {"results": self._computers}
        # mobile-devices endpoint
        if self._mobiles is None:
            action_result.set_status(phantom.APP_ERROR, "HTTP 403 - read mobile devices")
            return phantom.APP_ERROR, None
        return phantom.APP_SUCCESS, {"results": self._mobiles}

    # the handler normalizes each match via the client's shared normalizer
    @staticmethod
    def _normalize_device(raw, device_type):
        return JamfClient._normalize_device(raw, device_type)


def _connector(client):
    conn = JamfConnector()
    conn._client = client
    ar = _AR()
    conn.add_action_result = lambda _ar: ar  # hand the handler our capturing AR
    conn.save_progress = lambda *a, **k: None
    return conn, ar


def test_happy_path_normalizes_and_surfaces_name_user_serial():
    # Raw computer-inventory record (sectioned). The handler must normalize it into
    # the same shape as get device / get device by name.
    client = _Client(
        computers=[
            {
                "id": "1",
                "udid": "VM-UDID-1",
                "general": {"name": "MacBook-Pro-001", "managementId": "mgmt-uuid-1"},
                "hardware": {"serialNumber": "C02ABC123XYZ", "macAddress": "F2:C7:B6:F8:8F:FC"},
                "userAndLocation": {"username": "jdoe", "email": "jdoe@example.com"},
            }
        ]
    )
    conn, ar = _connector(client)

    status = conn._handle_get_device_by_mac_address({"mac_address": "F2:C7:B6:F8:8F:FC"})

    assert status == phantom.APP_SUCCESS
    assert ar.summary["total_devices"] == 1
    # The resolved device NAME appears in the message, not just the MAC passed in.
    assert "MacBook-Pro-001" in ar.message
    d = ar.data[0]
    assert d["type"] == "computer"
    assert d["general"]["name"] == "MacBook-Pro-001"
    # Normalized shape: assigned user + serial + MAC + managementId now surface
    # (the #33 fix — serial/MAC were previously absent because HARDWARE wasn't requested).
    assert d["username"] == "jdoe"
    assert d["serial_number"] == "C02ABC123XYZ"
    assert d["mac_address"] == "F2:C7:B6:F8:8F:FC"
    assert d["management_id"] == "mgmt-uuid-1"
    # ... which requires asking Jamf for HARDWARE (serial/MAC) + USER_AND_LOCATION (user).
    computer_call = next(c for c in client.calls if consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT in c[0])
    assert "HARDWARE" in computer_call[1]["section"]
    assert "USER_AND_LOCATION" in computer_call[1]["section"]


def test_mobile_match_normalizes_detail_search_shape():
    # REAL /pro/v2/mobile-devices/detail (search) shape: id is `mobileDeviceId`, name is
    # `general.displayName`, user under `userAndLocation` (the shape #31 live-verified) —
    # NOT the flat basic-endpoint shape. The normalizer must read the nested fields.
    client = _Client(
        computers=[],
        mobiles=[
            {
                # REAL search /detail shape (verified vs v11.28.0): id=mobileDeviceId,
                # name under general.displayName, serial/MAC under hardware, user under
                # userAndLocation, managementId top-level.
                "mobileDeviceId": "7",
                "managementId": "mgmt-uuid-7",
                "general": {"displayName": "iPad-001", "udid": "ipad-udid-7"},
                "hardware": {"serialNumber": "DMP-IPAD-7", "wifiMacAddress": "AA:BB:CC:DD:EE:01"},
                "userAndLocation": {"username": "jdoe", "emailAddress": "jdoe@example.com"},
            }
        ],
    )
    conn, ar = _connector(client)

    status = conn._handle_get_device_by_mac_address({"mac_address": "AA:BB:CC:DD:EE:01"})

    assert status == phantom.APP_SUCCESS
    d = ar.data[0]
    assert d["type"] == "mobile"
    assert d["id"] == "7"  # from mobileDeviceId
    assert d["general"]["name"] == "iPad-001"  # from general.displayName
    assert d["udid"] == "ipad-udid-7"  # from general.udid
    assert d["serial_number"] == "DMP-IPAD-7"  # from hardware.serialNumber
    assert d["mac_address"] == "AA:BB:CC:DD:EE:01"  # from hardware.wifiMacAddress
    assert d["management_id"] == "mgmt-uuid-7"  # top-level
    assert d["username"] == "jdoe"  # from userAndLocation.username
    assert d["email"] == "jdoe@example.com"
    assert "iPad-001" in ar.message
    # /detail returns GENERAL only unless sections are requested — so HARDWARE
    # (serial/MAC) + USER_AND_LOCATION (user) must be asked for explicitly.
    mobile_call = next(c for c in client.calls if consts.JAMF_MOBILE_DEVICES_DETAIL_ENDPOINT in c[0])
    assert "HARDWARE" in mobile_call[1]["section"]
    assert "USER_AND_LOCATION" in mobile_call[1]["section"]
    # Pin the mobile filter FIELD too: it differs per platform (mobile = wifiMacAddress,
    # not hardware.macAddress) and a wrong field silently 400s. (#33 findings.)
    assert 'wifiMacAddress=="AA:BB:CC:DD:EE:01"' in mobile_call[1]["filter"]


def test_computer_filter_uppercases_input():
    # Jamf stores MACs uppercase and RSQL == is case-sensitive, so a lowercase paste must
    # be uppercased. NOTE: only the PRIMARY hardware.macAddress is filterable — the Jamf API
    # rejects filtering by hardware.altMacAddress (HTTP 400), so a Mac whose Wi-Fi MAC is the
    # alternate interface can't be resolved by it (documented constraint).
    client = _Client(computers=[{"id": "2", "general": {"name": "mac"}}])
    conn, _ar = _connector(client)

    conn._handle_get_device_by_mac_address({"mac_address": "16:2d:9d:a3:26:53"})  # lowercase input

    computer_call = next(c for c in client.calls if consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT in c[0])
    flt = computer_call[1]["filter"]
    assert 'hardware.macAddress=="16:2D:9D:A3:26:53"' in flt  # uppercased, primary MAC only
    assert "altMacAddress" not in flt  # not filterable on this endpoint
    assert "16:2d" not in flt  # the lowercase form is not used


def test_missing_mac_returns_clean_error():
    conn, ar = _connector(_Client())

    status = conn._handle_get_device_by_mac_address({})

    assert status == phantom.APP_ERROR
    assert "mac_address" in ar.message  # clear message, no traceback


def test_mac_filter_strips_rsql_metachars():
    # A MAC carrying the RSQL string delimiter (") / wildcard (*) must be sanitized before it's
    # built into hardware.macAddress=="..." - the filter should keep exactly the two delimiter
    # quotes (none injected inside the value) and contain no wildcard.
    client = _Client(computers=[])
    conn, _ar = _connector(client)
    conn._handle_get_device_by_mac_address({"mac_address": 'AA:BB" or *'})
    computer_call = next(c for c in client.calls if consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT in c[0])
    flt = computer_call[1]["filter"]
    assert flt.count('"') == 2  # only the two legitimate delimiters, no injected quote
    assert "*" not in flt


def test_mac_metachar_only_rejected_no_query():
    # Input that is ONLY metacharacters strips to empty -> would be a match-all filter; reject
    # it before any API call.
    client = _Client(computers=[])
    conn, _ar = _connector(client)
    status = conn._handle_get_device_by_mac_address({"mac_address": '*"*'})
    assert phantom.is_fail(status)
    assert client.calls == []  # never reached the API


def test_both_platforms_fail_is_fatal():
    # Now routed through the shared _search_devices: fatal only if BOTH platforms fail
    # (fail_computers + mobiles=None => both error).
    conn, _ar = _connector(_Client(fail_computers=True))
    status = conn._handle_get_device_by_mac_address({"mac_address": "AA:BB:CC:DD:EE:FF"})
    assert status == phantom.APP_ERROR


def test_computer_failure_non_fatal_when_mobile_succeeds():
    # Consolidated best-effort: a denied computer read no longer sinks the action if the
    # mobile side resolves — and the computer failure is surfaced in summary.skipped.
    client = _Client(
        fail_computers=True,
        mobiles=[{"mobileDeviceId": "7", "general": {"displayName": "iPad-001"}}],
    )
    conn, ar = _connector(client)
    status = conn._handle_get_device_by_mac_address({"mac_address": "AA:BB:CC:DD:EE:FF"})
    assert status == phantom.APP_SUCCESS
    assert ar.summary["total_devices"] == 1
    assert "computers" in ar.summary["skipped"]


def test_mobile_lookup_failure_is_non_fatal_and_surfaces_skip():
    # Computer found; mobile lookup errors (e.g. no 'Read Mobile Devices' role). The action
    # still succeeds with the computer result AND surfaces the skip (no silent drop).
    client = _Client(computers=[{"id": "1", "general": {"name": "mac-01"}}], mobiles=None)
    conn, ar = _connector(client)

    status = conn._handle_get_device_by_mac_address({"mac_address": "AA:BB:CC:DD:EE:FF"})

    assert status == phantom.APP_SUCCESS
    assert ar.summary["total_devices"] == 1
    assert "mobile devices" in ar.summary["skipped"]  # surfaced, not silently dropped
    assert "skipped" in ar.message


# ---- #112 fail-closed: unreachable computer fleet must not read as "no match" ----


def test_mac_lookup_fails_closed_when_computers_unreachable_and_no_match():
    """The #112 scenario: the Pro v4 computer endpoint 404s on Jamf Pro versions predating it
    while the v2 mobile query succeeds with 0 matches. Previously APP_SUCCESS with
    total_devices 0 - a false negative for the whole fleet on a lookup that feeds
    containment. Must now fail and name the cause instead."""
    conn, ar = _connector(_Client(computers=[], mobiles=[], fail_computers=True))

    ret_val = conn._handle_get_device_by_mac_address({"mac_address": "AA:BB:CC:DD:EE:01"})

    assert phantom.is_fail(ret_val)
    assert "INCONCLUSIVE" in ar.get_message()
    assert ar.data == [], "no data rows on an inconclusive search"
    assert "total_devices" not in ar.summary


def test_mac_lookup_genuine_no_match_still_succeeds():
    """Both platforms searched, nothing matched - a provable negative, stays a success."""
    conn, ar = _connector(_Client(computers=[], mobiles=[]))

    ret_val = conn._handle_get_device_by_mac_address({"mac_address": "AA:BB:CC:DD:EE:99"})

    assert ret_val == phantom.APP_SUCCESS
    assert ar.summary["total_devices"] == 0
