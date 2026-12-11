# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `list devices` action (issue #4).

Mocks the Jamf Pro API via a fake jamf_client (its get_paged) — never hits a live
tenant. Covers: default 'all' enumeration, single-type listing, the limit cap, the
invalid-input paths, and the fatal-vs-non-fatal mobile behaviour.
"""

import phantom.app as phantom

import jamf_consts as consts
from jamf_connector import JamfConnector


class _AR:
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
    """Fake jamf_client: serves canned paged results per endpoint, honors limit."""

    def __init__(self, computers=None, mobiles=None, fail_computers=False, fail_mobile=False):
        self._computers = computers or []
        self._mobiles = mobiles or []
        self._fail_computers = fail_computers
        self._fail_mobile = fail_mobile
        self.calls = []

    def get_paged(self, endpoint, action_result, limit=None, params=None, page_size=None):
        self.calls.append(endpoint)
        if consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT in endpoint:
            if self._fail_computers:
                action_result.set_status(phantom.APP_ERROR, "HTTP 403 - read computers")
                return phantom.APP_ERROR, None
            data = list(self._computers)
        else:
            if self._fail_mobile:
                action_result.set_status(phantom.APP_ERROR, "HTTP 403 - read mobile devices")
                return phantom.APP_ERROR, None
            data = list(self._mobiles)
        if limit is not None:
            data = data[:limit]
        return phantom.APP_SUCCESS, data


def _connector(client):
    conn = JamfConnector()
    conn._client = client
    ar = _AR()
    conn.add_action_result = lambda _ar: ar
    conn.save_progress = lambda *a, **k: None
    return conn, ar


def _called_mobile(client):
    return any(consts.JAMF_MOBILE_DEVICES_ENDPOINT in e for e in client.calls)


def test_default_lists_all_and_normalizes_mobile_name():
    client = _Client(
        computers=[{"id": "1", "general": {"name": "mac-01"}}, {"id": "2", "general": {"name": "mac-02"}}],
        mobiles=[{"id": "77", "name": "Field iPad"}],
    )
    conn, ar = _connector(client)

    status = conn._handle_list_devices({})  # no device_type -> default 'all'

    assert status == phantom.APP_SUCCESS
    assert ar.summary["total"] == 3
    types = [d["type"] for d in ar.data]
    assert types.count("computer") == 2 and types.count("mobile") == 1
    # mobile top-level name mirrored into general.name for the shared Name column
    mobile = next(d for d in ar.data if d["type"] == "mobile")
    assert mobile["general"]["name"] == "Field iPad"


def test_device_type_computer_skips_mobile():
    client = _Client(computers=[{"id": "1", "general": {"name": "mac-01"}}], mobiles=[{"id": "9"}])
    conn, ar = _connector(client)

    status = conn._handle_list_devices({"device_type": "computer"})

    assert status == phantom.APP_SUCCESS
    assert ar.summary["total"] == 1
    assert not _called_mobile(client)  # mobile endpoint must not be queried


def test_invalid_device_type_clean_error():
    conn, ar = _connector(_Client())
    status = conn._handle_list_devices({"device_type": "tablet"})
    assert status == phantom.APP_ERROR
    assert "device_type" in ar.message


def test_invalid_limit_clean_error():
    conn, _ar = _connector(_Client())
    assert conn._handle_list_devices({"limit": "lots"}) == phantom.APP_ERROR
    conn2, _ar2 = _connector(_Client())
    assert conn2._handle_list_devices({"limit": 0}) == phantom.APP_ERROR


def test_limit_caps_total_across_endpoints():
    client = _Client(
        computers=[{"id": "1"}, {"id": "2"}],
        mobiles=[{"id": "8"}, {"id": "9"}],
    )
    conn, ar = _connector(client)

    status = conn._handle_list_devices({"device_type": "all", "limit": 3})

    assert status == phantom.APP_SUCCESS
    assert ar.summary["total"] == 3  # 2 computers + 1 mobile (remaining)


def test_mobile_failure_non_fatal_in_all_mode():
    client = _Client(computers=[{"id": "1", "general": {"name": "mac-01"}}], fail_mobile=True)
    conn, ar = _connector(client)

    status = conn._handle_list_devices({"device_type": "all"})

    assert status == phantom.APP_SUCCESS  # computer list survives a mobile failure
    assert ar.summary["total"] == 1
    # the skip must be surfaced (summary + message), not silently swallowed -
    # otherwise a missing 'Read Mobile Devices' role looks like "no mobile devices"
    assert "mobile" in ar.summary["skipped"]
    assert "403" in ar.summary["skipped"]
    assert "mobile" in ar.message  # also reflected in the status message


def test_mobile_failure_fatal_when_explicit():
    client = _Client(fail_mobile=True)
    conn, _ar = _connector(client)

    status = conn._handle_list_devices({"device_type": "mobile"})

    assert status == phantom.APP_ERROR


def test_computer_failure_is_fatal():
    client = _Client(fail_computers=True)
    conn, _ar = _connector(client)

    status = conn._handle_list_devices({"device_type": "all"})

    assert status == phantom.APP_ERROR
