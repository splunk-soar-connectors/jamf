# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `get configuration profiles` action (issue #35).

Mocks the Jamf Pro API via a fake jamf_client — never hits a live tenant. Covers the
normalizers, both device types, the mobile platform-nesting (incl. the sibling-leak
guard and the unrecognized-shape signal), bad input, empty result, and the API-error
path. `get_configuration_profiles` returns (status, profiles, note); `_mobile_profiles`
returns (profiles, recognized).
"""

import phantom.app as phantom

import jamf_consts as consts
from jamf_client import JamfClient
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
    """Fake jamf_client: serves a canned (status, body) per requested endpoint."""

    def __init__(self, responses, errors=None):
        self._responses = responses
        self._errors = errors or {}
        self.calls = []

    def make_request(self, endpoint, action_result, method="get", **kwargs):
        self.calls.append((endpoint, kwargs))
        status, body = self._responses.get(endpoint, (phantom.APP_SUCCESS, {}))
        if status == phantom.APP_ERROR:
            action_result.set_status(phantom.APP_ERROR, self._errors.get(endpoint, "query failed"))
        return status, body

    # exercise the real client logic, driven by this fake's make_request
    def get_configuration_profiles(self, action_result, device_id, device_type=consts.DEFAULT_DEVICE_TYPE):
        return JamfClient.get_configuration_profiles(self, action_result, device_id, device_type)

    @staticmethod
    def _mobile_profiles(raw):
        return JamfClient._mobile_profiles(raw)

    @staticmethod
    def _normalize_profile(raw, device_type):
        return JamfClient._normalize_profile(raw, device_type)


def _connector(client):
    conn = JamfConnector()
    conn._client = client
    ar = _AR()
    conn.add_action_result = lambda _ar: ar
    conn.save_progress = lambda *a, **k: None
    return conn, ar


def _computer_endpoint(device_id):
    return consts.JAMF_COMPUTER_INVENTORY_DETAIL_ENDPOINT.format(id=device_id)


def _mobile_endpoint(device_id):
    return consts.JAMF_MOBILE_DEVICE_DETAIL_ENDPOINT.format(id=device_id)


# ---- normalizers (pure) ----


def test_normalize_computer_profile():
    out = JamfClient._normalize_profile(
        {
            "id": 5,
            "displayName": "Security Baseline",
            "profileIdentifier": "com.example.security",
            "removable": True,
            "username": "jdoe",
            "lastInstalled": "2026-06-01T00:23:00.597Z",
        },
        consts.DEVICE_TYPE_COMPUTER,
    )
    assert out == {
        "id": "5",  # stringified for stable datapaths
        "type": "computer",
        "name": "Security Baseline",
        "identifier": "com.example.security",
        "removable": True,
        "username": "jdoe",
        "last_installed": "2026-06-01T00:23:00.597Z",
    }


def test_normalize_computer_profile_missing_id_is_none():
    # Declarative/system computer profiles (e.g. "Managed Login Items") arrive with no
    # numeric id — Jamf genuinely omits it. Preserve null rather than inventing a value;
    # the populated `identifier` is the stable key. (Verified live 2026-06-17.)
    out = JamfClient._normalize_profile(
        {"displayName": "Jamf Notifications", "profileIdentifier": "com.jamf.notifications.settings"},
        consts.DEVICE_TYPE_COMPUTER,
    )
    assert out["id"] is None
    assert out["identifier"] == "com.jamf.notifications.settings"


def test_normalize_mobile_profile_uses_uuid_as_id():
    out = JamfClient._normalize_profile(
        {"displayName": "Wi-Fi", "identifier": "com.example.wifi", "uuid": "abc-123", "version": "2"},
        consts.DEVICE_TYPE_MOBILE,
    )
    assert out["id"] == "abc-123"  # mobile profiles have no numeric id -> uuid stands in
    assert out["type"] == "mobile"
    assert out["name"] == "Wi-Fi"
    assert out["identifier"] == "com.example.wifi"
    assert out["version"] == "2"


# ---- _mobile_profiles: platform nesting, recognized flag, sibling-leak guard ----


def test_mobile_profiles_pulled_from_type_platform():
    profiles, recognized = JamfClient._mobile_profiles({"type": "ios", "ios": {"configurationProfiles": [{"displayName": "MDM"}]}})
    assert recognized is True
    assert [p["displayName"] for p in profiles] == ["MDM"]


def test_mobile_profiles_tvos_platform():
    profiles, recognized = JamfClient._mobile_profiles({"type": "tvos", "tvos": {"configurationProfiles": [{"displayName": "ATV Profile"}]}})
    assert recognized is True
    assert [p["displayName"] for p in profiles] == ["ATV Profile"]


def test_mobile_profiles_empty_list_is_recognized_not_a_fallback():
    # configurationProfiles present-but-empty = a device with ZERO profiles. Gating on
    # key-presence means this is recognized as empty, NOT a reason to scan siblings.
    profiles, recognized = JamfClient._mobile_profiles({"type": "ios", "ios": {"configurationProfiles": []}})
    assert profiles == [] and recognized is True


def test_mobile_profiles_sibling_leak_guard():
    # The bug Ron flagged: type=ios with an empty ios list, but tvos has a profile. The
    # old truthiness check fell through and returned the tvos profile. Key-presence must
    # honor the empty ios list and NOT leak the sibling's profiles.
    raw = {
        "type": "ios",
        "ios": {"configurationProfiles": []},
        "tvos": {"configurationProfiles": [{"displayName": "WRONG - sibling"}]},
    }
    profiles, recognized = JamfClient._mobile_profiles(raw)
    assert profiles == [] and recognized is True  # the ios empty list wins; tvos not leaked


def test_mobile_profiles_fallback_scan_when_type_unset():
    # type unset/unexpected but a known platform carries the key -> scan finds it.
    raw = {"type": "unknown", "ios": {"configurationProfiles": [{"displayName": "Wi-Fi"}]}}
    profiles, recognized = JamfClient._mobile_profiles(raw)
    assert recognized is True
    assert [p["displayName"] for p in profiles] == ["Wi-Fi"]


def test_mobile_profiles_unrecognized_when_no_key_anywhere():
    # No known platform sub-object carries configurationProfiles -> unrecognized shape.
    profiles, recognized = JamfClient._mobile_profiles({"type": "ios", "ios": {}})
    assert profiles == [] and recognized is False


# ---- client get_configuration_profiles (status, profiles, note) ----


def test_get_profiles_computer_happy_path():
    client = _Client(
        {
            _computer_endpoint("10"): (
                phantom.APP_SUCCESS,
                {
                    "configurationProfiles": [
                        {"id": 1, "displayName": "Baseline", "profileIdentifier": "com.a"},
                        {"id": 2, "displayName": "VPN", "profileIdentifier": "com.b"},
                    ]
                },
            ),
        }
    )
    ret_val, profiles, note = JamfClient.get_configuration_profiles(client, _AR(), "10", "computer")
    assert ret_val == phantom.APP_SUCCESS and note is None
    assert [p["name"] for p in profiles] == ["Baseline", "VPN"]
    assert all(p["type"] == "computer" for p in profiles)
    assert client.calls[0][1]["params"]["section"] == consts.CONFIGURATION_PROFILES_SECTION


def test_get_profiles_mobile_happy_path():
    client = _Client(
        {
            _mobile_endpoint("9"): (
                phantom.APP_SUCCESS,
                {
                    "id": "9",
                    "type": "ios",
                    "ios": {
                        "configurationProfiles": [
                            {"displayName": "Restrictions", "identifier": "com.r", "uuid": "uuid-9", "version": "1"},
                        ]
                    },
                },
            ),
        }
    )
    ret_val, profiles, note = JamfClient.get_configuration_profiles(client, _AR(), "9", "mobile")
    assert ret_val == phantom.APP_SUCCESS and note is None
    assert len(profiles) == 1 and profiles[0]["name"] == "Restrictions"
    assert profiles[0]["id"] == "uuid-9" and profiles[0]["type"] == "mobile"


def test_get_profiles_mobile_unrecognized_returns_note():
    # Mobile record where no platform sub-object carries configurationProfiles: the
    # client returns 0 profiles BUT a note, so the caller can flag it (not a false "0").
    client = _Client(
        {
            _mobile_endpoint("9"): (phantom.APP_SUCCESS, {"id": "9", "type": "ios", "ios": {}}),
        }
    )
    ret_val, profiles, note = JamfClient.get_configuration_profiles(client, _AR(), "9", "mobile")
    assert ret_val == phantom.APP_SUCCESS
    assert profiles == []
    assert note and "unrecognized" in note


def test_get_profiles_invalid_device_type_errors():
    ar = _AR()
    ret_val, profiles, _note = JamfClient.get_configuration_profiles(_Client({}), ar, "10", "phone")
    assert ret_val == phantom.APP_ERROR
    assert profiles is None
    assert "device_type" in ar.message


def test_get_profiles_api_error_is_fatal():
    ep = _computer_endpoint("404")
    client = _Client({ep: (phantom.APP_ERROR, None)}, errors={ep: "HTTP 404 - not found"})
    ret_val, profiles, _note = JamfClient.get_configuration_profiles(client, _AR(), "404", "computer")
    assert ret_val == phantom.APP_ERROR
    assert profiles is None


def test_get_profiles_computer_non_dict_body_is_device_not_found():
    # A 2xx with a non-JSON/empty body (make_request passes a str/None through) must fail
    # loudly as device-not-found — NOT a silent "0 profiles" success. Matches
    # get_extension_attributes (same endpoints): a security lookup can't conflate a parse
    # miss with a device that genuinely has no profiles.
    ep = _computer_endpoint("10")
    ar = _AR()
    ret_val, profiles, _note = JamfClient.get_configuration_profiles(_Client({ep: (phantom.APP_SUCCESS, "")}), ar, "10", "computer")
    assert ret_val == phantom.APP_ERROR
    assert profiles is None
    assert "10" in ar.message  # JAMF_ERR_DEVICE_NOT_FOUND names the id


def test_get_profiles_mobile_non_dict_body_is_device_not_found():
    # Same loud-failure guard on the mobile path (where it's most exposed).
    ep = _mobile_endpoint("9")
    ar = _AR()
    ret_val, profiles, _note = JamfClient.get_configuration_profiles(_Client({ep: (phantom.APP_SUCCESS, None)}), ar, "9", "mobile")
    assert ret_val == phantom.APP_ERROR
    assert profiles is None


# ---- handler ----


def test_handle_rejects_blank_device_id():
    conn, ar = _connector(_Client({}))
    assert conn._handle_get_configuration_profiles({"device_id": "  "}) == phantom.APP_ERROR
    assert "device_id" in ar.message


def test_handle_computer_happy_path_sets_summary_total():
    client = _Client(
        {
            _computer_endpoint("10"): (
                phantom.APP_SUCCESS,
                {"configurationProfiles": [{"id": 1, "displayName": "Baseline"}]},
            ),
        }
    )
    conn, ar = _connector(client)
    status = conn._handle_get_configuration_profiles({"device_id": "10", "device_type": "computer"})
    assert status == phantom.APP_SUCCESS
    assert ar.summary["total"] == 1
    assert "skipped" not in ar.summary
    assert ar.data[0]["name"] == "Baseline"


def test_handle_empty_profiles_is_success_total_zero():
    # A device with no profiles: clean success, total 0, no skip note.
    client = _Client({_computer_endpoint("10"): (phantom.APP_SUCCESS, {"configurationProfiles": []})})
    conn, ar = _connector(client)
    status = conn._handle_get_configuration_profiles({"device_id": "10", "device_type": "computer"})
    assert status == phantom.APP_SUCCESS
    assert ar.summary["total"] == 0
    assert "skipped" not in ar.summary


def test_handle_mobile_end_to_end():
    client = _Client(
        {
            _mobile_endpoint("9"): (
                phantom.APP_SUCCESS,
                {
                    "id": "9",
                    "type": "ios",
                    "ios": {
                        "configurationProfiles": [
                            {"displayName": "Restrictions", "uuid": "u9"},
                        ]
                    },
                },
            ),
        }
    )
    conn, ar = _connector(client)
    status = conn._handle_get_configuration_profiles({"device_id": "9", "device_type": "mobile"})
    assert status == phantom.APP_SUCCESS
    assert ar.summary["total"] == 1
    assert ar.data[0]["type"] == "mobile" and ar.data[0]["name"] == "Restrictions"


def test_handle_unrecognized_mobile_surfaces_note():
    # Unrecognized mobile structure must be visible (summary.note + message), not a
    # silent "0 profiles" — a risky false-negative in a security lookup. The warning goes
    # to summary.note, NOT summary.skipped (which means "a whole platform 403'd" elsewhere).
    client = _Client({_mobile_endpoint("9"): (phantom.APP_SUCCESS, {"id": "9", "type": "ios", "ios": {}})})
    conn, ar = _connector(client)
    status = conn._handle_get_configuration_profiles({"device_id": "9", "device_type": "mobile"})
    assert status == phantom.APP_SUCCESS
    assert ar.summary["total"] == 0
    assert "unrecognized" in ar.summary["note"]
    assert "skipped" not in ar.summary  # the parse warning must not leak into the platform-skip key
    assert "unrecognized" in ar.message


def test_handle_api_error_surfaces_failure():
    ep = _computer_endpoint("10")
    client = _Client({ep: (phantom.APP_ERROR, None)}, errors={ep: "HTTP 403 - Forbidden"})
    conn, _ar = _connector(client)
    status = conn._handle_get_configuration_profiles({"device_id": "10"})
    assert status == phantom.APP_ERROR
