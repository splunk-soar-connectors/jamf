# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `get_installed_applications` action (#39).

Uses the phantom/requests stubs from conftest.py - no SOAR platform needed.
The action reuses the shared `JamfClient.get_device_detail` (so the device-not-found
guard lives in one place) and plucks applications: computer apps are the top-level
`applications` array; mobile apps nest under the platform sub-object (ios/tvos/...)
keyed by `type`, the same nesting as configuration profiles (#35). Both normalize to
one application-record shape.
"""

import phantom.app as phantom
from phantom.action_result import ActionResult

import jamf_consts as consts
from jamf_client import JamfClient
from jamf_connector import JamfConnector


COMPUTER_DETAIL = consts.JAMF_COMPUTER_INVENTORY_DETAIL_ENDPOINT.format(id="234")
MOBILE_DETAIL = consts.JAMF_MOBILE_DEVICE_DETAIL_ENDPOINT.format(id="77")

# Trimmed real-shape payloads (verified live against Jamf Pro API v11.x).
COMPUTER_RAW = {
    "id": "234",
    "applications": [
        {
            "name": "Safari.app",
            "path": "/Applications/Safari.app",
            "version": "16.0",
            "macAppStore": False,
            "sizeMegabytes": 100,
            "bundleId": "com.apple.Safari",
            "updateAvailable": False,
            "externalVersionId": "1",
        },
        {
            "name": "Weather.app",
            "path": "/System/Applications/Weather.app",
            "version": "6.0",
            "macAppStore": False,
            "sizeMegabytes": 16,
            "bundleId": "com.apple.weather",
        },
    ],
}
# Mobile /detail nests apps under the platform sub-object named by `type`.
MOBILE_RAW = {
    "id": 77,
    "type": "ios",
    "ios": {
        "applications": [
            {"name": "App Store", "identifier": "com.apple.AppStore", "version": "1", "shortVersion": "3.0"},
        ]
    },
}
MOBILE_EMPTY = {"id": 77, "type": "ios", "ios": {"applications": []}}  # zero apps, recognized
MOBILE_UNRECOGNIZED = {"id": 77, "type": "ios", "ios": {"batteryLevel": 80}}  # no applications key anywhere


def _client():
    config = {
        consts.JAMF_CONFIG_REGION: "eu",
        consts.JAMF_CONFIG_TENANT_ID: "e77c1408-10c8-4007-b177-abc9157fbcaa",
        consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
        consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
    }
    return JamfClient(connector=object(), config=config)


def _client_returning(body, status=phantom.APP_SUCCESS, err="query failed"):
    client = _client()

    def fake_make_request(endpoint, action_result, method="get", **kwargs):
        if status == phantom.APP_ERROR:
            return action_result.set_status(phantom.APP_ERROR, err), None
        return phantom.APP_SUCCESS, body

    client.make_request = fake_make_request
    return client


def _connector(responses, errors=None):
    """Connector wired to a real JamfClient whose make_request is faked per endpoint,
    so get_device_detail + get_installed_applications run for real. Captures the AR."""
    conn = JamfConnector()
    client = _client()

    def fake_make_request(endpoint, action_result, method="get", **kwargs):
        status, body = responses[endpoint]
        if status == phantom.APP_ERROR:
            action_result.set_status(phantom.APP_ERROR, (errors or {}).get(endpoint, "query failed"))
        return status, body

    client.make_request = fake_make_request
    conn._client = client
    captured = {}
    base_add = conn.add_action_result

    def _capture(ar):
        captured["ar"] = ar
        return base_add(ar)

    conn.add_action_result = _capture
    conn._captured = captured
    return conn


# ---- normalizer ----


def test_normalize_application_computer_fields():
    rec = JamfClient._normalize_application(COMPUTER_RAW["applications"][0], consts.DEVICE_TYPE_COMPUTER)
    assert rec == {
        "type": "computer",
        "name": "Safari.app",
        "version": "16.0",
        "bundle_id": "com.apple.Safari",
        "path": "/Applications/Safari.app",
        "mac_app_store": False,
        "size_mb": 100,
        "update_available": False,
    }


def test_normalize_application_mobile_fields():
    # mobile uses `identifier` for bundle id and adds short_version; no path.
    rec = JamfClient._normalize_application(MOBILE_RAW["ios"]["applications"][0], consts.DEVICE_TYPE_MOBILE)
    assert rec == {
        "type": "mobile",
        "name": "App Store",
        "version": "1",
        "short_version": "3.0",
        "bundle_id": "com.apple.AppStore",
    }


# ---- _mobile_applications (platform-nesting + presence gating) ----


def test_mobile_applications_reads_platform_subobject():
    apps, recognized = JamfClient._mobile_applications(MOBILE_RAW)
    assert recognized is True
    assert [a["name"] for a in apps] == ["App Store"]


def test_mobile_applications_empty_is_recognized_not_a_fallthrough():
    # applications: [] is "zero apps", recognized - must NOT scan other platforms.
    apps, recognized = JamfClient._mobile_applications(MOBILE_EMPTY)
    assert apps == [] and recognized is True


def test_mobile_applications_unrecognized_shape():
    apps, recognized = JamfClient._mobile_applications(MOBILE_UNRECOGNIZED)
    assert apps == [] and recognized is False


def test_mobile_applications_empty_active_platform_does_not_leak_sibling():
    # type=ios with empty ios.applications must report 0 (recognized) and NOT leak a
    # populated tvos.applications - the exact bug class flagged on the profiles path.
    raw = {"type": "ios", "ios": {"applications": []}, "tvos": {"applications": [{"name": "TV App", "identifier": "com.x.tv"}]}}
    apps, recognized = JamfClient._mobile_applications(raw)
    assert apps == [] and recognized is True


def test_mobile_applications_fallthrough_scan_when_type_unset():
    # type unset/unexpected: scan known platform sub-objects and use the one that carries apps.
    raw = {"type": "", "tvos": {"applications": [{"name": "TV App", "identifier": "com.x.tv"}]}}
    apps, recognized = JamfClient._mobile_applications(raw)
    assert recognized is True
    assert [a["name"] for a in apps] == ["TV App"]


def test_mobile_applications_non_ios_platform():
    # A non-ios platform (tvos) named by `type` is read directly.
    raw = {"type": "tvos", "tvos": {"applications": [{"name": "TV App", "identifier": "com.x.tv"}]}}
    apps, recognized = JamfClient._mobile_applications(raw)
    assert recognized is True and apps[0]["name"] == "TV App"


# ---- client: get_installed_applications ----


def test_get_installed_applications_computer():
    client = _client_returning(COMPUTER_RAW)
    ret_val, apps, note = client.get_installed_applications(ActionResult(), "234", consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    assert note is None
    assert [a["bundle_id"] for a in apps] == ["com.apple.Safari", "com.apple.weather"]
    assert apps[0]["type"] == "computer"


def test_get_installed_applications_computer_empty_list_is_clean_zero():
    # `applications: []` present is a genuine zero - no note.
    client = _client_returning({"id": "234", "applications": []})
    ret_val, apps, note = client.get_installed_applications(ActionResult(), "234", consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    assert apps == [] and note is None


def test_get_installed_applications_computer_absent_section_surfaces_note():
    # An ABSENT applications section (un-inventoried computer) must surface a note,
    # not a bare "0 apps" - symmetric with the mobile unrecognized-shape path.
    client = _client_returning({"id": "234", "general": {}})
    ret_val, apps, note = client.get_installed_applications(ActionResult(), "234", consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    assert apps == []
    assert note == consts.JAMF_WARN_COMPUTER_APP_SHAPE


def test_get_installed_applications_mobile():
    client = _client_returning(MOBILE_RAW)
    ret_val, apps, note = client.get_installed_applications(ActionResult(), "77", consts.DEVICE_TYPE_MOBILE)
    assert ret_val == phantom.APP_SUCCESS
    assert note is None
    assert len(apps) == 1
    assert apps[0]["bundle_id"] == "com.apple.AppStore"
    assert apps[0]["short_version"] == "3.0"


def test_get_installed_applications_mobile_unrecognized_surfaces_note():
    client = _client_returning(MOBILE_UNRECOGNIZED)
    ret_val, apps, note = client.get_installed_applications(ActionResult(), "77", consts.DEVICE_TYPE_MOBILE)
    assert ret_val == phantom.APP_SUCCESS
    assert apps == []
    assert note is not None and "ios" in note


def test_get_installed_applications_non_dict_body_is_device_not_found():
    # An empty/non-JSON 2xx body must fail loudly (via the shared get_device_detail guard).
    for body in (None, "<html>", []):
        client = _client_returning(body)
        ret_val, apps, _note = client.get_installed_applications(ActionResult(), "234", consts.DEVICE_TYPE_COMPUTER)
        assert phantom.is_fail(ret_val), f"body {body!r} should fail"
        assert apps is None


def test_get_installed_applications_invalid_type_clean_error():
    client = _client()
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    ret_val, apps, _note = client.get_installed_applications(ActionResult(), "1", "tablet")
    assert phantom.is_fail(ret_val)
    assert apps is None


def test_get_installed_applications_propagates_api_failure():
    client = _client_returning(None, status=phantom.APP_ERROR, err="HTTP 404")
    ret_val, apps, _note = client.get_installed_applications(ActionResult(), "999", consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert apps is None


# ---- handler ----


def test_handler_computer_happy_path():
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_RAW)})
    ret_val = conn._handle_get_installed_applications({"device_id": "234", "device_type": "computer"})
    ar = conn._captured["ar"]
    assert ret_val == phantom.APP_SUCCESS
    assert len(ar.get_data()) == 2
    assert ar.get_summary()["total"] == 2
    assert "note" not in ar.get_summary()
    assert ar.get_data()[0]["name"] == "Safari.app"


def test_handler_mobile_unrecognized_sets_note():
    conn = _connector({MOBILE_DETAIL: (phantom.APP_SUCCESS, MOBILE_UNRECOGNIZED)})
    ret_val = conn._handle_get_installed_applications({"device_id": "77", "device_type": "mobile"})
    ar = conn._captured["ar"]
    assert ret_val == phantom.APP_SUCCESS
    assert ar.get_data() == []
    assert ar.get_summary()["total"] == 0
    assert "note" in ar.get_summary()


def test_handler_missing_device_id_errors():
    conn = _connector({})
    ret_val = conn._handle_get_installed_applications({"device_id": "  "})
    assert phantom.is_fail(ret_val)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_DEVICE_ID


def test_handler_non_dict_body_fails_not_found():
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_SUCCESS, None)})
    ret_val = conn._handle_get_installed_applications({"device_id": "234", "device_type": "computer"})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret_val)
    assert ar.get_data() == []
    assert ar.get_message() == consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type="computer", id="234")
