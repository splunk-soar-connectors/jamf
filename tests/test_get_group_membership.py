# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `get_group_membership` action (#38).

Uses the phantom/requests stubs from conftest.py - no SOAR platform needed.
The action fetches a device's inventory-detail record via the shared
JamfClient.get_device_detail and flattens its group memberships into one row per
group. The two device types key this differently (confirmed live against Jamf
Pro): computers use `groupMemberships`/`smartGroup`, mobile uses `groups`/`smart`.
Both normalize to the same row shape.
"""

import phantom.app as phantom
from phantom.action_result import ActionResult

import jamf_consts as consts
from jamf_client import JamfClient
from jamf_connector import JamfConnector


COMPUTER_DETAIL = consts.JAMF_COMPUTER_INVENTORY_DETAIL_ENDPOINT.format(id="234")
MOBILE_DETAIL = consts.JAMF_MOBILE_DEVICE_DETAIL_ENDPOINT.format(id="77")

# Trimmed real-shape computers-inventory-detail payload (GROUP_MEMBERSHIPS section).
COMPUTER_RAW = {
    "id": "234",
    "groupMemberships": [
        {"groupId": "1", "groupName": "All Managed Clients", "smartGroup": True},
        {"groupId": "12", "groupName": "Quarantine", "smartGroup": False},
    ],
}
# Mobile single-device detail keys group membership under `groups` with a `smart`
# flag (confirmed live - distinct from the computer `groupMemberships`/`smartGroup`).
MOBILE_RAW = {
    "id": 77,
    "name": "Field iPad",
    "groups": [
        {"groupId": "5", "groupName": "All Managed iPads", "groupDescription": "", "smart": True},
    ],
}


def _client():
    config = {
        consts.JAMF_CONFIG_REGION: "eu",
        consts.JAMF_CONFIG_TENANT_ID: "e77c1408-10c8-4007-b177-abc9157fbcaa",
        consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
        consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
    }
    return JamfClient(connector=object(), config=config)


def _connector(responses, errors=None):
    """Connector wired to a real JamfClient whose make_request is faked per endpoint,
    so get_device_detail's endpoint branch runs for real. Captures the action result."""
    conn = JamfConnector()
    client = _client()
    calls = []

    def fake_make_request(endpoint, action_result, method="get", **kwargs):
        calls.append((endpoint, kwargs))
        status, body = responses[endpoint]
        if status == phantom.APP_ERROR:
            action_result.set_status(phantom.APP_ERROR, (errors or {}).get(endpoint, "query failed"))
        return status, body

    client.make_request = fake_make_request
    conn._client = client
    conn._calls = calls

    captured = {}
    base_add = conn.add_action_result

    def _capture(ar):
        captured["ar"] = ar
        return base_add(ar)

    conn.add_action_result = _capture
    conn._captured = captured
    return conn


# ---- client: get_device_detail endpoint branch ----


def test_get_device_detail_computer_uses_inventory_detail_endpoint():
    client = _client()
    calls = {}

    def fake_make_request(endpoint, action_result, method="get", **kwargs):
        calls["endpoint"] = endpoint
        return phantom.APP_SUCCESS, COMPUTER_RAW

    client.make_request = fake_make_request
    ret_val, raw = client.get_device_detail(ActionResult(), "234", consts.DEVICE_TYPE_COMPUTER)

    assert ret_val == phantom.APP_SUCCESS
    assert calls["endpoint"] == "/pro/v4/computers-inventory-detail/234"
    assert raw["groupMemberships"][0]["groupName"] == "All Managed Clients"


def test_get_device_detail_mobile_uses_mobile_detail_endpoint():
    client = _client()
    calls = {}

    def fake_make_request(endpoint, action_result, method="get", **kwargs):
        calls["endpoint"] = endpoint
        return phantom.APP_SUCCESS, MOBILE_RAW

    client.make_request = fake_make_request
    ret_val, _raw = client.get_device_detail(ActionResult(), "77", consts.DEVICE_TYPE_MOBILE)

    assert ret_val == phantom.APP_SUCCESS
    assert calls["endpoint"] == "/pro/v2/mobile-devices/77/detail"


def test_get_device_detail_invalid_type_is_clean_error():
    client = _client()
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    ret_val, raw = client.get_device_detail(ActionResult(), "1", "tablet")

    assert phantom.is_fail(ret_val)
    assert raw is None


def test_get_device_detail_propagates_api_failure():
    client = _client()

    def fake_make_request(endpoint, action_result, method="get", **kwargs):
        return action_result.set_status(phantom.APP_ERROR, "HTTP 404"), None

    client.make_request = fake_make_request
    ret_val, raw = client.get_device_detail(ActionResult(), "999999", consts.DEVICE_TYPE_COMPUTER)

    assert phantom.is_fail(ret_val)
    assert raw is None


def test_get_device_detail_non_dict_body_is_device_not_found():
    # A 2xx with an empty/None or non-JSON (str) body must fail loudly, not be coerced
    # to {} and reported downstream as "0 groups" (matches get_extension_attributes).
    client = _client()
    for body in (None, "<html>login</html>", []):
        client.make_request = lambda endpoint, action_result, method="get", **k: (phantom.APP_SUCCESS, body)
        ret_val, raw = client.get_device_detail(ActionResult(), "234", consts.DEVICE_TYPE_COMPUTER)
        assert phantom.is_fail(ret_val), f"body {body!r} should fail"
        assert raw is None


def test_get_device_detail_defaults_and_lowercases_device_type():
    client = _client()
    seen = []
    client.make_request = lambda endpoint, action_result, method="get", **k: (seen.append(endpoint), (phantom.APP_SUCCESS, COMPUTER_RAW))[1]

    # omitted device_type -> computer endpoint
    client.get_device_detail(ActionResult(), "234")
    # mixed-case value (SOAR value_list isn't guaranteed normalized) -> mobile endpoint
    client.get_device_detail(ActionResult(), "77", "Mobile")

    assert seen == ["/pro/v4/computers-inventory-detail/234", "/pro/v2/mobile-devices/77/detail"]


# ---- extractor ----


def test_extract_group_memberships_maps_fields():
    rows = JamfConnector._extract_group_memberships(COMPUTER_RAW, "234", consts.DEVICE_TYPE_COMPUTER)
    assert len(rows) == 2
    assert rows[0] == {
        "group_id": "1",
        "group_name": "All Managed Clients",
        "smart_group": True,
        "device_id": "234",
        "device_type": "computer",
    }
    assert rows[1]["group_id"] == "12"
    assert rows[1]["smart_group"] is False


def test_extract_group_memberships_reads_mobile_groups_key():
    # Mobile keys it under `groups` with a `smart` flag (vs computer groupMemberships/smartGroup).
    rows = JamfConnector._extract_group_memberships(MOBILE_RAW, "77", consts.DEVICE_TYPE_MOBILE)
    assert rows == [
        {
            "group_id": "5",
            "group_name": "All Managed iPads",
            "smart_group": True,
            "device_id": "77",
            "device_type": "mobile",
        }
    ]


def test_extract_group_memberships_mobile_multiple_groups():
    # Mobile multi-group: the per-row loop must emit one row per group on the mobile
    # path too (the happy-path fixture only has one), with the smart flag per group.
    raw = {
        "groups": [
            {"groupId": "5", "groupName": "All Managed iPads", "smart": True},
            {"groupId": "8", "groupName": "Quarantine iPads", "smart": False},
        ]
    }
    rows = JamfConnector._extract_group_memberships(raw, "77", consts.DEVICE_TYPE_MOBILE)
    assert [(r["group_id"], r["smart_group"]) for r in rows] == [("5", True), ("8", False)]
    assert all(r["device_type"] == "mobile" for r in rows)


def test_extract_group_memberships_missing_fields_are_none_not_crash():
    # A group dict missing groupId/name/smart yields Nones, never raises.
    rows = JamfConnector._extract_group_memberships({"groupMemberships": [{}]}, "1", "computer")
    assert rows == [
        {
            "group_id": None,
            "group_name": None,
            "smart_group": None,
            "device_id": "1",
            "device_type": "computer",
        }
    ]


def test_extract_group_memberships_tolerates_missing_section():
    assert JamfConnector._extract_group_memberships({}, "1", "computer") == []
    assert JamfConnector._extract_group_memberships(None, "1", "computer") == []


def test_extract_group_memberships_empty_list_does_not_fall_through():
    # A computer genuinely in no groups (`groupMemberships: []`) must read as empty,
    # NOT fall through to a `groups` key (the `is None` vs falsy distinction is load-bearing).
    raw = {"groupMemberships": [], "groups": [{"groupId": "9", "groupName": "X", "smart": True}]}
    assert JamfConnector._extract_group_memberships(raw, "1", "computer") == []


# ---- handler ----


def test_handler_computer_happy_path():
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_SUCCESS, COMPUTER_RAW)})
    ret_val = conn._handle_get_group_membership({"device_id": "234", "device_type": "computer"})

    ar = conn._captured["ar"]
    assert ret_val == phantom.APP_SUCCESS
    assert len(ar.get_data()) == 2
    assert ar.get_summary()["total"] == 2
    assert "skipped" not in ar.get_summary()
    assert ar.get_data()[1]["group_name"] == "Quarantine"


def test_handler_missing_device_id_errors():
    conn = _connector({})
    ret_val = conn._handle_get_group_membership({"device_id": "  "})

    assert phantom.is_fail(ret_val)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_DEVICE_ID


def test_handler_mobile_returns_groups():
    # Mobile group membership IS available (under `groups`) - confirmed live.
    conn = _connector({MOBILE_DETAIL: (phantom.APP_SUCCESS, MOBILE_RAW)})
    ret_val = conn._handle_get_group_membership({"device_id": "77", "device_type": "mobile"})

    ar = conn._captured["ar"]
    assert ret_val == phantom.APP_SUCCESS
    assert len(ar.get_data()) == 1
    assert ar.get_summary()["total"] == 1
    assert "skipped" not in ar.get_summary()
    row = ar.get_data()[0]
    assert row["group_name"] == "All Managed iPads"
    assert row["smart_group"] is True
    assert row["device_type"] == "mobile"


def test_handler_propagates_api_failure():
    conn = _connector(
        {COMPUTER_DETAIL: (phantom.APP_ERROR, None)},
        errors={COMPUTER_DETAIL: "HTTP 404 - not found"},
    )
    ret_val = conn._handle_get_group_membership({"device_id": "234", "device_type": "computer"})

    assert phantom.is_fail(ret_val)
    assert conn._captured["ar"].get_data() == []


def test_handler_non_dict_body_fails_not_found():
    # An empty/non-JSON 2xx body must fail as device-not-found, not succeed with 0 groups.
    conn = _connector({COMPUTER_DETAIL: (phantom.APP_SUCCESS, None)})
    ret_val = conn._handle_get_group_membership({"device_id": "234", "device_type": "computer"})

    ar = conn._captured["ar"]
    assert phantom.is_fail(ret_val)
    assert ar.get_data() == []
    assert ar.get_message() == consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type="computer", id="234")
