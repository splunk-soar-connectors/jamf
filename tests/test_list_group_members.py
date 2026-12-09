# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `list group members` action (#42).

The inverse of get group membership (#38): given a group, list its member devices.
Reads the Classic group record (computergroups / mobiledevicegroups by id or name) - the
only path that uniformly returns the member list with names for both smart and static
groups (the Pro API has no computer static-group-membership endpoint, and its smart
endpoint returns bare IDs). Uses the phantom/requests stubs from conftest.py.
"""

import json
import os
from pathlib import Path

import phantom.app as phantom
from phantom.action_result import ActionResult

import jamf_consts as consts
from jamf_client import JamfClient
from jamf_connector import JamfConnector


MANIFEST = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "jamf.json")


def _manifest_data_leaves(identifier):
    actions = json.loads(Path(MANIFEST).read_text())["actions"]
    action = next(a for a in actions if a["identifier"] == identifier)
    prefix = "action_result.data.*."
    return {o["data_path"][len(prefix) :] for o in action["output"] if o["data_path"].startswith(prefix)}


COMPUTER_GROUP = consts.JAMF_CLASSIC_COMPUTER_GROUP_BY_ID_ENDPOINT.format(id="1")
MOBILE_GROUP = consts.JAMF_CLASSIC_MOBILE_GROUP_BY_ID_ENDPOINT.format(id="2")
COMPUTER_GROUP_BY_NAME = consts.JAMF_CLASSIC_COMPUTER_GROUP_BY_NAME_ENDPOINT.format(name="All%20Managed%20Clients")

# Trimmed real-shape Classic payloads (verified live vs Jamf Classic API v11.x).
COMPUTER_GROUP_REC = {
    "computer_group": {
        "id": 1,
        "name": "All Managed Clients",
        "is_smart": True,
        "computers": [
            {"id": 1, "name": "MacBook-Pro-001", "mac_address": "14:14:7D:98:61:D4", "serial_number": "C02ABC123XYZ"},
            {"id": 2, "name": "MacBook-Pro-002", "serial_number": "C02XYZ"},
        ],
    }
}
MOBILE_GROUP_REC = {
    "mobile_device_group": {
        "id": 2,
        "name": "All Managed iPads",
        "is_smart": True,
        "mobile_devices": [{"id": 1, "name": "iPad-001", "serial_number": "DMXAB123CDEF"}],
    }
}
STATIC_GROUP_REC = {
    "computer_group": {
        "id": 9,
        "name": "Quarantine",
        "is_smart": False,
        "computers": [{"id": 5, "name": "infected-mac", "serial_number": "C02ABC"}],
    }
}


def _client():
    config = {
        consts.JAMF_CONFIG_REGION: "eu",
        consts.JAMF_CONFIG_TENANT_ID: "e77c1408-10c8-4007-b177-abc9157fbcaa",
        consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
        consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
    }
    return JamfClient(connector=object(), config=config)


def _client_routing(responses, errors=None, capture=None):
    client = _client()

    def fake_make_request(endpoint, action_result, method="get", **kwargs):
        if capture is not None:
            capture.setdefault("endpoints", []).append(endpoint)
        if endpoint not in responses:
            raise AssertionError(f"unexpected endpoint {endpoint!r}")
        status, body = responses[endpoint]
        if status == phantom.APP_ERROR:
            action_result.set_status(phantom.APP_ERROR, (errors or {}).get(endpoint, "query failed"))
        return status, body

    client.make_request = fake_make_request
    return client


def _connector(responses, errors=None, capture=None):
    conn = JamfConnector()
    conn._client = _client_routing(responses, errors=errors, capture=capture)
    captured = {}
    base_add = conn.add_action_result

    def _capture(ar):
        captured["ar"] = ar
        return base_add(ar)

    conn.add_action_result = _capture
    conn._captured = captured
    return conn


# ---- normalizer ----


def test_normalize_group_member():
    rec = JamfClient._normalize_group_member(COMPUTER_GROUP_REC["computer_group"]["computers"][0])
    assert rec == {"device_id": "1", "device_name": "MacBook-Pro-001", "serial_number": "C02ABC123XYZ"}
    # id coerced to str; missing serial -> None
    assert JamfClient._normalize_group_member({"id": 7, "name": "x"}) == {"device_id": "7", "device_name": "x", "serial_number": None}


def test_normalize_group_member_wrapped_shape():
    # Classic can wrap each member under the singular member tag ([{"computer": {...}}]).
    # With the member tag passed, it must unwrap - NOT normalize to an all-None row.
    wrapped = {"computer": {"id": 3, "name": "wrapped-mac", "serial_number": "C02WRAP"}}
    assert JamfClient._normalize_group_member(wrapped, "computer") == {
        "device_id": "3",
        "device_name": "wrapped-mac",
        "serial_number": "C02WRAP",
    }
    # mobile wrapper tag
    wrapped_mobile = {"mobile_device": {"id": 4, "name": "wrapped-ipad", "serial_number": "DMP"}}
    assert JamfClient._normalize_group_member(wrapped_mobile, "mobile_device") == {
        "device_id": "4",
        "device_name": "wrapped-ipad",
        "serial_number": "DMP",
    }
    # without the member tag, the flat shape still works (back-compat)
    assert JamfClient._normalize_group_member({"id": 5, "name": "flat"}, "computer")["device_id"] == "5"


# ---- client: list_group_members ----


def test_list_group_members_computer():
    cap = {}
    client = _client_routing({COMPUTER_GROUP: (phantom.APP_SUCCESS, COMPUTER_GROUP_REC)}, capture=cap)
    ret, result = client.list_group_members(ActionResult(), group_id="1", device_type="computer")
    assert ret == phantom.APP_SUCCESS
    assert result["is_smart"] is True
    assert result["group_id"] == "1" and result["group_name"] == "All Managed Clients"
    assert [m["device_id"] for m in result["members"]] == ["1", "2"]
    assert result["members"][0]["device_name"] == "MacBook-Pro-001"
    assert cap["endpoints"] == [COMPUTER_GROUP]  # by-id endpoint used


def test_list_group_members_mobile():
    client = _client_routing({MOBILE_GROUP: (phantom.APP_SUCCESS, MOBILE_GROUP_REC)})
    ret, result = client.list_group_members(ActionResult(), group_id="2", device_type="mobile")
    assert ret == phantom.APP_SUCCESS
    assert result["members"][0] == {"device_id": "1", "device_name": "iPad-001", "serial_number": "DMXAB123CDEF"}


def test_list_group_members_static_group():
    client = _client_routing({consts.JAMF_CLASSIC_COMPUTER_GROUP_BY_ID_ENDPOINT.format(id="9"): (phantom.APP_SUCCESS, STATIC_GROUP_REC)})
    ret, result = client.list_group_members(ActionResult(), group_id="9", device_type="computer")
    assert ret == phantom.APP_SUCCESS and result["is_smart"] is False


def test_list_group_members_by_name_url_quotes():
    cap = {}
    client = _client_routing({COMPUTER_GROUP_BY_NAME: (phantom.APP_SUCCESS, COMPUTER_GROUP_REC)}, capture=cap)
    ret, _result = client.list_group_members(ActionResult(), group_name="All Managed Clients", device_type="computer")
    assert ret == phantom.APP_SUCCESS
    assert cap["endpoints"] == [COMPUTER_GROUP_BY_NAME]  # space url-quoted to %20


def test_list_group_members_prefers_id_over_name():
    cap = {}
    client = _client_routing({COMPUTER_GROUP: (phantom.APP_SUCCESS, COMPUTER_GROUP_REC)}, capture=cap)
    client.list_group_members(ActionResult(), group_id="1", group_name="ignored", device_type="computer")
    assert cap["endpoints"] == [COMPUTER_GROUP]  # id wins, name not used


def test_list_group_members_empty_is_clean_zero():
    rec = {"computer_group": {"id": 3, "name": "Empty", "is_smart": False, "computers": []}}
    client = _client_routing({consts.JAMF_CLASSIC_COMPUTER_GROUP_BY_ID_ENDPOINT.format(id="3"): (phantom.APP_SUCCESS, rec)})
    ret, result = client.list_group_members(ActionResult(), group_id="3", device_type="computer")
    assert ret == phantom.APP_SUCCESS and result["members"] == []


def test_list_group_members_non_dict_body_is_group_not_found():
    # empty / non-JSON 2xx body -> group-not-found (loud), not a false "0 members".
    for body in (None, "<html>", []):
        client = _client_routing({COMPUTER_GROUP: (phantom.APP_SUCCESS, body)})
        ar = ActionResult()
        ret, result = client.list_group_members(ar, group_id="1", device_type="computer")
        assert phantom.is_fail(ret), f"body {body!r} should fail"
        assert result is None
        assert ar.get_message() == consts.JAMF_ERR_GROUP_NOT_FOUND.format(group="1")


def test_list_group_members_no_group_specified():
    client = _client()
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    ret, result = client.list_group_members(ActionResult(), device_type="computer")
    assert phantom.is_fail(ret) and result is None


def test_list_group_members_invalid_device_type_no_api_call():
    client = _client()
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    ret, result = client.list_group_members(ActionResult(), group_id="1", device_type="tablet")
    assert phantom.is_fail(ret) and result is None


def test_list_group_members_api_error_propagates():
    client = _client_routing({COMPUTER_GROUP: (phantom.APP_ERROR, None)}, errors={COMPUTER_GROUP: "HTTP 403"})
    ret, result = client.list_group_members(ActionResult(), group_id="1", device_type="computer")
    assert phantom.is_fail(ret) and result is None


def test_list_group_members_is_smart_string_coercion():
    # Classic JSON-serializes the smart flag as the STRING "true"/"false" (the shape the
    # live API actually returns), not a real bool - _truthy must coerce both.
    for raw_val, expected in (("true", True), ("false", False), (True, True), (False, False)):
        rec = {"computer_group": {"id": 1, "name": "G", "is_smart": raw_val, "computers": []}}
        client = _client_routing({COMPUTER_GROUP: (phantom.APP_SUCCESS, rec)})
        ret, result = client.list_group_members(ActionResult(), group_id="1", device_type="computer")
        assert ret == phantom.APP_SUCCESS
        assert result["is_smart"] is expected, f"is_smart {raw_val!r} -> {expected}"


def test_list_group_members_mobile_by_name_url_quotes():
    ep = consts.JAMF_CLASSIC_MOBILE_GROUP_BY_NAME_ENDPOINT.format(name="All%20Managed%20iPads")
    cap = {}
    client = _client_routing({ep: (phantom.APP_SUCCESS, MOBILE_GROUP_REC)}, capture=cap)
    ret, result = client.list_group_members(ActionResult(), group_name="All Managed iPads", device_type="mobile")
    assert ret == phantom.APP_SUCCESS
    assert result["members"][0]["device_name"] == "iPad-001"
    assert cap["endpoints"] == [ep]  # mobile by-name endpoint, space url-quoted


def test_list_group_members_mixed_case_device_type():
    cap = {}
    client = _client_routing({COMPUTER_GROUP: (phantom.APP_SUCCESS, COMPUTER_GROUP_REC)}, capture=cap)
    ret, _result = client.list_group_members(ActionResult(), group_id="1", device_type="Computer")
    assert ret == phantom.APP_SUCCESS
    assert cap["endpoints"] == [COMPUTER_GROUP]  # "Computer" lowercased -> computer endpoint


def test_list_group_members_single_member_object_not_undercounted():
    # Classic serializes a single-element collection as a bare OBJECT, not a 1-element list -
    # it must be wrapped, not dropped to 0 (the dangerous undercount direction).
    rec = {
        "computer_group": {
            "id": 1,
            "name": "OneMember",
            "is_smart": False,
            "computers": {"id": 5, "name": "solo-mac", "serial_number": "C02SOLO"},
        }
    }
    client = _client_routing({COMPUTER_GROUP: (phantom.APP_SUCCESS, rec)})
    ret, result = client.list_group_members(ActionResult(), group_id="1", device_type="computer")
    assert ret == phantom.APP_SUCCESS
    assert [m["device_id"] for m in result["members"]] == ["5"]
    assert result["dropped"] == 0


def test_list_group_members_unexpected_members_shape_fails_loud():
    # A members value that is neither list/dict/None (e.g. a bare string) must not read as
    # "0 members" on a membership audit - fail loudly.
    rec = {"computer_group": {"id": 1, "name": "Weird", "is_smart": False, "computers": "oops"}}
    client = _client_routing({COMPUTER_GROUP: (phantom.APP_SUCCESS, rec)})
    ar = ActionResult()
    ret, result = client.list_group_members(ar, group_id="1", device_type="computer")
    assert phantom.is_fail(ret) and result is None
    assert "unexpected" in ar.get_message().lower()


def test_list_group_members_malformed_member_dropped_is_counted():
    # A non-object member row is skipped, but the drop is COUNTED (not silent).
    rec = {
        "computer_group": {
            "id": 1,
            "name": "G",
            "is_smart": False,
            "computers": [{"id": 5, "name": "ok-mac", "serial_number": "C02OK"}, "garbage", None],
        }
    }
    client = _client_routing({COMPUTER_GROUP: (phantom.APP_SUCCESS, rec)})
    ret, result = client.list_group_members(ActionResult(), group_id="1", device_type="computer")
    assert ret == phantom.APP_SUCCESS
    assert len(result["members"]) == 1 and result["dropped"] == 2


def test_list_group_members_wrapped_member_shape_not_all_none():
    # Classic's WRAPPED member shape ([{"computer": {...}}]) must normalize to real values,
    # not silent all-None rows (the count would look right while every row is blank).
    rec = {
        "computer_group": {
            "id": 1,
            "name": "Wrapped",
            "is_smart": False,
            "computers": [{"computer": {"id": 8, "name": "w-mac", "serial_number": "C02W"}}],
        }
    }
    client = _client_routing({COMPUTER_GROUP: (phantom.APP_SUCCESS, rec)})
    ret, result = client.list_group_members(ActionResult(), group_id="1", device_type="computer")
    assert ret == phantom.APP_SUCCESS
    assert result["dropped"] == 0
    assert result["members"] == [{"device_id": "8", "device_name": "w-mac", "serial_number": "C02W"}]


def test_list_group_members_mobile_wrapped_shape():
    rec = {
        "mobile_device_group": {
            "id": 2,
            "name": "WrappedMobile",
            "is_smart": False,
            "mobile_devices": [{"mobile_device": {"id": 9, "name": "w-ipad", "serial_number": "DMW"}}],
        }
    }
    client = _client_routing({MOBILE_GROUP: (phantom.APP_SUCCESS, rec)})
    ret, result = client.list_group_members(ActionResult(), group_id="2", device_type="mobile")
    assert ret == phantom.APP_SUCCESS
    assert result["members"] == [{"device_id": "9", "device_name": "w-ipad", "serial_number": "DMW"}]


def test_list_group_members_mobile_bad_shape_fails_loud():
    rec = {"mobile_device_group": {"id": 2, "name": "X", "is_smart": False, "mobile_devices": "oops"}}
    client = _client_routing({MOBILE_GROUP: (phantom.APP_SUCCESS, rec)})
    ar = ActionResult()
    ret, result = client.list_group_members(ar, group_id="2", device_type="mobile")
    assert phantom.is_fail(ret) and result is None
    assert "unexpected" in ar.get_message().lower()


def test_list_group_members_idless_member_dropped():
    # A dict member that normalizes to no device_id (empty / id-less / unrecognized) is
    # DROPPED + counted - never emitted as a silent all-None row.
    rec = {"computer_group": {"id": 1, "name": "G", "is_smart": False, "computers": [{"id": 5, "name": "ok"}, {"name": "no-id"}, {}]}}
    client = _client_routing({COMPUTER_GROUP: (phantom.APP_SUCCESS, rec)})
    ret, result = client.list_group_members(ActionResult(), group_id="1", device_type="computer")
    assert ret == phantom.APP_SUCCESS
    assert [m["device_id"] for m in result["members"]] == ["5"]
    assert result["dropped"] == 2


def test_list_group_members_by_name_backfills_resolved_id():
    # By-name lookup: the resolved numeric group_id comes from the response body (for audit
    # / chaining), not the (absent) input id.
    client = _client_routing({COMPUTER_GROUP_BY_NAME: (phantom.APP_SUCCESS, COMPUTER_GROUP_REC)})
    ret, result = client.list_group_members(ActionResult(), group_name="All Managed Clients", device_type="computer")
    assert ret == phantom.APP_SUCCESS
    assert result["group_id"] == "1"  # from body, not input (which had no id)
    assert result["group_name"] == "All Managed Clients"


# ---- handler ----


def test_handle_list_group_members_happy_path():
    conn = _connector({COMPUTER_GROUP: (phantom.APP_SUCCESS, COMPUTER_GROUP_REC)})
    ret = conn._handle_list_group_members({"group_id": "1", "device_type": "computer"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    rows = ar.get_data()
    assert len(rows) == 2
    assert rows[0] == {
        "device_id": "1",
        "device_name": "MacBook-Pro-001",
        "serial_number": "C02ABC123XYZ",
        "group_id": "1",
        "device_type": "computer",
        "smart_group": True,
    }
    assert ar.get_summary() == {"total": 2, "smart_group": True, "group_name": "All Managed Clients"}
    assert "All Managed Clients" in ar.get_message()


def test_handle_list_group_members_static_flag():
    conn = _connector({consts.JAMF_CLASSIC_COMPUTER_GROUP_BY_ID_ENDPOINT.format(id="9"): (phantom.APP_SUCCESS, STATIC_GROUP_REC)})
    ret = conn._handle_list_group_members({"group_id": "9", "device_type": "computer"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    assert ar.get_data()[0]["smart_group"] is False
    assert ar.get_summary()["smart_group"] is False


def test_handle_list_group_members_missing_group():
    conn = _connector({})
    ret = conn._handle_list_group_members({"device_type": "computer"})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_GROUP


def test_handle_list_group_members_not_found_writes_no_data():
    conn = _connector({COMPUTER_GROUP: (phantom.APP_SUCCESS, None)})
    ret = conn._handle_list_group_members({"group_id": "1", "device_type": "computer"})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert ar.get_data() == []
    assert ar.get_message() == consts.JAMF_ERR_GROUP_NOT_FOUND.format(group="1")


def test_handle_list_group_members_surfaces_dropped_count():
    rec = {
        "computer_group": {
            "id": 1,
            "name": "All Managed Clients",
            "is_smart": True,
            "computers": [{"id": 1, "name": "ok", "serial_number": "S1"}, "garbage"],
        }
    }
    conn = _connector({COMPUTER_GROUP: (phantom.APP_SUCCESS, rec)})
    ret = conn._handle_list_group_members({"group_id": "1", "device_type": "computer"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    assert len(ar.get_data()) == 1
    assert ar.get_summary()["total"] == 1
    assert ar.get_summary()["dropped"] == 1
    assert "malformed" in ar.get_message().lower()


def test_handle_list_group_members_defaults_to_computer():
    conn = _connector({COMPUTER_GROUP: (phantom.APP_SUCCESS, COMPUTER_GROUP_REC)})
    ret = conn._handle_list_group_members({"group_id": "1"})  # device_type omitted
    assert ret == phantom.APP_SUCCESS
    assert conn._captured["ar"].get_data()[0]["device_type"] == "computer"


# ---- manifest-contract drift guard ----


def test_manifest_list_group_members_matches_emitted_row():
    conn = _connector({COMPUTER_GROUP: (phantom.APP_SUCCESS, COMPUTER_GROUP_REC)})
    conn._handle_list_group_members({"group_id": "1", "device_type": "computer"})
    row = conn._captured["ar"].get_data()[0]
    assert set(row.keys()) == _manifest_data_leaves("list_group_members")
