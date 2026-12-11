# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `get extension attributes` action (issue #36).

The Jamf API is mocked - these never hit a live tenant. We exercise the client's
EA fetch: the computer-vs-mobile endpoint branch, normalization across the two
item shapes (computer definitionId/values/dataType vs mobile id/value/type),
multi-value joining, the computer cross-section aggregation (EAs filed under
general/hardware/etc. per their Inventory Display setting), the empty /
invalid-type / API-error paths, and the connector handler.
"""

import phantom.app as phantom
from phantom.action_result import ActionResult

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
    return JamfClient(connector=object(), config=config)


# Trimmed real-shape EA items (verified vs Jamf Pro API v11.28.0).
COMPUTER_EA = {"definitionId": "1", "name": "Risk Score", "dataType": "STRING", "multiValue": False, "values": ["high"]}
MOBILE_EA = {"id": "7", "name": "Compliance", "type": "STRING", "value": ["compliant"]}
MULTI_EA = {"definitionId": "2", "name": "Tags", "dataType": "STRING", "multiValue": True, "values": ["a", "b"]}

COMPUTER_DETAIL = {"id": "234", "general": {"name": "MacBook-Pro-001"}, "extensionAttributes": [COMPUTER_EA, MULTI_EA]}
MOBILE_DETAIL = {"id": "77", "name": "Field iPad", "extensionAttributes": [MOBILE_EA]}


def test_normalize_computer_ea():
    rec = JamfClient._normalize_extension_attribute(COMPUTER_EA)
    assert rec == {"id": "1", "name": "Risk Score", "type": "STRING", "value": "high", "values": ["high"]}


def test_normalize_mobile_ea():
    rec = JamfClient._normalize_extension_attribute(MOBILE_EA)
    assert rec == {"id": "7", "name": "Compliance", "type": "STRING", "value": "compliant", "values": ["compliant"]}


def test_normalize_multivalue_joins():
    rec = JamfClient._normalize_extension_attribute(MULTI_EA)
    assert rec["value"] == "a, b"
    assert rec["values"] == ["a", "b"]


def test_get_extension_attributes_computer_uses_detail_endpoint():
    client = _client()
    calls = {}

    def fake(endpoint, action_result, method="get", **kwargs):
        calls["endpoint"] = endpoint
        return phantom.APP_SUCCESS, COMPUTER_DETAIL

    client.make_request = fake
    ret_val, eas = client.get_extension_attributes(ActionResult(), "234", consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    assert calls["endpoint"] == "/pro/v4/computers-inventory-detail/234"
    assert [e["name"] for e in eas] == ["Risk Score", "Tags"]


def test_get_extension_attributes_mobile_uses_detail_endpoint():
    client = _client()
    calls = {}

    def fake(endpoint, action_result, method="get", **kwargs):
        calls["endpoint"] = endpoint
        return phantom.APP_SUCCESS, MOBILE_DETAIL

    client.make_request = fake
    ret_val, eas = client.get_extension_attributes(ActionResult(), "77", consts.DEVICE_TYPE_MOBILE)
    assert ret_val == phantom.APP_SUCCESS
    assert calls["endpoint"] == "/pro/v2/mobile-devices/77/detail"
    assert eas[0]["value"] == "compliant"


def test_get_extension_attributes_empty_is_success():
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (phantom.APP_SUCCESS, {"id": "9", "extensionAttributes": []})
    ret_val, eas = client.get_extension_attributes(ActionResult(), "9", consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    assert eas == []


def test_get_extension_attributes_invalid_type_is_clean_error():
    client = _client()
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    ar = ActionResult()
    ret_val, eas = client.get_extension_attributes(ar, "1", "tablet")
    assert phantom.is_fail(ret_val)
    assert eas is None
    assert "tablet" in ar.get_message()  # the offending type is named, not a bare failure


def test_get_extension_attributes_device_type_is_case_insensitive_and_defaults():
    # value_list params aren't guaranteed normalized; mixed case must still route,
    # and an omitted device_type defaults to computer.
    client = _client()
    calls = []
    client.make_request = lambda endpoint, ar, method="get", **kw: (
        calls.append(endpoint),
        (phantom.APP_SUCCESS, {"id": "1", "extensionAttributes": []}),
    )[1]
    client.get_extension_attributes(ActionResult(), "1", "Mobile")
    client.get_extension_attributes(ActionResult(), "2")  # default -> computer
    assert calls == ["/pro/v2/mobile-devices/1/detail", "/pro/v4/computers-inventory-detail/2"]


def test_get_extension_attributes_empty_body_is_device_not_found():
    # A 2xx with an empty body must fail loudly, not look like a device with 0 EAs.
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (phantom.APP_SUCCESS, None)
    ar = ActionResult()
    ret_val, eas = client.get_extension_attributes(ar, "999999", consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert eas is None
    assert "999999" in ar.get_message()


def test_normalize_mobile_scalar_value_wraps_not_iterates():
    # A bare-string mobile value must become ["compliant"], not list("compliant").
    rec = JamfClient._normalize_extension_attribute({"id": "7", "type": "STRING", "value": "compliant"})
    assert rec["value"] == "compliant"
    assert rec["values"] == ["compliant"]


def test_normalize_preserves_integer_zero():
    # A legitimate 0 (e.g. an INTEGER EA) must survive, not collapse to "".
    rec = JamfClient._normalize_extension_attribute({"definitionId": "9", "name": "Failed Checks", "dataType": "INTEGER", "values": [0]})
    assert rec["value"] == "0"
    assert rec["values"] == ["0"]


def test_get_extension_attributes_propagates_api_failure():
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (ar.set_status(phantom.APP_ERROR, "HTTP 404"), None)
    ret_val, eas = client.get_extension_attributes(ActionResult(), "999999", consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert eas is None


# A computer EA is filed under the inventory section matching its Display setting,
# not always the top-level array - the action must gather from all of them.
COMPUTER_DETAIL_SECTIONED = {
    "id": "234",
    "extensionAttributes": [{"definitionId": "1", "name": "Risk Score", "dataType": "STRING", "values": ["high"]}],
    "general": {
        "name": "MacBook-Pro-001",
        "extensionAttributes": [{"definitionId": "2", "name": "Dept", "dataType": "STRING", "values": ["IT"]}],
    },
    "hardware": {"extensionAttributes": [{"definitionId": "3", "name": "Warranty", "dataType": "DATE", "values": ["2027-01-01"]}]},
}


def test_get_extension_attributes_computer_aggregates_across_sections():
    # C1 regression: EAs under general/hardware (not just top level) must be returned.
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (phantom.APP_SUCCESS, COMPUTER_DETAIL_SECTIONED)
    ret_val, eas = client.get_extension_attributes(ActionResult(), "234", consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    assert sorted(e["name"] for e in eas) == ["Dept", "Risk Score", "Warranty"]


def test_get_extension_attributes_dedupes_by_definition_id():
    # Same EA appearing top-level and in a section is returned once.
    client = _client()
    dup = {"definitionId": "1", "name": "Risk Score", "dataType": "STRING", "values": ["high"]}
    record = {"id": "5", "extensionAttributes": [dup], "general": {"extensionAttributes": [dup]}}
    client.make_request = lambda endpoint, ar, method="get", **kw: (phantom.APP_SUCCESS, record)
    _ret_val, eas = client.get_extension_attributes(ActionResult(), "5", consts.DEVICE_TYPE_COMPUTER)
    assert [e["id"] for e in eas] == ["1"]


def test_collect_keeps_all_keyless_eas():
    # EAs lacking definitionId AND name must not collapse onto a single None key.
    record = {
        "extensionAttributes": [
            {"dataType": "STRING", "values": ["x"]},
            {"dataType": "STRING", "values": ["y"]},
        ]
    }
    eas = JamfClient._collect_computer_extension_attributes(record)
    assert [e["values"] for e in eas] == [["x"], ["y"]]


def test_collect_tolerates_non_dict_sections_and_items():
    # A malformed (non-dict) section or EA item must be skipped, not crash.
    record = {
        "extensionAttributes": [{"definitionId": "1", "name": "Good", "values": ["ok"]}, "junk"],
        "general": [],  # non-dict section
        "hardware": "unexpected",  # non-dict section
    }
    eas = JamfClient._collect_computer_extension_attributes(record)
    assert [e["definitionId"] for e in eas] == ["1"]


def test_collect_aggregates_across_all_five_sections():
    # C1 regression for the exact typo class: one EA under each of the five
    # COMPUTER_EA_SECTIONS keys (incl. the camelCase userAndLocation/operatingSystem)
    # plus the top level - a mistyped key would silently drop that section's EA.
    record = {
        "extensionAttributes": [{"definitionId": "0", "name": "Top"}],
        "general": {"extensionAttributes": [{"definitionId": "1", "name": "General"}]},
        "hardware": {"extensionAttributes": [{"definitionId": "2", "name": "Hardware"}]},
        "userAndLocation": {"extensionAttributes": [{"definitionId": "3", "name": "UserLoc"}]},
        "operatingSystem": {"extensionAttributes": [{"definitionId": "4", "name": "OS"}]},
        "purchasing": {"extensionAttributes": [{"definitionId": "5", "name": "Purchasing"}]},
    }
    eas = JamfClient._collect_computer_extension_attributes(record)
    assert sorted(e["definitionId"] for e in eas) == ["0", "1", "2", "3", "4", "5"]


def test_collect_dedupe_keeps_first_occurrence():
    # When the same definitionId appears top-level and in a section, the top-level
    # (first-seen) copy wins - assert via a distinguishable value, not the same dict.
    record = {
        "extensionAttributes": [{"definitionId": "1", "name": "Risk", "values": ["top"]}],
        "general": {"extensionAttributes": [{"definitionId": "1", "name": "Risk", "values": ["section"]}]},
    }
    eas = JamfClient._collect_computer_extension_attributes(record)
    assert [e.get("values") for e in eas] == [["top"]]


def test_collect_dedupe_falls_back_to_name_when_no_definition_id():
    # Two EAs with no definitionId but the same name dedupe to one (name fallback).
    record = {
        "extensionAttributes": [
            {"name": "Compliance", "values": ["a"]},
            {"name": "Compliance", "values": ["b"]},
        ]
    }
    eas = JamfClient._collect_computer_extension_attributes(record)
    assert [e["values"] for e in eas] == [["a"]]


def test_get_extension_attributes_non_json_body_is_device_not_found():
    # make_request returns (SUCCESS, <str>) for a non-JSON 2xx body; the guard must
    # treat that as not-found, not crash on .get().
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (phantom.APP_SUCCESS, "Not Found")
    ar = ActionResult()
    ret_val, eas = client.get_extension_attributes(ar, "42", consts.DEVICE_TYPE_MOBILE)
    assert phantom.is_fail(ret_val)
    assert eas is None
    assert "42" in ar.get_message()


# ----- handler: _handle_get_extension_attributes -----


class _FakeClient:
    """Stand-in for JamfClient returning a canned (status, attributes)."""

    def __init__(self, result):
        self._result = result
        self.called_with = None

    def get_extension_attributes(self, action_result, device_id, device_type):
        self.called_with = (device_id, device_type)
        status, _ = self._result
        if phantom.is_fail(status):  # mimic the real client setting the error status
            action_result.set_status(status, "client error")
        return self._result


def _run_handler(result, param):
    conn = JamfConnector()
    conn._client = _FakeClient(result)
    captured = {}

    def capture(ar):
        captured["ar"] = ar
        return ar

    conn.add_action_result = capture
    conn._handle_get_extension_attributes(dict(param))
    return captured["ar"], conn._client


def test_handler_rejects_blank_device_id():
    for param in ({"device_id": "  "}, {}):  # whitespace-only and missing-key both rejected
        ar, client = _run_handler((phantom.APP_SUCCESS, []), param)
        assert phantom.is_fail(ar.get_status())
        assert client.called_with is None


def test_handler_success_sets_total_and_message():
    eas = [
        {"id": "1", "name": "Risk Score", "type": "STRING", "value": "high", "values": ["high"]},
        {"id": "2", "name": "Dept", "type": "STRING", "value": "IT", "values": ["IT"]},
    ]
    ar, client = _run_handler((phantom.APP_SUCCESS, eas), {"device_id": "234", "device_type": "computer"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert ar.get_summary()["total"] == 2
    assert len(ar.get_data()) == 2
    assert "2" in ar.get_message()
    assert client.called_with == ("234", "computer")


def test_handler_empty_is_success():
    ar, _ = _run_handler((phantom.APP_SUCCESS, []), {"device_id": "9"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert ar.get_summary()["total"] == 0


def test_handler_propagates_client_failure():
    # Client error (e.g. 404/invalid type) -> handler returns failed, no crash.
    def _fail_client_result():
        return (phantom.APP_ERROR, None)

    ar, _ = _run_handler(_fail_client_result(), {"device_id": "999"})
    assert phantom.is_fail(ar.get_status())
