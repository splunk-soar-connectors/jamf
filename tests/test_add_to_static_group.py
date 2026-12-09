# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `add device to static group` action (issue #9, a 'contain' write).

The Jamf API is mocked - these never hit a live tenant. We exercise the client's
membership add, which is a verified 3-step flow: read the group (reject smart /
not-found), additive Classic PUT, then re-read to CONFIRM the device is actually a
member before reporting success. A contain action must never report a false "added":
the Classic additive PUT 201s even for a nonexistent device or a smart group (whose
membership is computed), so the verifying re-read is the only real proof.

API note: this action uses the Jamf *Classic* API by design. The modern Pro computer
endpoint (PUT /pro/v2/computer-groups/static-groups/{id}) takes the FULL member set (a
replace), and Jamf exposes no Pro endpoint to read a static computer group's current
members to union against - so a Pro 'add' would silently wipe the group. Classic's
<computer_additions>/<mobile_device_additions> body is additive.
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


def _computer_group(is_smart=False, member_ids=("42",)):
    return {
        "computer_group": {
            "id": 7,
            "name": "Quarantine",
            "is_smart": is_smart,
            "computers": [{"computer": {"id": int(i)}} for i in member_ids],
        }
    }


def _mobile_group(is_smart=False, member_ids=("5",)):
    return {
        "mobile_device_group": {
            "id": 3,
            "name": "Quarantine iPads",
            "is_smart": is_smart,
            # flat-list member shape (the other Classic JSON variant) - also handled
            "mobile_devices": [{"id": int(i)} for i in member_ids],
        }
    }


class _SeqRequests:
    """Sequenced make_request stub: returns the queued (status, body) per call and
    records (endpoint, method, kwargs). The add flow calls GET, PUT, then GET again."""

    def __init__(self, *responses):
        self._responses = list(responses)
        self.calls = []

    def __call__(self, endpoint, action_result, method="get", **kwargs):
        self.calls.append({"endpoint": endpoint, "method": method, "data": kwargs.get("data"), "headers": kwargs.get("headers")})
        status, body = self._responses.pop(0)
        if phantom.is_fail(status):
            action_result.set_status(status, "HTTP error")
        return status, body


# ----- client: happy paths -----


def test_add_computer_by_id_verified_flow():
    client = _client()
    grp = _computer_group(member_ids=("42",))  # device present after add
    seq = _SeqRequests((phantom.APP_SUCCESS, grp), (phantom.APP_SUCCESS, ""), (phantom.APP_SUCCESS, grp))
    client.make_request = seq
    ret_val, data = client.add_to_static_group(ActionResult(), "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    # GET, PUT, GET - all against the same id endpoint
    assert [c["endpoint"] for c in seq.calls] == ["/proclassic/computergroups/id/7"] * 3
    assert [c["method"] for c in seq.calls] == ["get", "put", "get"]
    # additive body (computer_additions, NOT a full <computers> replace)
    assert seq.calls[1]["data"] == "<computer_group><computer_additions><computer><id>42</id></computer></computer_additions></computer_group>"
    assert seq.calls[1]["headers"]["Content-Type"] == "text/xml"
    assert seq.calls[1]["headers"]["Accept"] == "text/xml"  # the <errors> guard needs the raw XML string
    assert data == {"group_id": "7", "group_name": "Quarantine"}


def test_add_mobile_by_id_verified_flow():
    client = _client()
    grp = _mobile_group(member_ids=("5",))
    seq = _SeqRequests((phantom.APP_SUCCESS, grp), (phantom.APP_SUCCESS, ""), (phantom.APP_SUCCESS, grp))
    client.make_request = seq
    ret_val, _data = client.add_to_static_group(ActionResult(), "5", group_id="3", device_type=consts.DEVICE_TYPE_MOBILE)
    assert ret_val == phantom.APP_SUCCESS
    assert seq.calls[0]["endpoint"] == "/proclassic/mobiledevicegroups/id/3"
    assert (
        seq.calls[1]["data"]
        == "<mobile_device_group><mobile_device_additions><mobile_device><id>5</id></mobile_device></mobile_device_additions></mobile_device_group>"
    )


def test_add_by_name_uses_name_endpoint_and_url_encodes():
    client = _client()
    grp = _computer_group(member_ids=("42",))
    seq = _SeqRequests((phantom.APP_SUCCESS, grp), (phantom.APP_SUCCESS, ""), (phantom.APP_SUCCESS, grp))
    client.make_request = seq
    ret_val, _ = client.add_to_static_group(ActionResult(), "42", group_name="Quarantine Macs", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    assert seq.calls[0]["endpoint"] == "/proclassic/computergroups/name/Quarantine%20Macs"


def test_add_prefers_id_when_both_given():
    client = _client()
    grp = _computer_group()
    seq = _SeqRequests((phantom.APP_SUCCESS, grp), (phantom.APP_SUCCESS, ""), (phantom.APP_SUCCESS, grp))
    client.make_request = seq
    client.add_to_static_group(ActionResult(), "42", group_id="7", group_name="Quarantine", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert seq.calls[0]["endpoint"] == "/proclassic/computergroups/id/7"  # id wins


def test_add_device_type_case_insensitive_and_defaults():
    client = _client()
    # mixed-case 'Mobile' -> mobile endpoint
    seq = _SeqRequests((phantom.APP_SUCCESS, _mobile_group()), (phantom.APP_SUCCESS, ""), (phantom.APP_SUCCESS, _mobile_group()))
    client.make_request = seq
    client.add_to_static_group(ActionResult(), "5", group_id="3", device_type="Mobile")
    assert seq.calls[0]["endpoint"] == "/proclassic/mobiledevicegroups/id/3"
    # omitted device_type -> computer endpoint
    seq2 = _SeqRequests(
        (phantom.APP_SUCCESS, _computer_group(member_ids=("9",))),
        (phantom.APP_SUCCESS, ""),
        (phantom.APP_SUCCESS, _computer_group(member_ids=("9",))),
    )
    client.make_request = seq2
    client.add_to_static_group(ActionResult(), "9", group_id="7")
    assert seq2.calls[0]["endpoint"] == "/proclassic/computergroups/id/7"


def test_add_idempotent_already_member():
    # Device already in the group: the pre-read shows it, the verify re-read still shows
    # it - reported as success (no duplicate, no false failure).
    client = _client()
    grp = _computer_group(member_ids=("42", "99"))
    seq = _SeqRequests((phantom.APP_SUCCESS, grp), (phantom.APP_SUCCESS, ""), (phantom.APP_SUCCESS, grp))
    client.make_request = seq
    ret_val, _ = client.add_to_static_group(ActionResult(), "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS


# ----- client: error / false-success-prevention paths -----


def test_add_rejects_smart_group_before_writing():
    # A smart group's membership is computed; the additive PUT would 201 but change
    # nothing. Must be rejected up front, with NO write.
    client = _client()
    seq = _SeqRequests((phantom.APP_SUCCESS, _computer_group(is_smart=True)))
    client.make_request = seq
    ar = ActionResult()
    ret_val, data = client.add_to_static_group(ar, "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None
    assert len(seq.calls) == 1 and seq.calls[0]["method"] == "get"  # no PUT
    assert "smart" in ar.get_message().lower()


def test_add_smart_group_string_flag_is_rejected():
    # Classic JSON sometimes returns is_smart as the string "true" - must still reject.
    client = _client()
    grp = {"computer_group": {"id": 7, "name": "Smart", "is_smart": "true", "computers": []}}
    client.make_request = _SeqRequests((phantom.APP_SUCCESS, grp))
    ar = ActionResult()
    ret_val, _ = client.add_to_static_group(ar, "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert "smart" in ar.get_message().lower()


def test_add_group_not_found_fails_before_writing():
    # An unexpected/empty group body (bad id resolved to no group) fails, no write.
    client = _client()
    seq = _SeqRequests((phantom.APP_SUCCESS, {}))
    client.make_request = seq
    ar = ActionResult()
    ret_val, data = client.add_to_static_group(ar, "42", group_id="999", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None
    assert len(seq.calls) == 1  # never PUT


def test_add_false_success_blocked_when_device_not_member_after_put(monkeypatch):
    # THE CRITICAL CASE: the additive PUT 201s for a nonexistent/wrong-namespace device,
    # but the verify re-read shows it's NOT a member -> must fail loudly, not report added.
    # Even after the read-lag retries are exhausted (every re-read misses), it fails.
    monkeypatch.setattr(consts, "STATIC_GROUP_CONFIRM_ATTEMPTS", 2)
    monkeypatch.setattr(consts, "STATIC_GROUP_CONFIRM_BACKOFF_SECS", 0)
    client = _client()
    before = _computer_group(member_ids=("99",))  # 42 not present
    after = _computer_group(member_ids=("99",))  # still not present on every re-read
    seq = _SeqRequests(
        (phantom.APP_SUCCESS, before),
        (phantom.APP_SUCCESS, ""),
        (phantom.APP_SUCCESS, after),
        (phantom.APP_SUCCESS, after),  # 2 confirm attempts, both miss
    )
    client.make_request = seq
    ar = ActionResult()
    ret_val, data = client.add_to_static_group(ar, "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None
    assert "42" in ar.get_message()
    assert len(seq.calls) == 4  # GET, PUT, 2x confirm re-read (both miss)


def test_add_bad_device_type_is_clean_error_no_api_call():
    client = _client()
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    ar = ActionResult()
    ret_val, data = client.add_to_static_group(ar, "1", group_id="7", device_type="tablet")
    assert phantom.is_fail(ret_val)
    assert data is None
    assert "tablet" in ar.get_message()


def test_add_missing_group_is_clean_error_no_api_call():
    client = _client()
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    ar = ActionResult()
    ret_val, data = client.add_to_static_group(ar, "1", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None
    assert ar.get_message() == consts.JAMF_ERR_NO_GROUP


def test_add_propagates_put_failure():
    # GET ok (static group), but the PUT 4xxs -> fail loudly, no verify re-read needed.
    client = _client()
    seq = _SeqRequests((phantom.APP_SUCCESS, _computer_group()), (phantom.APP_ERROR, None))
    client.make_request = seq
    ret_val, data = client.add_to_static_group(ActionResult(), "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None
    assert len(seq.calls) == 2  # GET, PUT (failed) - no third call


def test_add_propagates_initial_get_failure():
    client = _client()
    client.make_request = _SeqRequests((phantom.APP_ERROR, None))
    ret_val, data = client.add_to_static_group(ActionResult(), "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None


# ----- helpers -----


def test_group_contains_member_handles_both_json_shapes():
    # wrapped: [{"computer": {"id": 1}}]   and   flat: [{"id": 1}]
    wrapped = {"computers": [{"computer": {"id": 1}}, {"computer": {"id": 42}}]}
    flat = {"mobile_devices": [{"id": 5}]}
    assert JamfClient._group_contains_member(wrapped, "computers", "computer", "42") is True
    assert JamfClient._group_contains_member(wrapped, "computers", "computer", "7") is False
    assert JamfClient._group_contains_member(flat, "mobile_devices", "mobile_device", "5") is True
    assert JamfClient._group_contains_member({}, "computers", "computer", "1") is False
    # str/int coercion both ways: a STRING member id matches a string device_id, and an int
    # device_id matches a string member id.
    assert JamfClient._group_contains_member({"computers": [{"computer": {"id": "42"}}]}, "computers", "computer", "42") is True
    assert JamfClient._group_contains_member({"computers": [{"id": "42"}]}, "computers", "computer", 42) is True


def test_build_addition_xml_escapes_metacharacters():
    body = JamfClient._build_group_addition_xml("computer_group", "computer_additions", "computer", "4&2")
    assert "<id>4&amp;2</id>" in body


# ----- handler: _handle_add_to_static_group -----


class _FakeClient:
    """Stand-in for JamfClient returning a canned (status, data)."""

    def __init__(self, result):
        self._result = result
        self.called_with = None

    def add_to_static_group(self, action_result, device_id, group_id=None, group_name=None, device_type=consts.DEFAULT_DEVICE_TYPE):
        self.called_with = (device_id, group_id, group_name, device_type)
        status, _ = self._result
        if phantom.is_fail(status):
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
    conn._handle_add_to_static_group(dict(param))
    return captured["ar"], conn._client


def test_handler_computer_happy_path():
    data = {"group_id": "7", "group_name": "Quarantine"}
    ar, client = _run_handler((phantom.APP_SUCCESS, data), {"device_id": "42", "device_type": "computer", "group_id": "7"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert client.called_with == ("42", "7", None, "computer")
    row = ar.get_data()[0]
    assert row == {"device_id": "42", "device_type": "computer", "group_id": "7", "group_name": "Quarantine", "action": "added"}
    assert ar.get_summary()["action"] == "added"
    assert "42" in ar.get_message() and "7" in ar.get_message()


def test_handler_mobile_by_name_happy_path():
    data = {"group_id": "3", "group_name": "Quarantine iPads"}
    ar, client = _run_handler((phantom.APP_SUCCESS, data), {"device_id": "5", "device_type": "mobile", "group_name": "Quarantine iPads"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert client.called_with == ("5", None, "Quarantine iPads", "mobile")
    row = ar.get_data()[0]
    assert row["group_name"] == "Quarantine iPads"
    assert row["group_id"] == "3"  # the client-resolved numeric id is surfaced, not the (null) input


def test_handler_rejects_blank_device_id():
    for param in ({"device_id": "  ", "group_id": "7"}, {"group_id": "7"}):
        ar, client = _run_handler((phantom.APP_SUCCESS, {}), param)
        assert phantom.is_fail(ar.get_status())
        assert client.called_with is None  # never reaches the client


def test_handler_rejects_missing_group():
    ar, client = _run_handler((phantom.APP_SUCCESS, {}), {"device_id": "42"})
    assert phantom.is_fail(ar.get_status())
    assert ar.get_message() == consts.JAMF_ERR_NO_GROUP
    assert client.called_with is None


def test_handler_propagates_client_failure():
    ar, _ = _run_handler((phantom.APP_ERROR, None), {"device_id": "42", "group_id": "999"})
    assert phantom.is_fail(ar.get_status())
    assert ar.get_data() == []


def test_add_verify_read_non_dict_body_fails_not_confirmed(monkeypatch):
    # If the confirming re-read returns a non-dict/empty body, the add is reported NOT
    # confirmed (fail-closed) - never a false "added", never a crash.
    monkeypatch.setattr(consts, "STATIC_GROUP_CONFIRM_ATTEMPTS", 1)  # one re-read, no retry
    client = _client()
    grp = _computer_group(member_ids=("42",))
    seq = _SeqRequests((phantom.APP_SUCCESS, grp), (phantom.APP_SUCCESS, ""), (phantom.APP_SUCCESS, ""))
    client.make_request = seq
    ar = ActionResult()
    ret_val, data = client.add_to_static_group(ar, "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None
    assert "42" in ar.get_message()  # device id named in the not-confirmed message


def test_add_put_errors_body_fails_with_specific_message():
    # A Classic 2xx PUT whose body wraps an <errors> element (site/permission/validation)
    # fails with the specific rejection message and skips the confirming re-read, instead of
    # degrading into the generic "not a member afterward" (mirrors the sibling Classic writes).
    client = _client()
    grp = _computer_group(member_ids=())  # group exists, static, no members
    seq = _SeqRequests(
        (phantom.APP_SUCCESS, grp),
        (phantom.APP_SUCCESS, "<errors><error><description>Site access denied</description></error></errors>"),
    )
    client.make_request = seq
    ar = ActionResult()
    ret_val, data = client.add_to_static_group(ar, "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None
    assert len(seq.calls) == 2  # rejected at the PUT - no confirming re-read
    assert "Site access denied" in ar.get_message()


def test_add_confirm_retries_on_read_lag(monkeypatch):
    # Read-after-write lag (clustered Jamf Cloud): the first confirm re-read misses the
    # just-added device, the retry catches it -> success, NOT a false ADD_NOT_CONFIRMED.
    monkeypatch.setattr(consts, "STATIC_GROUP_CONFIRM_BACKOFF_SECS", 0)
    client = _client()
    seq = _SeqRequests(
        (phantom.APP_SUCCESS, _computer_group(member_ids=())),  # (1) read: static, empty
        (phantom.APP_SUCCESS, ""),  # (2) PUT ack
        (phantom.APP_SUCCESS, _computer_group(member_ids=())),  # (3a) confirm - lag, misses
        (phantom.APP_SUCCESS, _computer_group(member_ids=("42",))),  # (3b) confirm - now present
    )
    client.make_request = seq
    ret_val, data = client.add_to_static_group(ActionResult(), "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    assert data == {"group_id": "7", "group_name": "Quarantine"}
    assert len(seq.calls) == 4  # GET, PUT, GET(miss), GET(hit)


def test_add_succeeds_with_non_empty_put_ack_body():
    # All other happy paths feed an empty PUT ack (""); prove a realistic non-empty XML ack
    # with no <errors> also succeeds (the guard passes, the re-read confirms membership).
    client = _client()
    grp = _computer_group(member_ids=("42",))
    ack = "<computer_group><id>7</id><name>Quarantine</name></computer_group>"
    seq = _SeqRequests((phantom.APP_SUCCESS, grp), (phantom.APP_SUCCESS, ack), (phantom.APP_SUCCESS, grp))
    client.make_request = seq
    ret_val, data = client.add_to_static_group(ActionResult(), "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    assert data == {"group_id": "7", "group_name": "Quarantine"}
