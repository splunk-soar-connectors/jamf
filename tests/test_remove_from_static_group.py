# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `remove from static group` action (issue #10, a 'generic' write).

The inverse of add to static group (#9): same verified Classic 3-step flow - read the
group (reject smart / not-found), DELETIVE PUT, then re-read to CONFIRM the device is
ABSENT before reporting success. A removal must never report a false "removed": the
Classic deletive PUT 201s even for a nonexistent device or a smart group (whose
membership is computed), and a removal targeting an already-absent device is a clean
no-op, so the verifying re-read (now checking absence) is the only real proof.

The Jamf API is mocked - these never hit a live tenant. Classic API by design (same
rationale as #9): the modern Pro computer endpoint replaces the full member set with no
Pro read to union against, so a Pro 'remove' would need a fragile read-modify-write;
Classic's <computer_deletions>/<mobile_device_deletions> body is targeted.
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


def _computer_group(is_smart=False, member_ids=()):
    return {
        "computer_group": {
            "id": 7,
            "name": "Quarantine",
            "is_smart": is_smart,
            "computers": [{"computer": {"id": int(i)}} for i in member_ids],
        }
    }


def _mobile_group(is_smart=False, member_ids=()):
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
    records (endpoint, method, kwargs). The remove flow calls GET, PUT, then GET again."""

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


def test_remove_computer_by_id_verified_flow():
    client = _client()
    before = _computer_group(member_ids=("42", "99"))  # 42 present before
    after = _computer_group(member_ids=("99",))  # 42 gone after
    seq = _SeqRequests((phantom.APP_SUCCESS, before), (phantom.APP_SUCCESS, ""), (phantom.APP_SUCCESS, after))
    client.make_request = seq
    ret_val, data = client.remove_from_static_group(ActionResult(), "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    # GET, PUT, GET - all against the same id endpoint
    assert [c["endpoint"] for c in seq.calls] == ["/proclassic/computergroups/id/7"] * 3
    assert [c["method"] for c in seq.calls] == ["get", "put", "get"]
    # deletive body (computer_deletions, NOT additions, NOT a full <computers> replace)
    assert seq.calls[1]["data"] == "<computer_group><computer_deletions><computer><id>42</id></computer></computer_deletions></computer_group>"
    assert seq.calls[1]["headers"]["Content-Type"] == "text/xml"
    assert seq.calls[1]["headers"]["Accept"] == "text/xml"  # the <errors> guard needs the raw XML string
    assert data == {"group_id": "7", "group_name": "Quarantine"}


def test_remove_mobile_by_id_verified_flow():
    client = _client()
    before = _mobile_group(member_ids=("5",))
    after = _mobile_group(member_ids=())
    seq = _SeqRequests((phantom.APP_SUCCESS, before), (phantom.APP_SUCCESS, ""), (phantom.APP_SUCCESS, after))
    client.make_request = seq
    ret_val, _data = client.remove_from_static_group(ActionResult(), "5", group_id="3", device_type=consts.DEVICE_TYPE_MOBILE)
    assert ret_val == phantom.APP_SUCCESS
    assert seq.calls[0]["endpoint"] == "/proclassic/mobiledevicegroups/id/3"
    assert (
        seq.calls[1]["data"]
        == "<mobile_device_group><mobile_device_deletions><mobile_device><id>5</id></mobile_device></mobile_device_deletions></mobile_device_group>"
    )


def test_remove_by_name_uses_name_endpoint_and_url_encodes():
    client = _client()
    before = _computer_group(member_ids=("42",))
    after = _computer_group(member_ids=())
    seq = _SeqRequests((phantom.APP_SUCCESS, before), (phantom.APP_SUCCESS, ""), (phantom.APP_SUCCESS, after))
    client.make_request = seq
    ret_val, _ = client.remove_from_static_group(ActionResult(), "42", group_name="Quarantine Macs", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    assert seq.calls[0]["endpoint"] == "/proclassic/computergroups/name/Quarantine%20Macs"


def test_remove_prefers_id_when_both_given():
    client = _client()
    seq = _SeqRequests(
        (phantom.APP_SUCCESS, _computer_group(member_ids=("42",))),
        (phantom.APP_SUCCESS, ""),
        (phantom.APP_SUCCESS, _computer_group(member_ids=())),
    )
    client.make_request = seq
    client.remove_from_static_group(ActionResult(), "42", group_id="7", group_name="Quarantine", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert seq.calls[0]["endpoint"] == "/proclassic/computergroups/id/7"  # id wins


def test_remove_device_type_case_insensitive_and_defaults():
    client = _client()
    # mixed-case 'Mobile' -> mobile endpoint
    seq = _SeqRequests(
        (phantom.APP_SUCCESS, _mobile_group(member_ids=("5",))), (phantom.APP_SUCCESS, ""), (phantom.APP_SUCCESS, _mobile_group(member_ids=()))
    )
    client.make_request = seq
    client.remove_from_static_group(ActionResult(), "5", group_id="3", device_type="Mobile")
    assert seq.calls[0]["endpoint"] == "/proclassic/mobiledevicegroups/id/3"
    # omitted device_type -> computer endpoint
    seq2 = _SeqRequests(
        (phantom.APP_SUCCESS, _computer_group(member_ids=("9",))),
        (phantom.APP_SUCCESS, ""),
        (phantom.APP_SUCCESS, _computer_group(member_ids=())),
    )
    client.make_request = seq2
    client.remove_from_static_group(ActionResult(), "9", group_id="7")
    assert seq2.calls[0]["endpoint"] == "/proclassic/computergroups/id/7"


def test_remove_idempotent_already_absent():
    # Device not in the group to begin with: the deletive PUT is a no-op, and the verify
    # re-read confirms absence -> reported as success (no false failure).
    client = _client()
    grp = _computer_group(member_ids=("99",))  # 42 absent before and after
    seq = _SeqRequests((phantom.APP_SUCCESS, grp), (phantom.APP_SUCCESS, ""), (phantom.APP_SUCCESS, grp))
    client.make_request = seq
    ret_val, _ = client.remove_from_static_group(ActionResult(), "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS


# ----- client: error / false-success-prevention paths -----


def test_remove_rejects_smart_group_before_writing():
    # A smart group's membership is computed; the deletive PUT would 201 but change
    # nothing. Must be rejected up front, with NO write.
    client = _client()
    seq = _SeqRequests((phantom.APP_SUCCESS, _computer_group(is_smart=True, member_ids=("42",))))
    client.make_request = seq
    ar = ActionResult()
    ret_val, data = client.remove_from_static_group(ar, "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None
    assert len(seq.calls) == 1 and seq.calls[0]["method"] == "get"  # no PUT
    assert "smart" in ar.get_message().lower()


def test_remove_smart_group_string_flag_is_rejected():
    # Classic JSON sometimes returns is_smart as the string "true" - must still reject.
    client = _client()
    grp = {"computer_group": {"id": 7, "name": "Smart", "is_smart": "true", "computers": [{"computer": {"id": 42}}]}}
    client.make_request = _SeqRequests((phantom.APP_SUCCESS, grp))
    ar = ActionResult()
    ret_val, _ = client.remove_from_static_group(ar, "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert "smart" in ar.get_message().lower()


def test_remove_group_not_found_fails_before_writing():
    # An unexpected/empty group body (bad id resolved to no group) fails, no write.
    client = _client()
    seq = _SeqRequests((phantom.APP_SUCCESS, {}))
    client.make_request = seq
    ar = ActionResult()
    ret_val, data = client.remove_from_static_group(ar, "42", group_id="999", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None
    assert len(seq.calls) == 1  # never PUT


def test_remove_false_success_blocked_when_device_still_member_after_put(monkeypatch):
    # THE CRITICAL CASE: the deletive PUT 201s but the verify re-read shows the device is
    # STILL a member -> must fail loudly, not report removed. Even after the read-lag
    # retries are exhausted (every re-read still shows it), it fails.
    monkeypatch.setattr(consts, "STATIC_GROUP_CONFIRM_ATTEMPTS", 2)
    monkeypatch.setattr(consts, "STATIC_GROUP_CONFIRM_BACKOFF_SECS", 0)
    client = _client()
    still = _computer_group(member_ids=("42",))  # still present on every re-read
    seq = _SeqRequests(
        (phantom.APP_SUCCESS, still),
        (phantom.APP_SUCCESS, ""),
        (phantom.APP_SUCCESS, still),
        (phantom.APP_SUCCESS, still),  # 2 confirm attempts, both still show it
    )
    client.make_request = seq
    ar = ActionResult()
    ret_val, data = client.remove_from_static_group(ar, "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None
    assert "42" in ar.get_message()
    assert len(seq.calls) == 4  # GET, PUT, 2x confirm re-read (both still show member)


def test_remove_bad_device_type_is_clean_error_no_api_call():
    client = _client()
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    ar = ActionResult()
    ret_val, data = client.remove_from_static_group(ar, "1", group_id="7", device_type="tablet")
    assert phantom.is_fail(ret_val)
    assert data is None
    assert "tablet" in ar.get_message()


def test_remove_missing_group_is_clean_error_no_api_call():
    client = _client()
    client.make_request = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call API"))
    ar = ActionResult()
    ret_val, data = client.remove_from_static_group(ar, "1", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None
    assert ar.get_message() == consts.JAMF_ERR_NO_GROUP


def test_remove_propagates_put_failure():
    # GET ok (static group), but the PUT 4xxs -> fail loudly, no verify re-read needed.
    client = _client()
    seq = _SeqRequests((phantom.APP_SUCCESS, _computer_group(member_ids=("42",))), (phantom.APP_ERROR, None))
    client.make_request = seq
    ret_val, data = client.remove_from_static_group(ActionResult(), "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None
    assert len(seq.calls) == 2  # GET, PUT (failed) - no third call


def test_remove_propagates_initial_get_failure():
    client = _client()
    client.make_request = _SeqRequests((phantom.APP_ERROR, None))
    ret_val, data = client.remove_from_static_group(ActionResult(), "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None


def test_remove_verify_read_empty_body_does_not_report_false_removed(monkeypatch):
    # THE INVERSION TRAP: the confirming re-read returns an empty/non-JSON body (make_request
    # passes those through as SUCCESS). Negating a presence-check would read "" as "device
    # gone" -> a FALSE "removed". Absence must be proven from a positively-read group, so an
    # unreadable re-read fails CLOSED (retry -> REMOVE_NOT_CONFIRMED), never a phantom success.
    monkeypatch.setattr(consts, "STATIC_GROUP_CONFIRM_ATTEMPTS", 2)
    monkeypatch.setattr(consts, "STATIC_GROUP_CONFIRM_BACKOFF_SECS", 0)
    client = _client()
    before = _computer_group(member_ids=("42",))
    # every confirm re-read is unreadable (empty string, then {} with no wrapper)
    seq = _SeqRequests((phantom.APP_SUCCESS, before), (phantom.APP_SUCCESS, ""), (phantom.APP_SUCCESS, ""), (phantom.APP_SUCCESS, {}))
    client.make_request = seq
    ar = ActionResult()
    ret_val, data = client.remove_from_static_group(ar, "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None
    assert "42" in ar.get_message()  # device id named in the not-confirmed message


def test_remove_bare_object_remaining_member_confirms_removal():
    # The COMMON end-state: removing A from {A,B} leaves {B}, which Classic serializes as a
    # bare object ("computers": {"computer": {...}}). That shape IS interpretable (wrap to a
    # 1-list, like #42) - the target is absent from it, so the removal is CONFIRMED, not a
    # false NOT_CONFIRMED. (Pre-fix this wrongly failed.)
    before = _computer_group(member_ids=("42", "99"))
    after = {
        "computer_group": {"id": 7, "name": "Quarantine", "is_smart": False, "computers": {"computer": {"id": 99}}}
    }  # B remains, bare object
    seq = _SeqRequests((phantom.APP_SUCCESS, before), (phantom.APP_SUCCESS, ""), (phantom.APP_SUCCESS, after))
    client = _client()
    client.make_request = seq
    ret_val, data = client.remove_from_static_group(ActionResult(), "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    assert data == {"group_id": "7", "group_name": "Quarantine"}


def test_remove_bare_object_target_still_present_not_confirmed(monkeypatch):
    # The dangerous direction with the bare-object shape: removal did NOT take, the group is
    # still just {42} as a bare object. Wrapping must let _group_contains_member SEE 42 ->
    # still present -> fail closed (NOT_CONFIRMED), never a false "removed".
    monkeypatch.setattr(consts, "STATIC_GROUP_CONFIRM_ATTEMPTS", 1)
    before = _computer_group(member_ids=("42",))
    still = {
        "computer_group": {"id": 7, "name": "Quarantine", "is_smart": False, "computers": {"computer": {"id": 42}}}
    }  # target still there, bare object
    seq = _SeqRequests((phantom.APP_SUCCESS, before), (phantom.APP_SUCCESS, ""), (phantom.APP_SUCCESS, still))
    client = _client()
    client.make_request = seq
    ar = ActionResult()
    ret_val, data = client.remove_from_static_group(ar, "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None


def test_remove_truly_uninterpretable_member_shape_not_confirmed(monkeypatch):
    # A members value that is neither list/dict/None (e.g. a bare string) is genuinely not
    # interpretable for an absence verdict -> must NOT report removed; retry -> NOT_CONFIRMED.
    monkeypatch.setattr(consts, "STATIC_GROUP_CONFIRM_ATTEMPTS", 1)
    before = _computer_group(member_ids=("42",))
    odd = {"computer_group": {"id": 7, "name": "Quarantine", "is_smart": False, "computers": "oops"}}
    seq = _SeqRequests((phantom.APP_SUCCESS, before), (phantom.APP_SUCCESS, ""), (phantom.APP_SUCCESS, odd))
    client = _client()
    client.make_request = seq
    ar = ActionResult()
    ret_val, data = client.remove_from_static_group(ar, "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None


def test_remove_mobile_empty_body_does_not_report_false_removed(monkeypatch):
    # Mobile fail-closed parity: an unreadable confirm re-read on the mobile branch must also
    # fail closed (NOT_CONFIRMED), never a false "removed" (the failure/guard tests are
    # otherwise computer-only).
    monkeypatch.setattr(consts, "STATIC_GROUP_CONFIRM_ATTEMPTS", 1)
    before = _mobile_group(member_ids=("5",))
    seq = _SeqRequests((phantom.APP_SUCCESS, before), (phantom.APP_SUCCESS, ""), (phantom.APP_SUCCESS, ""))
    client = _client()
    client.make_request = seq
    ar = ActionResult()
    ret_val, data = client.remove_from_static_group(ar, "5", group_id="3", device_type=consts.DEVICE_TYPE_MOBILE)
    assert phantom.is_fail(ret_val)
    assert data is None


def test_remove_confirm_reread_transport_failure_propagates(monkeypatch):
    # A transport failure on the confirming re-read is a real error, not lag: return
    # immediately, no further retries, no false "removed".
    monkeypatch.setattr(consts, "STATIC_GROUP_CONFIRM_ATTEMPTS", 3)
    client = _client()
    before = _computer_group(member_ids=("42",))
    seq = _SeqRequests((phantom.APP_SUCCESS, before), (phantom.APP_SUCCESS, ""), (phantom.APP_ERROR, None))
    client.make_request = seq
    ret_val, data = client.remove_from_static_group(ActionResult(), "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None
    assert len(seq.calls) == 3  # GET, PUT, one failed re-read - no further retries


def test_remove_put_errors_body_fails_with_specific_message():
    # A Classic 2xx PUT whose body wraps an <errors> element (site/permission/validation)
    # fails with the specific rejection message and skips the confirming re-read, instead of
    # degrading into the generic "still a member afterward" (mirrors #9 / sibling Classic writes).
    client = _client()
    grp = _computer_group(member_ids=("42",))
    seq = _SeqRequests(
        (phantom.APP_SUCCESS, grp),
        (phantom.APP_SUCCESS, "<errors><error><description>Site access denied</description></error></errors>"),
    )
    client.make_request = seq
    ar = ActionResult()
    ret_val, data = client.remove_from_static_group(ar, "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert phantom.is_fail(ret_val)
    assert data is None
    assert len(seq.calls) == 2  # rejected at the PUT - no confirming re-read
    assert "Site access denied" in ar.get_message()


def test_remove_confirm_retries_on_read_lag(monkeypatch):
    # Read-after-write lag (clustered Jamf Cloud): the first confirm re-read still shows the
    # just-removed device, the retry sees it gone -> success, NOT a false REMOVE_NOT_CONFIRMED.
    monkeypatch.setattr(consts, "STATIC_GROUP_CONFIRM_BACKOFF_SECS", 0)
    client = _client()
    seq = _SeqRequests(
        (phantom.APP_SUCCESS, _computer_group(member_ids=("42",))),  # (1) read: present
        (phantom.APP_SUCCESS, ""),  # (2) PUT ack
        (phantom.APP_SUCCESS, _computer_group(member_ids=("42",))),  # (3a) confirm - lag, still present
        (phantom.APP_SUCCESS, _computer_group(member_ids=())),  # (3b) confirm - now gone
    )
    client.make_request = seq
    ret_val, data = client.remove_from_static_group(ActionResult(), "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    assert data == {"group_id": "7", "group_name": "Quarantine"}
    assert len(seq.calls) == 4  # GET, PUT, GET(still present), GET(gone)


def test_remove_succeeds_with_non_empty_put_ack_body():
    # Prove a realistic non-empty XML ack with no <errors> also succeeds (the guard passes,
    # the re-read confirms absence).
    client = _client()
    before = _computer_group(member_ids=("42",))
    after = _computer_group(member_ids=())
    ack = "<computer_group><id>7</id><name>Quarantine</name></computer_group>"
    seq = _SeqRequests((phantom.APP_SUCCESS, before), (phantom.APP_SUCCESS, ack), (phantom.APP_SUCCESS, after))
    client.make_request = seq
    ret_val, data = client.remove_from_static_group(ActionResult(), "42", group_id="7", device_type=consts.DEVICE_TYPE_COMPUTER)
    assert ret_val == phantom.APP_SUCCESS
    assert data == {"group_id": "7", "group_name": "Quarantine"}


# ----- helpers -----


def test_build_deletion_xml_escapes_metacharacters():
    body = JamfClient._build_group_deletion_xml("computer_group", "computer_deletions", "computer", "4&2")
    assert "<id>4&amp;2</id>" in body
    assert "<computer_deletions>" in body and "</computer_deletions>" in body


# ----- handler: _handle_remove_from_static_group -----


class _FakeClient:
    """Stand-in for JamfClient returning a canned (status, data)."""

    def __init__(self, result):
        self._result = result
        self.called_with = None

    def remove_from_static_group(self, action_result, device_id, group_id=None, group_name=None, device_type=consts.DEFAULT_DEVICE_TYPE):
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
    conn._handle_remove_from_static_group(dict(param))
    return captured["ar"], conn._client


def test_handler_computer_happy_path():
    data = {"group_id": "7", "group_name": "Quarantine"}
    ar, client = _run_handler((phantom.APP_SUCCESS, data), {"device_id": "42", "device_type": "computer", "group_id": "7"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert client.called_with == ("42", "7", None, "computer")
    row = ar.get_data()[0]
    assert row == {"device_id": "42", "device_type": "computer", "group_id": "7", "group_name": "Quarantine", "action": "removed"}
    assert ar.get_summary()["action"] == "removed"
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
