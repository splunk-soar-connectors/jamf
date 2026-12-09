# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `get filevault recovery key` action (#37).

macOS-only investigate read: a single GET to the dedicated FileVault endpoint
(JAMF_FILEVAULT_ENDPOINT), gated by the elevated "View Disk Encryption Recovery Key"
privilege. The returned personal recovery key is SENSITIVE - these tests pin that it
lands in the result data but NEVER in the status message or summary. Uses the
phantom/requests stubs from conftest.py - never touches a live tenant.
"""

import json
import os
from pathlib import Path

import phantom.app as phantom

import jamf_consts as consts
from jamf_client import JamfClient
from jamf_connector import JamfConnector


MANIFEST = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "jamf.json")


def _manifest_data_leaves(identifier):
    actions = json.loads(Path(MANIFEST).read_text())["actions"]
    action = next(a for a in actions if a["identifier"] == identifier)
    prefix = "action_result.data.*."
    return {o["data_path"][len(prefix) :] for o in action["output"] if o["data_path"].startswith(prefix)}


FILEVAULT = consts.JAMF_FILEVAULT_ENDPOINT.format(id="1")
KEY = "AAAA-9999-AAAA-9999-AAAA-9999"  # obviously-fake placeholder, not a real recovery key
FV_REC = {
    "computerId": 1,
    "name": "Boalime",
    "personalRecoveryKey": KEY,
    "bootPartitionEncryptionDetails": {
        "partitionName": "main",
        "partitionFileVault2State": "ENCRYPTED",
        "partitionFileVault2Percent": 100,
    },
    "individualRecoveryKeyValidityStatus": "VALID",
    "institutionalRecoveryKeyPresent": False,
    "diskEncryptionConfigurationName": "Test configuration",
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
            capture[endpoint] = {"method": method, "params": kwargs.get("params")}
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


def test_get_filevault_happy_path():
    conn = _connector({FILEVAULT: (phantom.APP_SUCCESS, FV_REC)})
    ret = conn._handle_get_filevault_recovery_key({"device_id": "1"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    rows = ar.get_data()
    assert len(rows) == 1
    assert rows[0] == {
        "computer_id": "1",  # str-coerced from int
        "name": "Boalime",
        "recovery_key": KEY,
        "key_validity": "VALID",
        "encryption_state": "ENCRYPTED",  # lifted from bootPartitionEncryptionDetails
        "encryption_percent": 100,
        "institutional_key_present": False,
        "disk_encryption_config": "Test configuration",
    }
    assert ar.get_summary() == {"total": 1, "key_present": True}


def test_get_filevault_key_never_leaks_into_message_or_summary():
    # The key is sensitive: it must appear ONLY in data, never in the message/summary.
    conn = _connector({FILEVAULT: (phantom.APP_SUCCESS, FV_REC)})
    conn._handle_get_filevault_recovery_key({"device_id": "1"})
    ar = conn._captured["ar"]
    assert KEY not in ar.get_message()
    assert KEY not in json.dumps(ar.get_summary())
    assert ar.get_message() == consts.JAMF_SUCC_GET_FILEVAULT.format(id="1")
    assert ar.get_data()[0]["recovery_key"] == KEY  # but IS present in data


def test_get_filevault_key_never_leaks_into_progress():
    # The key must also stay out of save_progress (the docstring/verbose promise it). Today
    # save_progress fires before the client call so it structurally can't carry the key -
    # this pins it so a future "retrieved key for {name}"-style refactor can't leak silently.
    progress = []
    conn = _connector({FILEVAULT: (phantom.APP_SUCCESS, FV_REC)})
    conn.save_progress = lambda msg, *a, **k: progress.append(msg)
    conn._handle_get_filevault_recovery_key({"device_id": "1"})
    assert progress and all(KEY not in m for m in progress)  # called, and key never in it


def test_get_filevault_key_never_leaks_into_parameter_echo():
    # action_result echoes the input params (ActionResult(dict(param))). The key is never an
    # input (only device_id), so it must not surface there either - pins the "data only"
    # guarantee on the last result surface (parameter), alongside message/summary/progress.
    conn = _connector({FILEVAULT: (phantom.APP_SUCCESS, FV_REC)})
    conn._handle_get_filevault_recovery_key({"device_id": "1"})
    assert KEY not in json.dumps(conn._captured["ar"].get_param())


def test_get_filevault_key_never_leaks_into_debug_log():
    # The docstring/verbose promise the key stays out of logs; pin that the handler never
    # debug_prints the record (symmetric to the save_progress guard - guards a future
    # debug_print(record) added during troubleshooting).
    logged = []
    conn = _connector({FILEVAULT: (phantom.APP_SUCCESS, FV_REC)})
    conn.debug_print = lambda *a, **k: logged.append(" ".join(str(x) for x in a))
    conn._handle_get_filevault_recovery_key({"device_id": "1"})
    assert all(KEY not in m for m in logged)


def test_get_filevault_key_in_unexpected_field_does_not_leak():
    # Defense-in-depth (per #92 review): even a 200 body that carries the key in an
    # UNEXPECTED field must not leak it. The normalizer pulls only known fields, so the key
    # lands nowhere - not the row, message, or summary. Pins the central guarantee on a body
    # that actually carries the key, not just one that omits it.
    conn = _connector({FILEVAULT: (phantom.APP_SUCCESS, {"unexpected": KEY})})
    ret = conn._handle_get_filevault_recovery_key({"device_id": "1"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    assert ar.get_data()[0]["recovery_key"] is None
    assert KEY not in json.dumps(ar.get_data())  # normalizer dropped the unexpected field
    assert KEY not in ar.get_message()
    assert KEY not in json.dumps(ar.get_summary())


def test_get_filevault_hits_only_the_filevault_endpoint_via_get():
    # Pins the privilege-isolation rationale: exactly ONE call, to the dedicated FileVault
    # endpoint, via GET - never the "Read Computers"-gated inventory-detail path, and no
    # get_device pre-check (contrast #34). A reroute through computers-inventory-detail would
    # defeat the whole "View Disk Encryption Recovery Key only" design and this would catch it.
    capture = {}
    conn = _connector({FILEVAULT: (phantom.APP_SUCCESS, FV_REC)}, capture=capture)
    conn._handle_get_filevault_recovery_key({"device_id": "1"})
    assert list(capture.keys()) == [FILEVAULT]
    assert capture[FILEVAULT]["method"] == "get"


def test_get_filevault_no_key_escrowed_is_clean_success():
    # FileVault off / no escrowed personal key: 200 without personalRecoveryKey ->
    # success with recovery_key=None, key_present=False, a distinct message (NOT an error).
    rec = {
        "computerId": "1",
        "name": "Mac",
        "individualRecoveryKeyValidityStatus": "NOT_APPLICABLE",
        "bootPartitionEncryptionDetails": {"partitionFileVault2State": "UNENCRYPTED", "partitionFileVault2Percent": 0},
        "institutionalRecoveryKeyPresent": False,
    }
    conn = _connector({FILEVAULT: (phantom.APP_SUCCESS, rec)})
    ret = conn._handle_get_filevault_recovery_key({"device_id": "1"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    row = ar.get_data()[0]
    assert row["recovery_key"] is None
    # Falsy-but-real boot fields must survive (UNENCRYPTED / 0 are meaningful, not "missing").
    assert row["encryption_state"] == "UNENCRYPTED" and row["encryption_percent"] == 0
    assert ar.get_summary()["key_present"] is False
    assert ar.get_message() == consts.JAMF_SUCC_GET_FILEVAULT_NO_KEY.format(id="1")


def test_get_filevault_non_dict_body_is_device_not_found():
    # A non-dict 2xx body (empty/None or a non-JSON string) must fail loudly, never look
    # like "no key escrowed" on a recovery operation.
    for body in (None, "<html>gateway</html>", []):
        conn = _connector({FILEVAULT: (phantom.APP_SUCCESS, body)})
        ret = conn._handle_get_filevault_recovery_key({"device_id": "1"})
        ar = conn._captured["ar"]
        assert phantom.is_fail(ret)
        assert ar.get_message() == consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type="computer", id="1")
        assert ar.get_data() == []  # no row written on failure
        assert not ar.get_summary()  # and no summary (parity with sibling failure paths)


def test_get_filevault_missing_device_id():
    conn = _connector({})
    ret = conn._handle_get_filevault_recovery_key({"device_id": "  "})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_DEVICE_ID


def test_get_filevault_api_error_surfaced_no_data():
    # A 403 (role lacks View Disk Encryption Recovery Key) or 404 is surfaced; no data row.
    conn = _connector(
        {FILEVAULT: (phantom.APP_ERROR, None)},
        errors={FILEVAULT: "Jamf Pro API error: HTTP 403 - Forbidden"},
    )
    ret = conn._handle_get_filevault_recovery_key({"device_id": "1"})
    ar = conn._captured["ar"]
    assert phantom.is_fail(ret)
    assert "403" in ar.get_message()
    assert ar.get_data() == [] and not ar.get_summary()


def test_get_filevault_normalizer_tolerates_missing_boot_details():
    # A record without bootPartitionEncryptionDetails (or a non-dict one) must not crash;
    # encryption_state/percent come back None.
    rec = {"computerId": "5", "personalRecoveryKey": "AAAA-BBBB", "bootPartitionEncryptionDetails": None}
    out = JamfClient._normalize_filevault(rec)
    assert out["encryption_state"] is None and out["encryption_percent"] is None
    assert out["recovery_key"] == "AAAA-BBBB" and out["computer_id"] == "5"


def test_normalize_filevault_empty_dict_is_all_none():
    # Defensive `raw = raw or {}` branch: an empty record normalizes to all-None, never raises.
    out = JamfClient._normalize_filevault({})
    assert out == {k: None for k in out}


def test_manifest_recovery_key_example_is_the_documented_placeholder():
    # Guard the one secret-bearing field: its shipped example_values must stay the known FAKE
    # placeholder (Jamf's own spec example), never a real escrowed key pasted in during a
    # future live-verification edit.
    action = next(a for a in json.loads(Path(MANIFEST).read_text())["actions"] if a["identifier"] == "get_filevault_recovery_key")
    out = next(o for o in action["output"] if o["data_path"] == "action_result.data.*.recovery_key")
    assert out["example_values"] == ["9999-9999-9999-9999-9999-9999"]


def test_manifest_get_filevault_matches_emitted_row():
    conn = _connector({FILEVAULT: (phantom.APP_SUCCESS, FV_REC)})
    conn._handle_get_filevault_recovery_key({"device_id": "1"})
    row = conn._captured["ar"].get_data()[0]
    assert set(row.keys()) == _manifest_data_leaves("get_filevault_recovery_key")
