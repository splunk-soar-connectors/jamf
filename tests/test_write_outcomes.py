# Copyright (c) 2026 Jamf Software, LLC

"""Failure wording for destructive POSTs (restart / shut down / wipe / enable lost mode, and the
MDM-engine commands: lock / clear passcode / disable lost mode / set recovery lock).

A timeout, a dropped connection or a gateway 502/503/504 doesn't say whether Jamf queued the
command, so the action must say the outcome is UNKNOWN (check management history before
retrying) - never "could not queue", which invites a retry that could send it twice. A 401
means it wasn't run; a real Jamf rejection gets the "common causes" hint; a 429 or 500 most
likely wasn't queued but that's unproven, so it also carries a caution - except where the docs
settle it: Jamf Pro's own 500 on a route whose spec says "unable to queue", and the gateway's
documented rate-limit 429. Runs the real make_request against a fake gateway - no Jamf API is
contacted."""

import json

import phantom.app as phantom
import pytest
from phantom.action_result import ActionResult

import jamf_client
import jamf_consts as consts
from jamf_client import JamfClient
from jamf_connector import JamfConnector


TENANT = "e77c1408-10c8-4007-b177-abc9157fbcaa"  # the example UUID from Jamf's spec, not a real tenant
CFG = {
    consts.JAMF_CONFIG_REGION: "eu",
    consts.JAMF_CONFIG_TENANT_ID: TENANT,
    consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
    consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
    consts.JAMF_CONFIG_TOKEN_HANDLING: consts.TOKEN_MODE_PER_ACTION,
}
UUID_C = "616e6479-6973-6173-7461-6c6c696f6e21"
COMPUTER = {"id": "2", "general": {"managementId": "MID-C"}, "hardware": {"serialNumber": "C02TEST1"}}
MOBILE = {"id": "1", "managementId": "MID-M", "serialNumber": "DMPTEST2"}


class _Resp:
    def __init__(self, status, body, headers=None):
        self.status_code, self._body, self.headers = status, body, headers or {}
        self.text = body if isinstance(body, str) else json.dumps(body)

    def json(self):
        if isinstance(self._body, str):
            raise ValueError("not json")
        return self._body


class _Gateway:
    """GETs (device lookups) succeed; the one POST gets `post_outcome` (a response or an exception)."""

    def __init__(self, monkeypatch, post_outcome):
        self.posts = 0
        self._post_outcome = post_outcome
        monkeypatch.setattr(jamf_client.requests, "post", lambda *a, **k: _Resp(200, {"access_token": "t", "expires_in": 900}), raising=False)
        monkeypatch.setattr(jamf_client.requests, "request", self._request, raising=False)

    def _request(self, method, url, **k):
        if method == "get":
            if "/devices/v1/devices" in url:
                return _Resp(200, {"totalCount": 1, "results": [{"id": UUID_C, "serialNumber": "C02TEST1"}]})
            if url.endswith("/detail"):  # clear passcode reads the escrowed unlock token
                return _Resp(200, {"id": "1", "ios": {"unlockToken": "TOKEN"}})
            return _Resp(200, MOBILE if "mobile-devices" in url else COMPUTER)
        self.posts += 1
        if isinstance(self._post_outcome, Exception):
            raise self._post_outcome
        return self._post_outcome


ACTIONS = {
    "restart": lambda c, ar: c.send_device_action(ar, "2", "computer", consts.DEVICE_ACTION_RESTART),
    "shut down": lambda c, ar: c.send_device_action(ar, "2", "computer", consts.DEVICE_ACTION_SHUT_DOWN),
    "erase": lambda c, ar: c.wipe_device(ar, "2", "computer"),
    "Enable Lost Mode": lambda c, ar: c.enable_lost_mode(ar, "1", message="Lost"),
    "lock": lambda c, ar: c.lock_device(ar, "2", "computer", pin="123456"),
    "clear passcode": lambda c, ar: c.clear_passcode(ar, "1"),
    "Disable Lost Mode": lambda c, ar: c.send_mdm_command(ar, "1", "mobile", consts.JAMF_COMMAND_DISABLE_LOST_MODE),
    "Recovery Lock": lambda c, ar: c.send_mdm_command(
        ar,
        "2",
        "computer",
        consts.JAMF_COMMAND_SET_RECOVERY_LOCK,
        command_data={"newPassword": "pw"},  # pragma: allowlist secret
    ),
}
# MDM-engine actions: label -> (commandType, the capability its rejection must name, per the
# gateway spec 2026-10-22). Pinned here, not read from the constant, so a wrong edit fails.
# Routes whose gateway spec documents 500 as "Failure, unable to queue command." (checked
# 2026-11-05): POST /v2/mdm/commands and both erase routes. Pinned here so a caller that drops
# or gains spec_500_not_queued fails a test. Restart / shut down (Device Actions) and Enable
# Lost Mode (Classic) document no 500, so they always keep the caution.
SPEC_500_NOT_QUEUED = {"erase", "lock", "clear passcode", "Disable Lost Mode", "Recovery Lock"}
NO_SPEC_500 = set(ACTIONS) - SPEC_500_NOT_QUEUED
JAMF_PRO_500 = {"httpStatus": 500, "errors": [{"code": "SERVER_ERROR", "description": "Failure, unable to queue command."}]}
GATEWAY_RATE_LIMIT = _Resp(429, {"error": "Rate Limit Exceeded"}, {"x-ratelimit-remaining": "0", "x-ratelimit-limit": "200"})
MDM_CAPABILITY = {
    "lock": ("DEVICE_LOCK", "destructive-device-actions:execute"),
    "clear passcode": ("CLEAR_PASSCODE", "device-actions:execute"),
    "Disable Lost Mode": ("DISABLE_LOST_MODE", "device-actions:execute"),
    "Recovery Lock": ("SET_RECOVERY_LOCK", "recovery-lock:execute"),
}


def _run(monkeypatch, label, outcome):
    gateway = _Gateway(monkeypatch, outcome)
    ar = ActionResult()
    result = ACTIONS[label](JamfClient(JamfConnector(), CFG), ar)
    assert result[0] == phantom.APP_ERROR and result[1] is None
    assert gateway.posts == 1  # sent exactly once, never retried
    return ar.get_message()


@pytest.mark.parametrize("label", list(ACTIONS))
@pytest.mark.parametrize(
    "outcome",
    [
        jamf_client.requests.exceptions.ReadTimeout("read timed out"),
        jamf_client.requests.exceptions.ConnectionError("connection reset"),
        _Resp(502, {"httpStatus": 502}),
        _Resp(503, {"httpStatus": 503}),
        _Resp(504, {"httpStatus": 504}),
    ],
)
def test_an_ambiguous_outcome_says_it_may_have_been_queued(monkeypatch, label, outcome):
    msg = _run(monkeypatch, label, outcome)
    assert msg.startswith(f"The {label} request for ")
    assert "MAY have been queued" in msg and "before retrying" in msg
    assert "Common causes" not in msg


@pytest.mark.parametrize("label", list(ACTIONS))
@pytest.mark.parametrize("outcome", [jamf_client.requests.exceptions.ConnectTimeout("connect timed out"), _Resp(403, {"httpStatus": 403})])
def test_a_request_that_never_ran_or_was_rejected_gets_the_cause_hint(monkeypatch, label, outcome):
    msg = _run(monkeypatch, label, outcome)
    assert "MAY have been queued" not in msg
    assert "Common causes" in msg


@pytest.mark.parametrize("label", list(ACTIONS))
@pytest.mark.parametrize(
    "outcome",
    [
        # A service's own 429 (ApiError TOO_MANY_REQUESTS) reached the backend.
        _Resp(429, {"httpStatus": 429, "errors": [{"code": "TOO_MANY_REQUESTS"}]}, {"x-ratelimit-remaining": "57"}),
        # Only half of the gateway's documented reply: not enough to drop the caution.
        _Resp(429, {"error": "Rate Limit Exceeded"}),
        _Resp(429, {"httpStatus": 429}, {"x-ratelimit-remaining": "0"}),
        _Resp(429, "Too Many Requests", {"x-ratelimit-remaining": "0"}),
    ],
)
def test_a_429_that_is_not_the_gateway_rate_limit_keeps_the_caution(monkeypatch, label, outcome):
    msg = _run(monkeypatch, label, outcome)
    assert "not" in msg and "re-run" in msg
    assert "Common causes" not in msg
    assert msg.endswith(consts.JAMF_WRITE_PROBABLY_NOT_QUEUED_NOTE)
    assert ".." not in msg


@pytest.mark.parametrize("label", list(ACTIONS))
def test_the_gateway_rate_limit_429_says_not_re_sent_without_the_caution(monkeypatch, label):
    # x-ratelimit-remaining 0 + {"error": "Rate Limit Exceeded"} is the gateway's documented
    # rate-limit reply, so the request didn't run: the "not re-sent, re-run it" message is enough.
    msg = _run(monkeypatch, label, GATEWAY_RATE_LIMIT)
    assert "not" in msg and "re-run" in msg
    assert consts.JAMF_WRITE_OUTCOME_UNKNOWN_MARKER not in msg


@pytest.mark.parametrize("label", sorted(SPEC_500_NOT_QUEUED))
def test_a_jamf_pro_500_on_a_documented_route_is_a_plain_rejection(monkeypatch, label):
    # The spec says this 500 means "Failure, unable to queue command.", so no caution: just the
    # reason and the likely causes.
    msg = _run(monkeypatch, label, _Resp(500, JAMF_PRO_500))
    assert "Common causes" in msg
    assert consts.JAMF_WRITE_OUTCOME_UNKNOWN_MARKER not in msg


@pytest.mark.parametrize("label", sorted(SPEC_500_NOT_QUEUED))
@pytest.mark.parametrize("body", ["Internal Server Error", {"message": "upstream error"}, {"httpStatus": 502}])
def test_a_500_that_is_not_jamf_pros_error_body_keeps_the_caution(monkeypatch, label, body):
    # The spec text describes Jamf Pro's answer. A 500 without Jamf Pro's ApiError body may have
    # come from the gateway itself, which the spec doesn't cover.
    msg = _run(monkeypatch, label, _Resp(500, body))
    assert "Common causes" in msg
    assert msg.endswith(consts.JAMF_WRITE_PROBABLY_NOT_QUEUED_NOTE)


@pytest.mark.parametrize("label", sorted(NO_SPEC_500))
def test_a_500_on_a_route_with_no_documented_500_keeps_the_caution(monkeypatch, label):
    # Device Actions (restart / shut down) and Classic (Enable Lost Mode) don't document a 500.
    msg = _run(monkeypatch, label, _Resp(500, JAMF_PRO_500))
    assert "Common causes" in msg
    assert msg.endswith(consts.JAMF_WRITE_PROBABLY_NOT_QUEUED_NOTE)
    assert consts.JAMF_WRITE_OUTCOME_UNKNOWN_MARKER in msg


def test_the_route_split_covers_every_action():
    assert SPEC_500_NOT_QUEUED <= set(ACTIONS)
    assert NO_SPEC_500 == {"restart", "shut down", "Enable Lost Mode"}


def test_shut_down_failures_name_shut_down_not_restart(monkeypatch):
    msg = _run(monkeypatch, "shut down", _Resp(403, {"httpStatus": 403}))
    assert msg.startswith("Could not shut down computer 2")


@pytest.mark.parametrize("label", list(MDM_CAPABILITY))
def test_an_mdm_command_rejection_names_the_capability_that_command_needs(monkeypatch, label):
    command, capability = MDM_CAPABILITY[label]
    msg = _run(monkeypatch, label, _Resp(403, {"httpStatus": 403}))
    assert msg.startswith(f"Could not queue the {command} command for ")
    assert f"lacks the {capability} capability" in msg


@pytest.mark.parametrize(
    ("command", "capability"),
    [
        ("DEVICE_INFORMATION", "device-actions:execute"),  # not in the map -> the default
        ("SET_AUTO_ADMIN_PASSWORD", "local-admin-passwords:execute"),
        ("DELETE_USER", "destructive-device-actions:execute"),
    ],
)
def test_other_command_types_name_their_capability(monkeypatch, command, capability):
    # The custom command (turned off today) sends any type: each rejection names its capability.
    _Gateway(monkeypatch, _Resp(403, {"httpStatus": 403}))
    ar = ActionResult()
    ret, uuids, _ = JamfClient(JamfConnector(), CFG).send_mdm_command(ar, "2", "computer", command)
    assert ret == phantom.APP_ERROR and uuids is None
    assert f"lacks the {capability} capability" in ar.get_message()


def test_capability_map_keys_are_real_command_types():
    # A typo'd key would silently fall back to the default and name the wrong capability.
    assert set(consts.JAMF_MDM_COMMAND_CAPABILITIES) <= set(consts.JAMF_MDM_COMMAND_TYPES)
    assert set(consts.JAMF_MDM_COMMAND_LABELS) <= set(consts.JAMF_MDM_COMMAND_TYPES)


def _lock_handler(monkeypatch, outcome):
    _Gateway(monkeypatch, outcome)
    conn = JamfConnector()
    conn.get_config = lambda: CFG
    results = []
    conn.add_action_result = lambda ar: (results.append(ar), ar)[1]
    assert conn.initialize() == phantom.APP_SUCCESS
    conn._handle_lock_device({"device_id": "2", "device_type": "computer", "pin": "482913"})
    return results[0].get_message()


def test_a_computer_lock_with_unknown_outcome_still_gives_the_pin(monkeypatch):
    msg = _lock_handler(monkeypatch, jamf_client.requests.exceptions.ReadTimeout("read timed out"))
    assert "MAY have been queued" in msg
    assert "the Mac unlocks with PIN 482913" in msg


def test_a_computer_lock_that_got_an_unexplained_500_still_gives_the_pin(monkeypatch):
    msg = _lock_handler(monkeypatch, _Resp(500, "Internal Server Error"))
    assert "the Mac unlocks with PIN 482913" in msg


def test_a_computer_lock_that_jamf_pro_could_not_queue_does_not_add_the_pin_note(monkeypatch):
    # Spec: this 500 means the lock wasn't queued, so the Mac isn't locked - no PIN to keep.
    msg = _lock_handler(monkeypatch, _Resp(500, JAMF_PRO_500))
    assert "Common causes" in msg and "unlocks with PIN" not in msg


def test_a_computer_lock_hit_by_the_gateway_rate_limit_does_not_add_the_pin_note(monkeypatch):
    msg = _lock_handler(monkeypatch, GATEWAY_RATE_LIMIT)
    assert "unlocks with PIN" not in msg


def test_a_rejected_computer_lock_does_not_add_the_pin_note(monkeypatch):
    msg = _lock_handler(monkeypatch, _Resp(403, {"httpStatus": 403}))
    assert "Common causes" in msg and "unlocks with PIN" not in msg
