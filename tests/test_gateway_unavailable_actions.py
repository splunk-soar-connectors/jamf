# Copyright (c) 2026 Jamf Software, LLC

"""Actions turned off in this version (JAMF_GATEWAY_UNAVAILABLE_ACTIONS) are rejected in
handle_action() with a clear error, before any token or API request; the four MDM-engine
actions the gateway now serves reach their handlers. No Jamf API is contacted - every
network call fails the test."""

import json
import pathlib

import phantom.app as phantom
import pytest

import jamf_client
import jamf_consts as consts
from jamf_connector import JamfConnector


ROOT = pathlib.Path(__file__).resolve().parent.parent
TENANT = "e77c1408-10c8-4007-b177-abc9157fbcaa"  # the example UUID from Jamf's spec, not a real tenant
TURNED_OFF = ["send_custom_mdm_command"]
# Gated until the gateway served POST /pro/v2/mdm/commands (live-probed 2026-10-22).
RE_ENABLED = ["lock_device", "clear_passcode", "disable_lost_mode", "set_recovery_lock"]


def _no_network(*a, **k):
    raise AssertionError("a gated action must not contact Jamf")


def _connector(monkeypatch, action_id):
    monkeypatch.setattr(jamf_client.requests, "post", _no_network, raising=False)
    monkeypatch.setattr(jamf_client.requests, "request", _no_network, raising=False)
    conn = JamfConnector()
    conn.get_config = lambda: {
        consts.JAMF_CONFIG_REGION: "eu",
        consts.JAMF_CONFIG_TENANT_ID: TENANT,
        consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
        consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
    }
    conn.get_action_identifier = lambda: action_id
    results = []
    conn.add_action_result = lambda ar: (results.append(ar), ar)[1]
    assert conn.initialize() == phantom.APP_SUCCESS
    return conn, results


def test_gated_set_is_exactly_the_turned_off_actions():
    assert consts.JAMF_GATEWAY_UNAVAILABLE_ACTIONS == frozenset(TURNED_OFF)


def test_every_gated_action_exists_in_the_manifest():
    # A typo'd identifier would silently gate nothing - pin the set to real actions.
    manifest_ids = {a["identifier"] for a in json.loads((ROOT / "jamf.json").read_text())["actions"]}
    assert consts.JAMF_GATEWAY_UNAVAILABLE_ACTIONS <= manifest_ids


@pytest.mark.parametrize("action_id", TURNED_OFF)
def test_gated_action_fails_with_clear_error_and_sends_nothing(monkeypatch, action_id):
    conn, results = _connector(monkeypatch, action_id)
    param = {"device_id": "2", "device_type": "computer"}
    ret = conn.handle_action(param)
    assert ret == phantom.APP_ERROR
    assert len(results) == 1
    assert results[0].get_status() == phantom.APP_ERROR
    message = results[0].get_message()
    assert f"'{action_id.replace('_', ' ')}' is turned off in this version of the app" in message
    assert "No request was sent" in message
    assert results[0].get_param() == param  # the run record still shows what was asked


@pytest.mark.parametrize("action_id", TURNED_OFF)
def test_gated_action_still_redacts_secrets_in_the_run_record(monkeypatch, action_id):
    # The gate rejects send_custom_mdm_command before its handler (and its handler's own
    # _redact_custom_command_param) ever runs - the early exit must redact command_data itself,
    # or a password/pin an operator puts there would be persisted in cleartext.
    conn, results = _connector(monkeypatch, action_id)
    param = {"device_id": "2", "command_type": "SET_RECOVERY_LOCK", "command_data": '{"newPassword": "pw-123"}'}  # pragma: allowlist secret
    conn.handle_action(param)
    stored = results[0].get_param()
    assert "pw-123" not in json.dumps(stored)
    assert stored["command_data"] == json.dumps({"newPassword": consts.REDACTED})
    assert stored["device_id"] == "2"  # non-secret fields are untouched


def test_ungated_action_still_dispatches_to_its_handler(monkeypatch):
    conn, _ = _connector(monkeypatch, "send_blank_push")
    called = []
    conn._handle_send_blank_push = lambda param: called.append(param) or phantom.APP_SUCCESS
    assert conn.handle_action({"device_id": "2"}) == phantom.APP_SUCCESS
    assert called == [{"device_id": "2"}]


@pytest.mark.parametrize("action_id", RE_ENABLED)
def test_re_enabled_action_dispatches_to_its_handler(monkeypatch, action_id):
    conn, _ = _connector(monkeypatch, action_id)
    called = []
    setattr(conn, f"_handle_{action_id}", lambda param: called.append(param) or phantom.APP_SUCCESS)
    assert conn.handle_action({"device_id": "2"}) == phantom.APP_SUCCESS
    assert called == [{"device_id": "2"}]


# ----- re-enabled actions, end to end: handle_action() -> real make_request -> one POST -----

COMMAND_UUID = "616e6479-6973-6173-7461-6c6c696f6e21"
E2E = {
    # action -> (params, commandType, clientType, extra commandData that must be sent)
    "lock_device": ({"device_id": "2", "device_type": "computer", "pin": "482913"}, "DEVICE_LOCK", "COMPUTER", {"pin": "482913"}),
    "clear_passcode": ({"device_id": "1", "device_type": "mobile"}, "CLEAR_PASSCODE", "MOBILE_DEVICE", {"unlockToken": "TOKEN"}),
    "disable_lost_mode": ({"device_id": "1", "device_type": "mobile"}, "DISABLE_LOST_MODE", "MOBILE_DEVICE", {}),
    "set_recovery_lock": (
        {"device_id": "2", "device_type": "computer", "operation": "set", "password": "pw-123"},  # pragma: allowlist secret
        "SET_RECOVERY_LOCK",
        "COMPUTER",
        {"newPassword": "pw-123"},  # pragma: allowlist secret
    ),
}


class _Resp:
    def __init__(self, status, body):
        self.status_code, self._body, self.headers = status, body, {}
        self.text = json.dumps(body)

    def json(self):
        return self._body


@pytest.mark.parametrize("action_id", RE_ENABLED)
def test_re_enabled_action_posts_its_command_through_the_gateway(monkeypatch, action_id):
    assert set(E2E) == set(RE_ENABLED)
    params, command_type, client_type, extra = E2E[action_id]
    posts = []

    def request(method, url, **k):
        if method == "get":  # the managementId lookup
            if url.endswith("/detail"):  # clear passcode reads the escrowed unlock token
                return _Resp(200, {"id": "1", "ios": {"unlockToken": "TOKEN"}})
            if "mobile-devices" in url:
                return _Resp(200, {"id": "1", "managementId": "MID-M"})
            return _Resp(200, {"id": "2", "general": {"managementId": "MID-C"}})
        posts.append((url, k))
        return _Resp(201, [{"id": COMMAND_UUID, "href": f"/v2/mdm/commands?filter=uuid=={COMMAND_UUID}"}])

    monkeypatch.setattr(jamf_client.requests, "post", lambda *a, **k: _Resp(200, {"access_token": "t", "expires_in": 900}), raising=False)
    monkeypatch.setattr(jamf_client.requests, "request", request, raising=False)
    conn = JamfConnector()
    conn.get_config = lambda: {
        consts.JAMF_CONFIG_REGION: "eu",
        consts.JAMF_CONFIG_TENANT_ID: TENANT,
        consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
        consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
    }
    conn.get_action_identifier = lambda: action_id
    results = []
    conn.add_action_result = lambda ar: (results.append(ar), ar)[1]
    assert conn.initialize() == phantom.APP_SUCCESS

    assert conn.handle_action(dict(params)) == phantom.APP_SUCCESS, results[-1].get_message()
    assert len(posts) == 1
    url, kwargs = posts[0]
    assert url == "https://eu.api.jamfcloud.com" + consts.JAMF_MDM_COMMANDS_ENDPOINT
    assert kwargs["headers"][consts.JAMF_TENANT_HEADER] == TENANT
    body = kwargs["json"]
    assert body["commandData"] == {"commandType": command_type, **extra}
    assert body["clientData"] == [{"managementId": "MID-M" if client_type == "MOBILE_DEVICE" else "MID-C", "clientType": client_type}]
    assert COMMAND_UUID in results[-1].get_message()


def test_manifest_wording_matches_the_gate():
    # A turned-off action must say so in its description; no working action may.
    for action in json.loads((ROOT / "jamf.json").read_text())["actions"]:
        verbose = action["verbose"]
        if action["identifier"] in consts.JAMF_GATEWAY_UNAVAILABLE_ACTIONS:
            assert verbose.startswith("TURNED OFF in this version"), action["identifier"]
        else:
            assert "TURNED OFF" not in verbose and "NOT AVAILABLE" not in verbose, action["identifier"]


@pytest.mark.parametrize("action_id", RE_ENABLED)
def test_re_enabled_action_description_names_its_capability(action_id):
    command_type = E2E[action_id][1]
    capability = consts.JAMF_MDM_COMMAND_CAPABILITIES.get(command_type, consts.JAMF_MDM_COMMAND_DEFAULT_CAPABILITY)
    action = next(a for a in json.loads((ROOT / "jamf.json").read_text())["actions"] if a["identifier"] == action_id)
    assert f"requires the {capability} and devices:read capabilities" in action["verbose"]
