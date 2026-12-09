# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the versioned User-Agent (#99 — adoption tracking).

Every outbound Jamf Pro request must carry the connector's versioned User-Agent so
Jamf's API-gateway "Add On version frequency" dashboard can count Splunk SOAR usage.
These tests pin that the header goes out on both request sites (the gateway token
request and the shared make_request data path), the
exact string format, and the optional per-action context. The Jamf API is mocked —
no live tenant.
"""

import json

import phantom.app as phantom
from phantom.action_result import ActionResult

import jamf_client
import jamf_consts as consts
from jamf_client import JamfClient


def _config(**overrides):
    cfg = {
        consts.JAMF_CONFIG_REGION: "eu",
        consts.JAMF_CONFIG_TENANT_ID: "e77c1408-10c8-4007-b177-abc9157fbcaa",
        consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
        consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
    }
    cfg.update(overrides)
    return cfg


def _client(connector=None, **cfg_overrides):
    return JamfClient(connector=connector if connector is not None else object(), config=_config(**cfg_overrides))


class _Resp:
    def __init__(self, status_code=200, body=None):
        self.status_code = status_code
        self._body = body
        self.text = "" if body is None else (body if isinstance(body, str) else json.dumps(body))

    def json(self):
        if isinstance(self._body, dict | list):
            return self._body
        raise ValueError("not json")


class _ConnWithAction:
    def __init__(self, action):
        self._action = action

    def get_action_identifier(self):
        return self._action


# ----- the User-Agent string itself -----
def test_user_agent_constant_format():
    # splunkbase_<product>/<version> — mirrors the Jamf Pro Splunk add-on convention.
    assert consts.JAMF_USER_AGENT == "splunkbase_soar-jamf-connector/" + consts.JAMF_APP_VERSION
    assert consts.JAMF_USER_AGENT.startswith("splunkbase_")


def test_user_agent_base_when_connector_has_no_action():
    # connector=object() (as many client tests use) must not raise — base UA, no suffix.
    assert _client()._user_agent() == consts.JAMF_USER_AGENT


def test_user_agent_appends_action_context():
    client = _client(connector=_ConnWithAction("lock_device"))
    assert client._user_agent() == f"{consts.JAMF_USER_AGENT} soar/lock_device"


def test_user_agent_no_suffix_when_action_blank():
    client = _client(connector=_ConnWithAction(""))
    assert client._user_agent() == consts.JAMF_USER_AGENT


# ----- the data path (make_request -> _send) -----
def test_make_request_sends_versioned_user_agent():
    client = _client()
    client.get_token = lambda ar, force=False: (phantom.APP_SUCCESS, "tok")
    captured = {}

    def fake_send(method, url, headers, kwargs, ar):
        captured["headers"] = headers
        return _Resp(200, {"ok": True})

    client._send = fake_send
    status, _body = client.make_request("/pro/v1/jamf-pro-version", ActionResult({}))
    assert status == phantom.APP_SUCCESS
    assert captured["headers"]["User-Agent"] == consts.JAMF_USER_AGENT


def test_make_request_does_not_override_explicit_user_agent():
    # setdefault semantics: a caller that sets its own UA wins.
    client = _client()
    client.get_token = lambda ar, force=False: (phantom.APP_SUCCESS, "tok")
    captured = {}

    def fake_send(method, url, headers, kwargs, ar):
        captured["headers"] = headers
        return _Resp(200, {"ok": True})

    client._send = fake_send
    client.make_request("/pro/v1/jamf-pro-version", ActionResult({}), headers={"User-Agent": "custom/9"})
    assert captured["headers"]["User-Agent"] == "custom/9"


# ----- the token request sites -----
def test_token_request_sends_user_agent(monkeypatch):
    client = _client()
    captured = {}

    def fake_post(*a, **k):
        captured["headers"] = k.get("headers")
        return _Resp(200, {"access_token": "t", "expires_in": 900})

    monkeypatch.setattr(jamf_client.requests, "post", fake_post, raising=False)
    status = client._fetch_token(ActionResult({}))
    assert status == phantom.APP_SUCCESS
    assert captured["headers"]["User-Agent"] == consts.JAMF_USER_AGENT


def test_make_request_sends_action_suffix_on_the_wire():
    # The headline behavior on its main traffic path: every real action goes through
    # make_request, so the ` soar/<action>` suffix must actually land on the wire there
    # (not just in isolation on _user_agent()).
    client = _client(connector=_ConnWithAction("lock_device"))
    client.get_token = lambda ar, force=False: (phantom.APP_SUCCESS, "tok")
    captured = {}

    def fake_send(method, url, headers, kwargs, ar):
        captured["headers"] = headers
        return _Resp(200, {"ok": True})

    client._send = fake_send
    client.make_request("/pro/v1/jamf-pro-version", ActionResult({}))
    assert captured["headers"]["User-Agent"] == f"{consts.JAMF_USER_AGENT} soar/lock_device"
    assert captured["headers"]["User-Agent"].endswith(" soar/lock_device")


def test_user_agent_no_suffix_when_action_none():
    # get_action_identifier() can return None (not just ""); both must mean "no suffix"
    # so a future refactor can't emit a literal "soar/None".
    client = _client(connector=_ConnWithAction(None))
    assert client._user_agent() == consts.JAMF_USER_AGENT


def test_make_request_adds_user_agent_alongside_caller_headers():
    # The Classic XML actions (e.g. update extension attribute) pass their own headers
    # dict WITHOUT a User-Agent. The UA must be added without clobbering Content-Type/Accept.
    client = _client()
    client.get_token = lambda ar, force=False: (phantom.APP_SUCCESS, "tok")
    captured = {}

    def fake_send(method, url, headers, kwargs, ar):
        captured["headers"] = headers
        return _Resp(200, {"ok": True})

    client._send = fake_send
    client.make_request(
        "/proclassic/mobiledevices/id/1",
        ActionResult({}),
        headers={"Content-Type": "text/xml", "Accept": "text/xml"},
    )
    assert captured["headers"]["User-Agent"] == consts.JAMF_USER_AGENT
    assert captured["headers"]["Content-Type"] == "text/xml"
    assert captured["headers"]["Accept"] == "text/xml"
    # ...and the gateway tenant header is still added on this Classic XML call site.
    assert captured["headers"][consts.JAMF_TENANT_HEADER] == "e77c1408-10c8-4007-b177-abc9157fbcaa"
