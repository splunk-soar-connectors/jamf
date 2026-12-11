# Copyright (c) 2026 Jamf Software, LLC

import json
import re
import time

import phantom.app as phantom
import pytest
from phantom.action_result import ActionResult
from phantom.base_connector import BaseConnector

import jamf_client
import jamf_consts as consts
from jamf_client import JamfClient


TENANT = "e77c1408-10c8-4007-b177-abc9157fbcaa"


def _cfg(region="eu", tenant_id=TENANT, **overrides):
    cfg = {
        consts.JAMF_CONFIG_REGION: region,
        consts.JAMF_CONFIG_TENANT_ID: tenant_id,
        consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
        consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
    }
    cfg.update(overrides)
    return cfg


class _Resp:
    def __init__(self, status_code=200, body=None, headers=None):
        self.status_code = status_code
        self._body = body
        self.headers = headers or {}
        self.text = "" if body is None else (body if isinstance(body, str) else json.dumps(body))

    def json(self):
        if isinstance(self._body, dict | list):
            return self._body
        raise ValueError("not json")


# ----- region / tenant: gateway host + validation -----


@pytest.mark.parametrize("region", ["us", "eu", "apac"])
def test_region_selects_gateway_host(region):
    c = JamfClient(BaseConnector(), _cfg(region=region))
    assert c._base_url == f"https://{region}.api.jamfcloud.com"


def test_region_is_normalized():
    c = JamfClient(BaseConnector(), _cfg(region="  EU "))
    assert c._base_url == "https://eu.api.jamfcloud.com"


@pytest.mark.parametrize("region", ["", None, "uk", "https://eu.api.jamfcloud.com"])
def test_unknown_region_is_rejected(region):
    with pytest.raises(ValueError, match="Region must be one of"):
        JamfClient(BaseConnector(), _cfg(region=region))


def test_tenant_id_is_normalized():
    c = JamfClient(BaseConnector(), _cfg(tenant_id=f"  {TENANT.upper()} "))
    assert c._tenant_id == TENANT


@pytest.mark.parametrize("tenant_id", ["", None, "not-a-uuid", TENANT[:-1], TENANT + "0"])
def test_malformed_tenant_id_is_rejected(tenant_id):
    with pytest.raises(ValueError, match="Tenant ID must be a UUID"):
        JamfClient(BaseConnector(), _cfg(tenant_id=tenant_id))


# ----- token request -----


def test_token_request_uses_gateway_endpoint_and_form_body(monkeypatch):
    captured = {}

    def fake_post(url, **k):
        captured.update(url=url, **k)
        return _Resp(200, {"access_token": "t", "expires_in": 900})

    monkeypatch.setattr(jamf_client.requests, "post", fake_post, raising=False)
    client = JamfClient(BaseConnector(), _cfg())
    assert client._fetch_token(ActionResult({})) == phantom.APP_SUCCESS
    assert captured["url"] == "https://eu.api.jamfcloud.com/auth/token"
    assert captured["data"] == {"grant_type": "client_credentials", "client_id": "id", "client_secret": "secret"}  # pragma: allowlist secret
    assert "scope" not in captured["data"]  # an empty scope= is rejected with 400 invalid_scope
    assert client._token == "t"
    assert time.time() + 800 < client._token_expiry <= time.time() + 900


def test_token_failure_names_the_region(monkeypatch):
    monkeypatch.setattr(jamf_client.requests, "post", lambda *a, **k: _Resp(401, {"error": "unauthorized_client"}), raising=False)
    ar = ActionResult({})
    assert JamfClient(BaseConnector(), _cfg())._fetch_token(ar) == phantom.APP_ERROR
    assert "HTTP 401" in ar.get_message()
    assert "'eu' region" in ar.get_message()


def test_cleanup_drops_per_action_token_without_network(monkeypatch):
    # The gateway has no invalidate endpoint: cleanup must not call out.
    def no_network(*a, **k):
        raise AssertionError("cleanup must not make a request")

    monkeypatch.setattr(jamf_client.requests, "post", no_network, raising=False)
    monkeypatch.setattr(jamf_client.requests, "request", no_network, raising=False)
    client = JamfClient(BaseConnector(), _cfg(**{consts.JAMF_CONFIG_TOKEN_HANDLING: consts.TOKEN_MODE_PER_ACTION}))
    client._token = "tok"
    client.cleanup()
    assert client._token is None


# ----- make_request: tenant header, 429, gateway hints -----


def _client_with_sends(responses, sleeps=None, monkeypatch=None):
    client = JamfClient(BaseConnector(), _cfg())
    client.get_token = lambda ar, force=False: (phantom.APP_SUCCESS, "tok")
    sent = []

    def fake_send(method, url, headers, kwargs, ar):
        sent.append(dict(headers))
        return responses.pop(0)

    client._send = fake_send
    if monkeypatch is not None:
        monkeypatch.setattr(jamf_client.time, "sleep", lambda s: sleeps.append(s))
    return client, sent


def test_make_request_sends_tenant_header_to_gateway():
    client = JamfClient(BaseConnector(), _cfg())
    client.get_token = lambda ar, force=False: (phantom.APP_SUCCESS, "tok")
    captured = {}

    def fake_send(method, url, headers, kwargs, ar):
        captured.update(url=url, headers=headers)
        return _Resp(200, {"version": "11.32.1"})

    client._send = fake_send
    status, body = client.make_request("/pro/v1/jamf-pro-version", ActionResult({}))
    assert status == phantom.APP_SUCCESS
    assert body == {"version": "11.32.1"}
    assert captured["url"] == "https://eu.api.jamfcloud.com/pro/v1/jamf-pro-version"
    assert captured["headers"]["X-Tenant-Id"] == TENANT
    assert captured["headers"]["Authorization"] == "Bearer tok"


def test_429_is_retried_then_succeeds(monkeypatch):
    sleeps = []
    client, sent = _client_with_sends([_Resp(429, headers={"Retry-After": "2"}), _Resp(200, {"ok": True})], sleeps, monkeypatch)
    status, body = client.make_request("/pro/x", ActionResult({}))
    assert status == phantom.APP_SUCCESS and body == {"ok": True}
    assert len(sent) == 2
    assert sleeps == [2.0]


def test_429_gives_up_after_max_retries(monkeypatch):
    sleeps = []
    responses = [_Resp(429) for _ in range(consts.RATE_LIMIT_MAX_RETRIES + 1)]
    client, sent = _client_with_sends(responses, sleeps, monkeypatch)
    ar = ActionResult({})
    status, body = client.make_request("/pro/x", ar)
    assert status == phantom.APP_ERROR and body is None
    assert len(sent) == consts.RATE_LIMIT_MAX_RETRIES + 1
    assert sleeps == [consts.RATE_LIMIT_DEFAULT_WAIT_SECS] * consts.RATE_LIMIT_MAX_RETRIES
    assert "HTTP 429" in ar.get_message() and "/pro/x" in ar.get_message()


def test_429_on_a_write_is_not_retried(monkeypatch):
    # Whether a 429'd POST/PATCH could still have reached Jamf Pro is unverified, so a write
    # (MDM command, EA write) is never re-sent automatically.
    sleeps = []
    client, sent = _client_with_sends([_Resp(429), _Resp(200, {"ok": True})], sleeps, monkeypatch)
    ar = ActionResult({})
    status, _body = client.make_request("/pro/v2/mdm/blank-push", ar, method="post", json={})
    assert status == phantom.APP_ERROR
    assert len(sent) == 1 and sleeps == []
    assert "POST requests are not retried" in ar.get_message() and "POST /pro/v2/mdm/blank-push" in ar.get_message()


@pytest.mark.parametrize("method", ["get", "GET", "put", "delete"])
def test_429_on_idempotent_methods_is_retried(monkeypatch, method):
    sleeps = []
    client, sent = _client_with_sends([_Resp(429), _Resp(200, {"ok": True})], sleeps, monkeypatch)
    status, _body = client.make_request("/pro/x", ActionResult({}), method=method)
    assert status == phantom.APP_SUCCESS and len(sent) == 2


def test_429_retries_report_progress(monkeypatch):
    progress = []

    class _Conn(BaseConnector):
        def save_progress(self, msg, *a, **k):
            progress.append(msg)

    client = JamfClient(_Conn(), _cfg())
    client.get_token = lambda ar, force=False: (phantom.APP_SUCCESS, "tok")
    responses = [_Resp(429, headers={"Retry-After": "2"}), _Resp(200, {"ok": True})]
    client._send = lambda *a, **k: responses.pop(0)
    monkeypatch.setattr(jamf_client.time, "sleep", lambda s: None)
    client.make_request("/pro/x", ActionResult({}))
    assert progress == ["Rate limited by the Jamf Platform API Gateway (HTTP 429); retry 1/3 in 2.0s..."]


def test_transport_error_mid_retry_is_reported_not_masked_as_429(monkeypatch):
    sleeps = []
    client = JamfClient(BaseConnector(), _cfg())
    client.get_token = lambda ar, force=False: (phantom.APP_SUCCESS, "tok")
    calls = []

    def fake_send(method, url, headers, kwargs, ar):
        calls.append(1)
        if len(calls) == 1:
            return _Resp(429)
        ar.set_status(phantom.APP_ERROR, f"Error calling {url}: boom")
        return None

    client._send = fake_send
    monkeypatch.setattr(jamf_client.time, "sleep", lambda s: sleeps.append(s))
    ar = ActionResult({})
    status, _body = client.make_request("/pro/x", ar)
    assert status == phantom.APP_ERROR
    assert ar.get_message().startswith("Error calling") and "429" not in ar.get_message()
    assert len(sleeps) == 1


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({"Retry-After": "3"}, 3.0),
        ({"x-ratelimit-reset": "1"}, 1.0),
        ({"Retry-After": "600"}, consts.RATE_LIMIT_MAX_WAIT_SECS),  # clamped high
        ({"Retry-After": "-5"}, consts.RATE_LIMIT_MIN_WAIT_SECS),  # clamped low: no zero-delay hammering
        ({"Retry-After": "0"}, consts.RATE_LIMIT_MIN_WAIT_SECS),
        ({"Retry-After": "soon"}, consts.RATE_LIMIT_DEFAULT_WAIT_SECS),
        ({"Retry-After": "nan"}, consts.RATE_LIMIT_DEFAULT_WAIT_SECS),  # time.sleep(nan) would raise
        ({"Retry-After": "inf"}, consts.RATE_LIMIT_DEFAULT_WAIT_SECS),
        ({"Retry-After": "3", "x-ratelimit-reset": "7"}, 3.0),  # Retry-After wins
        ({"Retry-After": "soon", "x-ratelimit-reset": "4"}, 4.0),  # unparseable falls through
        ({}, consts.RATE_LIMIT_DEFAULT_WAIT_SECS),
    ],
)
def test_rate_limit_wait(headers, expected):
    assert JamfClient._rate_limit_wait(_Resp(429, headers=headers)) == expected


def test_rate_limit_wait_reads_epoch_reset():
    wait = JamfClient._rate_limit_wait(_Resp(429, headers={"x-ratelimit-reset": str(time.time() + 2)}))
    assert 1.0 <= wait <= 2.0


@pytest.mark.parametrize(
    ("epoch_offset", "expected"),
    [(-30, consts.RATE_LIMIT_MIN_WAIT_SECS), (3600, consts.RATE_LIMIT_MAX_WAIT_SECS)],
    ids=["reset-in-the-past", "reset-far-future"],
)
def test_rate_limit_wait_clamps_epoch_reset(epoch_offset, expected):
    assert JamfClient._rate_limit_wait(_Resp(429, headers={"x-ratelimit-reset": str(time.time() + epoch_offset)})) == expected


@pytest.mark.parametrize(
    ("status", "code", "fragment"),
    [
        (403, "BAD_PERMISSIONS", "does not serve this endpoint"),
        (404, "ENVIRONMENT_NOT_FOUND", "Tenant ID and Region"),
        (403, "OWNERSHIP_FORBIDDEN", "not part of this integration's organization"),
        (400, "REQUEST_CONTEXT_NOT_PROVIDED", "X-Tenant-Id header was missing"),
    ],
)
def test_gateway_error_codes_get_a_hint(status, code, fragment):
    client, _ = _client_with_sends([_Resp(status, {"httpStatus": status, "errors": [{"code": code}]})])
    ar = ActionResult({})
    status_out, _body = client.make_request("/pro/x", ar)
    assert status_out == phantom.APP_ERROR
    assert fragment in ar.get_message()


@pytest.mark.parametrize(
    "body",
    [
        {"httpStatus": 404, "errors": [{"code": "INVALID_ID"}]},
        {"errors": []},
        {"errors": 5},  # not iterable
        {"errors": True},
        {"errors": "BAD_PERMISSIONS"},  # a string, not a list of error objects
        {"errors": [{"code": ["BAD_PERMISSIONS"]}]},  # unhashable code
        {"errors": [{"code": {"x": 1}}]},
        {"errors": [None, 7, "x"]},
        [1, 2],
        "not json",
        None,
    ],
)
def test_other_errors_get_no_hint_and_never_raise(body):
    client, _ = _client_with_sends([_Resp(404, body)])
    ar = ActionResult({})
    status, _body = client.make_request("/pro/x", ar)
    assert status == phantom.APP_ERROR
    assert ar.get_message().startswith("Jamf Pro API error on /pro/x: HTTP 404")
    assert not any(hint in ar.get_message() for hint in consts.JAMF_GATEWAY_ERROR_HINTS.values())


# ----- token response parsing -----


def _token_resp(monkeypatch, resp=None, exc=None):
    def fake_post(*a, **k):
        if exc is not None:
            raise exc
        return resp

    monkeypatch.setattr(jamf_client.requests, "post", fake_post, raising=False)
    return JamfClient(BaseConnector(), _cfg())


@pytest.mark.parametrize(
    "body",
    [
        {"expires_in": 900},  # no access_token
        {"access_token": None, "expires_in": 900},
        {"access_token": "", "expires_in": 900},
        {"access_token": 123, "expires_in": 900},
        ["access_token"],  # a list body (proxy / envelope change)
        "not json",
    ],
)
def test_bad_token_response_fails_cleanly_and_sets_no_token(monkeypatch, body):
    client = _token_resp(monkeypatch, _Resp(200, body))
    ar = ActionResult({})
    assert client._fetch_token(ar) == phantom.APP_ERROR
    assert client._token is None
    assert "token response" in ar.get_message()


@pytest.mark.parametrize("expires_in", [None, 0, -5, "nan", "soon"])
def test_unusable_expires_in_falls_back_to_default_ttl(monkeypatch, expires_in):
    # A missing/garbage lifetime must not leave the token "already expired" (which would make
    # reuse mode refetch on every request) or crash the action.
    client = _token_resp(monkeypatch, _Resp(200, {"access_token": "t", "expires_in": expires_in}))
    ar = ActionResult({})
    status = client._fetch_token(ar)
    if expires_in == "soon":
        assert status == phantom.APP_ERROR and client._token is None  # unparseable string: clean failure
        return
    assert status == phantom.APP_SUCCESS
    assert client._token_expiry == pytest.approx(time.time() + consts.DEFAULT_TOKEN_TTL_SECS, abs=5)


def test_float_string_expires_in_is_accepted(monkeypatch):
    client = _token_resp(monkeypatch, _Resp(200, {"access_token": "t", "expires_in": "900.0"}))
    assert client._fetch_token(ActionResult({})) == phantom.APP_SUCCESS
    assert client._token_expiry == pytest.approx(time.time() + 900, abs=5)


def test_token_connection_error_is_reported(monkeypatch):
    client = _token_resp(monkeypatch, exc=jamf_client.requests.exceptions.RequestException("no route"))
    ar = ActionResult({})
    assert client._fetch_token(ar) == phantom.APP_ERROR
    assert "Error connecting to the Jamf Platform API Gateway token endpoint" in ar.get_message()


def test_token_429_is_retried(monkeypatch):
    responses = [_Resp(429), _Resp(200, {"access_token": "t", "expires_in": 900})]
    monkeypatch.setattr(jamf_client.requests, "post", lambda *a, **k: responses.pop(0), raising=False)
    monkeypatch.setattr(jamf_client.time, "sleep", lambda s: None)
    client = JamfClient(BaseConnector(), _cfg())
    assert client._fetch_token(ActionResult({})) == phantom.APP_SUCCESS
    assert client._token == "t"


def test_token_429_exhausted_is_not_blamed_on_credentials(monkeypatch):
    monkeypatch.setattr(jamf_client.requests, "post", lambda *a, **k: _Resp(429), raising=False)
    monkeypatch.setattr(jamf_client.time, "sleep", lambda s: None)
    ar = ActionResult({})
    assert JamfClient(BaseConnector(), _cfg())._fetch_token(ar) == phantom.APP_ERROR
    assert "HTTP 429" in ar.get_message() and "not a credentials problem" in ar.get_message()
    assert "Client ID" not in ar.get_message()


# ----- token caching: encrypted at rest (reuse mode) -----


class _StateConn(BaseConnector):
    """Connector with an in-memory state dict (the stubbed BaseConnector's save_state is a
    no-op) and the inherited get_asset_id() -> salt, so the encrypt/decrypt path round-trips."""

    def __init__(self):
        self._s = {}
        self.saves = 0

    def load_state(self):
        return self._s

    def save_state(self, state):
        self._s = state
        self.saves += 1


def _context(client_id="id", region="eu", tenant=TENANT):
    return JamfClient(BaseConnector(), _cfg(region=region, tenant_id=tenant, **{consts.JAMF_CONFIG_CREDENTIAL_ID: client_id}))._token_context


def test_token_context_hashes_the_client_id():
    ctx = _context("my-client-id")
    region, tenant, client_hash = ctx.split("/")
    assert (region, tenant) == ("eu", TENANT)
    assert "my-client-id" not in ctx  # the state file never carries the raw Client ID
    assert re.fullmatch(r"[0-9a-f]{16}", client_hash)
    assert _context("other-client") != ctx


def test_token_is_encrypted_at_rest_and_round_trips():
    conn = _StateConn()
    client = JamfClient(conn, _cfg())
    client._token = "bearer-abc"
    client._token_expiry = time.time() + 900
    client._save_token_to_state()
    # The value persisted to the state file is NOT the plaintext token.
    assert conn._s[consts.STATE_TOKEN] != "bearer-abc"
    assert conn._s[consts.STATE_TOKEN_ENCRYPTED] is True
    assert conn._s[consts.STATE_TOKEN_CONTEXT] == _context()
    # A fresh client loads it back to the original token -> reuse still works.
    assert JamfClient(conn, _cfg())._load_token_from_state() == "bearer-abc"


def test_token_load_tolerates_plaintext_state():
    # A token cached without encryption (no/False encrypted flag) still loads as-is.
    conn = _StateConn()
    conn._s = {
        consts.STATE_TOKEN: "plain",
        consts.STATE_TOKEN_EXPIRY: time.time() + 900,
        consts.STATE_TOKEN_CONTEXT: _context(),
    }
    assert JamfClient(conn, _cfg())._load_token_from_state() == "plain"


@pytest.mark.parametrize(
    "context",
    [
        None,
        f"eu/{TENANT}",  # Phase-1 format (no client hash)
        _context(region="us"),
        _context(tenant="00000000-0000-0000-0000-000000000000"),
        _context(client_id="previous-integration"),
    ],
    ids=["pre-gateway-cache", "phase1-format", "other-region", "other-tenant", "other-client-id"],
)
def test_cached_token_for_another_context_is_ignored(context):
    # Tokens are region-locked and per integration: a cache from another region, tenant or
    # Client ID (or an older build, which recorded a different/no context) must not be reused.
    conn = _StateConn()
    conn._s = {consts.STATE_TOKEN: "stale", consts.STATE_TOKEN_EXPIRY: time.time() + 900}
    if context is not None:
        conn._s[consts.STATE_TOKEN_CONTEXT] = context
    assert JamfClient(conn, _cfg())._load_token_from_state() is None


# ----- get_token end to end (no get_token mock) -----


class _Wire:
    """Records gateway traffic: token POSTs (requests.post) and API calls (requests.request)."""

    def __init__(self, monkeypatch, api_responses, tokens=("fresh",)):
        self.token_posts = 0
        self.api_calls = []
        self._tokens = list(tokens)
        self._api = list(api_responses)
        monkeypatch.setattr(jamf_client.requests, "post", self._post, raising=False)
        monkeypatch.setattr(jamf_client.requests, "request", self._request, raising=False)

    def _post(self, url, **k):
        self.token_posts += 1
        return _Resp(200, {"access_token": self._tokens.pop(0), "expires_in": 900})

    def _request(self, method, url, headers=None, **k):
        self.api_calls.append(dict(headers))
        return self._api.pop(0)


def _seed(conn, token="cached", context=None, expiry_in=900):
    client = JamfClient(conn, _cfg())
    client._token, client._token_expiry = token, time.time() + expiry_in
    client._save_token_to_state()
    if context is not None:
        conn._s[consts.STATE_TOKEN_CONTEXT] = context


def test_reuse_serves_cached_token_without_a_token_request(monkeypatch):
    conn = _StateConn()
    _seed(conn)
    wire = _Wire(monkeypatch, [_Resp(200, {"ok": True})])
    status, _ = JamfClient(conn, _cfg()).make_request("/pro/x", ActionResult({}))
    assert status == phantom.APP_SUCCESS
    assert wire.token_posts == 0
    assert wire.api_calls[0]["Authorization"] == "Bearer cached"


def test_reuse_refetches_when_cache_is_for_another_context(monkeypatch):
    conn = _StateConn()
    _seed(conn, context=_context(region="us"))
    wire = _Wire(monkeypatch, [_Resp(200, {"ok": True})])
    JamfClient(conn, _cfg()).make_request("/pro/x", ActionResult({}))
    assert wire.token_posts == 1
    assert wire.api_calls[0]["Authorization"] == "Bearer fresh"
    assert conn._s[consts.STATE_TOKEN_CONTEXT] == _context()


def test_reuse_refetches_inside_the_expiry_buffer(monkeypatch):
    conn = _StateConn()
    _seed(conn, expiry_in=consts.TOKEN_EXPIRY_BUFFER_SECS - 5)
    wire = _Wire(monkeypatch, [_Resp(200, {"ok": True})])
    JamfClient(conn, _cfg()).make_request("/pro/x", ActionResult({}))
    assert wire.token_posts == 1


def test_401_refresh_keeps_tenant_header_and_updates_state(monkeypatch):
    conn = _StateConn()
    _seed(conn)
    wire = _Wire(monkeypatch, [_Resp(401, {"httpStatus": 401}), _Resp(200, {"ok": True})])
    status, body = JamfClient(conn, _cfg()).make_request("/pro/x", ActionResult({}))
    assert status == phantom.APP_SUCCESS and body == {"ok": True}
    assert [c["Authorization"] for c in wire.api_calls] == ["Bearer cached", "Bearer fresh"]
    assert all(c["X-Tenant-Id"] == TENANT for c in wire.api_calls)
    assert JamfClient(conn, _cfg())._load_token_from_state() == "fresh"


@pytest.mark.parametrize("method", ["post", "patch"])
def test_401_on_a_write_refreshes_the_token_but_never_re_sends(monkeypatch, method):
    # A POST/PATCH (an MDM action, an erase) must never be sent twice: refresh the token for
    # the next run, but fail this one with "not re-sent" (same rule as 429).
    conn = _StateConn()
    _seed(conn)
    wire = _Wire(monkeypatch, [_Resp(401, {"httpStatus": 401})])
    ar = ActionResult({})
    status, body = JamfClient(conn, _cfg()).make_request("/pro/x", ar, method=method)
    assert (status, body) == (phantom.APP_ERROR, None)
    assert len(wire.api_calls) == 1 and wire.token_posts == 1
    assert ar.get_message() == consts.JAMF_ERR_UNAUTHORIZED_WRITE.format(method=method.upper(), endpoint="/pro/x")
    assert JamfClient(conn, _cfg())._load_token_from_state() == "fresh"


def test_per_action_fetches_one_token_per_action_and_never_writes_state(monkeypatch):
    conn = _StateConn()
    cfg = _cfg(**{consts.JAMF_CONFIG_TOKEN_HANDLING: consts.TOKEN_MODE_PER_ACTION})
    wire = _Wire(monkeypatch, [_Resp(200, {"ok": 1}), _Resp(200, {"ok": 2}), _Resp(200, {"ok": 3})])
    client = JamfClient(conn, cfg)
    for _ in range(3):  # e.g. a paged walk inside one action
        assert client.make_request("/pro/x", ActionResult({}))[0] == phantom.APP_SUCCESS
    assert wire.token_posts == 1
    assert conn.saves == 0
    client.cleanup()
    assert client._token is None


def test_per_action_401_is_not_refreshed(monkeypatch):
    cfg = _cfg(**{consts.JAMF_CONFIG_TOKEN_HANDLING: consts.TOKEN_MODE_PER_ACTION})
    wire = _Wire(monkeypatch, [_Resp(401, {"httpStatus": 401})])
    ar = ActionResult({})
    status, _ = JamfClient(_StateConn(), cfg).make_request("/pro/x", ar)
    assert status == phantom.APP_ERROR and "HTTP 401" in ar.get_message()
    assert wire.token_posts == 1 and len(wire.api_calls) == 1


def test_force_always_requests_a_new_token(monkeypatch):
    conn = _StateConn()
    _seed(conn)
    wire = _Wire(monkeypatch, [])
    status, token = JamfClient(conn, _cfg()).get_token(ActionResult({}), force=True)
    assert status == phantom.APP_SUCCESS and token == "fresh"
    assert wire.token_posts == 1


# ----- device pre-check: gateway-level 404s are not "device not found" -----


def test_wrong_tenant_404_is_not_relabelled_as_device_not_found():
    client = JamfClient(BaseConnector(), _cfg())

    def fake_get_device(ar, device_id, device_type):
        ar.set_status(
            phantom.APP_ERROR,
            "Jamf Pro API error on /pro/v4/computers-inventory-detail/2: HTTP 404 - "
            "{'httpStatus': 404, 'errors': [{'code': 'ENVIRONMENT_NOT_FOUND'}]} (the tenant was not found)",
        )
        return phantom.APP_ERROR, None

    client.get_device = fake_get_device
    ar = ActionResult({})
    status, _ = client.get_compliance_status(ar, "2", consts.DEVICE_TYPE_COMPUTER)
    assert status == phantom.APP_ERROR
    assert "ENVIRONMENT_NOT_FOUND" in ar.get_message()
    assert ar.get_message() != consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type="computer", id="2")


# ----- re-review follow-ups -----


def test_429_message_counts_only_the_request_retries(monkeypatch):
    # The token fetch spends 2 retries of its own; the request then exhausts its 3. The message
    # must report the request's 3, not a combined 5.
    monkeypatch.setattr(jamf_client.time, "sleep", lambda s: None)
    tokens = [_Resp(429), _Resp(429), _Resp(200, {"access_token": "t", "expires_in": 900})]
    monkeypatch.setattr(jamf_client.requests, "post", lambda *a, **k: tokens.pop(0), raising=False)
    monkeypatch.setattr(jamf_client.requests, "request", lambda *a, **k: _Resp(429), raising=False)
    ar = ActionResult({})
    status, _ = JamfClient(BaseConnector(), _cfg()).make_request("/pro/x", ar)
    assert status == phantom.APP_ERROR
    assert f"after {consts.RATE_LIMIT_MAX_RETRIES} retries" in ar.get_message()


@pytest.mark.parametrize("status", [500, 502, 503])
def test_token_endpoint_outage_is_not_blamed_on_credentials(monkeypatch, status):
    client = _token_resp(monkeypatch, _Resp(status, {"error": "unavailable"}))
    ar = ActionResult({})
    assert client._fetch_token(ar) == phantom.APP_ERROR
    assert f"HTTP {status}" in ar.get_message() and "not a credentials problem" in ar.get_message()
    assert "Client ID" not in ar.get_message()


@pytest.mark.parametrize("expiry", [None, "soon", "nan", [1]])
def test_corrupt_cached_expiry_is_ignored_not_fatal(monkeypatch, expiry):
    conn = _StateConn()
    conn._s = {consts.STATE_TOKEN: "cached", consts.STATE_TOKEN_EXPIRY: expiry, consts.STATE_TOKEN_CONTEXT: _context()}
    wire = _Wire(monkeypatch, [_Resp(200, {"ok": True})])
    status, _ = JamfClient(conn, _cfg()).make_request("/pro/x", ActionResult({}))
    assert status == phantom.APP_SUCCESS
    assert wire.token_posts == 1  # fetched fresh instead of crashing on the comparison


# ----- the cached token survives finalize() (real SOAR load_state returns a fresh copy) -----


class _FileStateConnector:
    """Wraps JamfConnector with a state 'file': load_state() returns a NEW dict each call
    (parsed from JSON, as SOAR does) and save_state() overwrites the whole file."""

    def __init__(self, store):
        from jamf_connector import JamfConnector

        self.conn = JamfConnector()
        self.conn.get_config = lambda: _cfg(**{consts.JAMF_CONFIG_TOKEN_HANDLING: consts.TOKEN_MODE_REUSE})
        self.conn.load_state = lambda: json.loads(store["file"])
        self.conn.save_state = lambda state: store.__setitem__("file", json.dumps(state))


def test_a_token_cached_during_an_action_survives_finalize(monkeypatch):
    store = {"file": json.dumps({"unrelated": "kept"})}
    token_posts = []

    def post(*a, **k):
        token_posts.append(1)
        return type(
            "R", (), {"status_code": 200, "headers": {}, "text": "", "json": lambda self: {"access_token": "tok-1", "expires_in": 900}}
        )()

    monkeypatch.setattr(jamf_client.requests, "post", post, raising=False)

    first = _FileStateConnector(store).conn
    assert first.initialize() == phantom.APP_SUCCESS
    assert first._client.get_token(ActionResult()) == (phantom.APP_SUCCESS, "tok-1")
    assert first.finalize() == phantom.APP_SUCCESS

    saved = json.loads(store["file"])
    assert saved["unrelated"] == "kept"  # other state isn't lost either
    assert consts.STATE_TOKEN in saved and saved[consts.STATE_TOKEN_CONTEXT]

    # The next action run reuses it: no second token request.
    second = _FileStateConnector(store).conn
    assert second.initialize() == phantom.APP_SUCCESS
    assert second._client.get_token(ActionResult()) == (phantom.APP_SUCCESS, "tok-1")
    assert len(token_posts) == 1
