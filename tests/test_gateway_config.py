# Copyright (c) 2026 Jamf Software, LLC

"""Gateway asset configuration: the jamf.json configuration block must agree with the
constants the client reads, a bad (or pre-gateway) asset must fail initialize() with a
readable reason, and Test Connectivity must prove the CURRENT credentials. No Jamf API is
contacted - the gateway is mocked."""

import json
import pathlib

import phantom.app as phantom
import pytest
from phantom.action_result import ActionResult

import jamf_client
import jamf_consts as consts
from jamf_connector import JamfConnector


ROOT = pathlib.Path(__file__).resolve().parent.parent
TENANT = "e77c1408-10c8-4007-b177-abc9157fbcaa"  # the example UUID from Jamf's spec, not a real tenant


def _config():
    return json.loads((ROOT / "jamf.json").read_text())["configuration"]


# ----- manifest <-> consts contract -----


def test_manifest_config_keys_match_consts():
    assert set(_config()) == {
        consts.JAMF_CONFIG_REGION,
        consts.JAMF_CONFIG_TENANT_ID,
        consts.JAMF_CONFIG_CREDENTIAL_ID,
        consts.JAMF_CONFIG_CREDENTIAL_SECRET,
        consts.JAMF_CONFIG_TOKEN_HANDLING,
    }


def test_pre_gateway_config_keys_are_gone():
    assert "base_url" not in _config() and "auth_method" not in _config()


def test_manifest_region_list_matches_the_client():
    assert _config()[consts.JAMF_CONFIG_REGION]["value_list"] == list(consts.JAMF_GATEWAY_REGIONS)


@pytest.mark.parametrize(
    "key",
    [consts.JAMF_CONFIG_REGION, consts.JAMF_CONFIG_TENANT_ID, consts.JAMF_CONFIG_CREDENTIAL_ID, consts.JAMF_CONFIG_CREDENTIAL_SECRET],
)
def test_gateway_fields_are_required(key):
    assert _config()[key]["required"] is True


def test_client_secret_is_a_password_field():
    assert _config()[consts.JAMF_CONFIG_CREDENTIAL_SECRET]["data_type"] == "password"


def test_token_handling_values_match_consts():
    assert _config()[consts.JAMF_CONFIG_TOKEN_HANDLING]["value_list"] == [consts.TOKEN_MODE_REUSE, consts.TOKEN_MODE_PER_ACTION]


# ----- initialize(): bad config fails with a reason, not a traceback -----


def _connector(config):
    conn = JamfConnector()
    conn.get_config = lambda: config
    recorded = {}

    def set_status(status, message=""):
        recorded.update(status=status, message=message)
        return status

    conn.set_status = set_status
    return conn, recorded


def _good_config(**overrides):
    cfg = {
        consts.JAMF_CONFIG_REGION: "eu",
        consts.JAMF_CONFIG_TENANT_ID: TENANT,
        consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
        consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
    }
    cfg.update(overrides)
    return cfg


def test_initialize_accepts_a_gateway_config():
    conn, recorded = _connector(_good_config())
    assert conn.initialize() == phantom.APP_SUCCESS
    assert conn._client is not None and not recorded


@pytest.mark.parametrize(
    ("config", "fragment"),
    [
        (_good_config(region="uk"), "Region must be one of"),
        (_good_config(tenant_id="not-a-uuid"), "Tenant ID must be a UUID"),
        # An asset saved by a pre-gateway build: base_url/auth_method, no region/tenant.
        (
            {
                "base_url": "https://example.jamfcloud.com",
                "auth_method": "oauth_client",
                consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
                consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
            },
            "Region must be one of",
        ),
    ],
    ids=["bad-region", "bad-tenant", "pre-gateway-asset"],
)
def test_initialize_rejects_bad_config_with_a_reason(config, fragment):
    conn, recorded = _connector(config)
    assert conn.initialize() == phantom.APP_ERROR
    assert fragment in recorded["message"]
    assert conn._client is None


# ----- TLS verification is always on -----


def test_tls_is_always_verified_even_if_an_old_asset_disabled_it(monkeypatch):
    # verify_server_cert was removed from the asset config; an asset saved with it set to
    # false must still verify both the token POST (which carries the client secret) and API calls.
    client = jamf_client.JamfClient(_connector({})[0], _good_config(verify_server_cert=False))
    seen = []

    class _Resp:
        def __init__(self, body):
            self.status_code, self._body, self.text, self.headers = 200, body, json.dumps(body), {}

        def json(self):
            return self._body

    def fake_post(url, **k):
        seen.append(("post", k.get("verify")))
        return _Resp({"access_token": "t", "expires_in": 900})

    def fake_request(method, url, **k):
        seen.append((method, k.get("verify")))
        return _Resp({"version": "11.32.1"})

    monkeypatch.setattr(jamf_client.requests, "post", fake_post, raising=False)
    monkeypatch.setattr(jamf_client.requests, "request", fake_request, raising=False)
    ret, _ = client.make_request(consts.JAMF_VERSION_ENDPOINT, ActionResult())
    assert ret == phantom.APP_SUCCESS
    assert seen == [("post", True), ("get", True)]


# ----- test connectivity proves the current credentials -----


def test_test_connectivity_always_fetches_a_fresh_token(monkeypatch):
    conn, _ = _connector(_good_config())
    conn.get_action_identifier = lambda: "test_connectivity"
    results = []
    conn.add_action_result = lambda ar: (results.append(ar), ar)[1]
    conn.load_state = lambda: {}
    assert conn.initialize() == phantom.APP_SUCCESS
    # A still-valid cached token in memory must NOT short-circuit the credential check.
    conn._client._token, conn._client._token_expiry = "cached", 9_999_999_999
    posts = []

    class _Resp:
        def __init__(self, status, body):
            self.status_code, self._body, self.text, self.headers = status, body, json.dumps(body), {}

        def json(self):
            return self._body

    def fake_post(url, **k):
        posts.append(url)
        return _Resp(401, {"error": "unauthorized_client"})  # the NEW secret is wrong

    monkeypatch.setattr(jamf_client.requests, "post", fake_post, raising=False)
    monkeypatch.setattr(jamf_client.requests, "request", lambda *a, **k: _Resp(200, {"version": "11.32.1"}), raising=False)
    conn.handle_action({})
    assert posts == ["https://eu.api.jamfcloud.com/auth/token"]
    assert results[0].get_status() == phantom.APP_ERROR
    assert "HTTP 401" in results[0].get_message()
