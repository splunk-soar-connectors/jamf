# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `get local user accounts` action (issue #40).

Mocks the Jamf Pro API via a fake jamf_client — never hits a live tenant. macOS-only:
reads the LOCAL_USER_ACCOUNTS section of computer inventory-detail and normalizes each
entry to {username, admin}. Covers the normalizer (incl. a real `False` admin and a
missing field), the section request, empty result, the API-error path, the
non-dict-body -> device-not-found guard, and the handler (happy + blank-id + error).
`get_local_user_accounts` returns (status, accounts).
"""

import phantom.app as phantom

import jamf_consts as consts
from jamf_client import JamfClient
from jamf_connector import JamfConnector


class _AR:
    def __init__(self):
        self.data = []
        self.summary = {}
        self.status = None
        self.message = ""

    def set_status(self, status, msg=""):
        self.status = status
        self.message = msg
        return status

    def get_status(self):
        return self.status

    def get_message(self):
        return self.message

    def add_data(self, d):
        self.data.append(d)

    def update_summary(self, s):
        self.summary.update(s)


class _Client:
    """Fake jamf_client: serves a canned (status, body) per requested endpoint."""

    def __init__(self, responses, errors=None):
        self._responses = responses
        self._errors = errors or {}
        self.calls = []

    def make_request(self, endpoint, action_result, method="get", **kwargs):
        self.calls.append((endpoint, kwargs))
        status, body = self._responses.get(endpoint, (phantom.APP_SUCCESS, {}))
        if status == phantom.APP_ERROR:
            action_result.set_status(phantom.APP_ERROR, self._errors.get(endpoint, "query failed"))
        return status, body

    # exercise the real client logic, driven by this fake's make_request
    def get_local_user_accounts(self, action_result, device_id):
        return JamfClient.get_local_user_accounts(self, action_result, device_id)

    @staticmethod
    def _normalize_local_user_account(raw):
        return JamfClient._normalize_local_user_account(raw)


def _connector(client):
    conn = JamfConnector()
    conn._client = client
    ar = _AR()
    conn.add_action_result = lambda _ar: ar
    conn.save_progress = lambda *a, **k: None
    return conn, ar


def _endpoint(device_id):
    return consts.JAMF_COMPUTER_INVENTORY_DETAIL_ENDPOINT.format(id=device_id)


# ---- normalizer (pure) ----


def test_normalize_local_user_account():
    out = JamfClient._normalize_local_user_account({"uid": "501", "username": "jdoe", "fullName": "Jane Doe", "admin": True})
    assert out == {"username": "jdoe", "admin": True}  # only the surfaced datapaths


def test_normalize_preserves_false_admin():
    # A real `False` is a meaningful "standard (non-admin) account" — it must NOT be
    # coalesced to None, or a standard account would look like one of unknown status.
    out = JamfClient._normalize_local_user_account({"username": "guest", "admin": False})
    assert out["admin"] is False


def test_normalize_missing_admin_is_none():
    out = JamfClient._normalize_local_user_account({"username": "svc"})
    assert out["username"] == "svc"
    assert out["admin"] is None


# ---- client get_local_user_accounts (status, accounts) ----


def test_get_accounts_happy_path_requests_section():
    client = _Client(
        {
            _endpoint("10"): (
                phantom.APP_SUCCESS,
                {
                    "localUserAccounts": [
                        {"username": "jdoe", "admin": True},
                        {"username": "guest", "admin": False},
                    ]
                },
            ),
        }
    )
    ret_val, accounts = JamfClient.get_local_user_accounts(client, _AR(), "10")
    assert ret_val == phantom.APP_SUCCESS
    assert [a["username"] for a in accounts] == ["jdoe", "guest"]
    assert accounts[0]["admin"] is True and accounts[1]["admin"] is False
    # must request the LOCAL_USER_ACCOUNTS section (default detail is GENERAL only)
    assert client.calls[0][1]["params"]["section"] == consts.LOCAL_USER_ACCOUNTS_SECTION


def test_get_accounts_empty_is_success():
    client = _Client({_endpoint("10"): (phantom.APP_SUCCESS, {"localUserAccounts": []})})
    ret_val, accounts = JamfClient.get_local_user_accounts(client, _AR(), "10")
    assert ret_val == phantom.APP_SUCCESS
    assert accounts == []


def test_get_accounts_missing_key_is_empty_success():
    # A valid computer record that came back WITHOUT the localUserAccounts key (vs an
    # explicit empty array) still reads as a clean 0 — consistent with the sibling
    # top-level-array reads (get_configuration_profiles / get_extension_attributes use
    # the same `.get(...) or []` coalesce). The truly-broken case (non-dict body) is the
    # one that fails loudly; this is a real, parseable record.
    client = _Client({_endpoint("10"): (phantom.APP_SUCCESS, {"general": {"name": "Mac"}})})
    ret_val, accounts = JamfClient.get_local_user_accounts(client, _AR(), "10")
    assert ret_val == phantom.APP_SUCCESS
    assert accounts == []


def test_get_accounts_skips_non_dict_items():
    # A malformed array (a stray non-dict entry) must not crash with AttributeError nor
    # produce a {None, None} phantom row — the non-dict item is skipped defensively,
    # matching _collect_computer_extension_attributes (#36).
    client = _Client(
        {
            _endpoint("10"): (
                phantom.APP_SUCCESS,
                {"localUserAccounts": ["garbage", {"username": "jdoe", "admin": True}, None]},
            ),
        }
    )
    ret_val, accounts = JamfClient.get_local_user_accounts(client, _AR(), "10")
    assert ret_val == phantom.APP_SUCCESS
    assert accounts == [{"username": "jdoe", "admin": True}]  # only the real dict survives


def test_get_accounts_api_error_is_fatal():
    ep = _endpoint("404")
    client = _Client({ep: (phantom.APP_ERROR, None)}, errors={ep: "HTTP 404 - not found"})
    ret_val, accounts = JamfClient.get_local_user_accounts(client, _AR(), "404")
    assert ret_val == phantom.APP_ERROR
    assert accounts is None


def test_get_accounts_non_dict_body_is_device_not_found():
    # A 2xx with a non-JSON/empty body must fail loudly as device-not-found — NOT a
    # silent "0 accounts" success on a compromised-user investigation.
    ep = _endpoint("10")
    ar = _AR()
    ret_val, accounts = JamfClient.get_local_user_accounts(_Client({ep: (phantom.APP_SUCCESS, "")}), ar, "10")
    assert ret_val == phantom.APP_ERROR
    assert accounts is None
    assert "10" in ar.message  # JAMF_ERR_DEVICE_NOT_FOUND names the id


# ---- handler ----


def test_handle_rejects_blank_device_id():
    # Both a whitespace-only value AND a missing key must be a clean error (no stack
    # trace) — the handler does `(param.get(...) or "").strip()`, so the empty {} case
    # is a distinct path. (Mirrors the EA handler's both-cases test.)
    conn, ar = _connector(_Client({}))
    assert conn._handle_get_local_user_accounts({"device_id": "  "}) == phantom.APP_ERROR
    assert "device_id" in ar.message
    assert conn._handle_get_local_user_accounts({}) == phantom.APP_ERROR  # missing key, not just blank


def test_handle_happy_path_sets_summary_total_and_message():
    client = _Client(
        {
            _endpoint("10"): (
                phantom.APP_SUCCESS,
                {"localUserAccounts": [{"username": "jdoe", "admin": True}]},
            ),
        }
    )
    conn, ar = _connector(client)
    status = conn._handle_get_local_user_accounts({"device_id": "10"})
    assert status == phantom.APP_SUCCESS
    assert ar.summary["total"] == 1
    assert ar.data[0] == {"username": "jdoe", "admin": True}
    assert "1" in ar.message  # the count interpolates into the success message


def test_handle_api_error_surfaces_failure():
    ep = _endpoint("10")
    client = _Client({ep: (phantom.APP_ERROR, None)}, errors={ep: "HTTP 403 - Forbidden"})
    conn, ar = _connector(client)
    status = conn._handle_get_local_user_accounts({"device_id": "10"})
    assert status == phantom.APP_ERROR
    assert ar.data == []  # a fatal failure writes no data/summary (returns before add_data)
    assert "total" not in ar.summary
