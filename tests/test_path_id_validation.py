# Copyright (c) 2026 Jamf Software, LLC

"""URL-path safety: device_id / group_id must be plain Jamf Pro IDs (and group_name can't be
a dot segment) before any action is dispatched, and make_request() refuses any endpoint that isn't a plain path, so an
untrusted value (an artifact, a prompt answer) can't re-target a request at another
endpoint. No Jamf API is contacted - every network call fails the test."""

import itertools
import string

import phantom.app as phantom
import pytest
from phantom.action_result import ActionResult

import jamf_client
import jamf_consts as consts
from jamf_client import JamfClient
from jamf_connector import JamfConnector


TENANT = "e77c1408-10c8-4007-b177-abc9157fbcaa"  # the example UUID from Jamf's spec, not a real tenant
CONFIG = {
    consts.JAMF_CONFIG_REGION: "eu",
    consts.JAMF_CONFIG_TENANT_ID: TENANT,
    consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
    consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
}
BAD_IDS = [
    "../../../computers/id/7#",  # on flush, this would resolve to DELETE /proclassic/computers/id/7
    "7/../../computers/id/8",
    "7?x=1",
    "7#frag",
    "7%2F..",
    "0",
    "-7",
    "7.0",
    "1e3",
    "7 8",
    "١٢",  # Arabic-Indic digits pass str.isdigit() but are not a Jamf ID
    "1" * 20,
]


def _no_network(*a, **k):
    raise AssertionError("a rejected request must not contact Jamf")


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    monkeypatch.setattr(jamf_client.requests, "post", _no_network, raising=False)
    monkeypatch.setattr(jamf_client.requests, "request", _no_network, raising=False)


def _connector(action_id):
    conn = JamfConnector()
    conn.get_config = lambda: CONFIG
    conn.get_action_identifier = lambda: action_id
    results = []
    conn.add_action_result = lambda ar: (results.append(ar), ar)[1]
    assert conn.initialize() == phantom.APP_SUCCESS
    return conn, results


# ----- handle_action: IDs are validated before dispatch -----


@pytest.mark.parametrize("bad", BAD_IDS)
@pytest.mark.parametrize("action_id", ["flush_mdm_commands", "redeploy_management_framework", "update_extension_attribute", "get_device"])
def test_bad_device_id_is_rejected_before_dispatch(action_id, bad):
    conn, results = _connector(action_id)
    ret = conn.handle_action({"device_id": bad, "device_type": "computer", "ea_id": "1", "value": "x", "status": "Failed"})
    assert ret == phantom.APP_ERROR
    assert results[0].get_status() == phantom.APP_ERROR
    assert "Invalid device_id" in results[0].get_message()
    assert "No request was sent" in results[0].get_message()


@pytest.mark.parametrize("bad", BAD_IDS)
@pytest.mark.parametrize("action_id", ["add_to_static_group", "remove_from_static_group", "list_group_members"])
def test_bad_group_id_is_rejected_before_dispatch(action_id, bad):
    conn, results = _connector(action_id)
    ret = conn.handle_action({"device_id": "2", "group_id": bad})
    assert ret == phantom.APP_ERROR
    assert "Invalid group_id" in results[0].get_message()


# Values are stripped before the check (as the handlers strip them), so " 42 " and "7\n" are valid.
@pytest.mark.parametrize("good", ["1", "2", " 42 ", "7\n", "9" * 19])
def test_valid_ids_reach_the_handler(good):
    conn, _ = _connector("send_blank_push")
    called = []
    conn._handle_send_blank_push = lambda param: called.append(param) or phantom.APP_SUCCESS
    assert conn.handle_action({"device_id": good, "group_id": good}) == phantom.APP_SUCCESS
    assert len(called) == 1


@pytest.mark.parametrize("param", [{}, {"device_id": ""}, {"device_id": "  "}, {"device_id": None}])
def test_missing_or_blank_id_is_left_to_the_handler(param):
    # The handler reports a missing ID in its own words; the path check only judges real values.
    conn, _ = _connector("send_blank_push")
    called = []
    conn._handle_send_blank_push = lambda p: called.append(p) or phantom.APP_ERROR
    conn.handle_action(param)
    assert called == [param]


def test_long_bad_id_is_truncated_in_the_message():
    conn, results = _connector("get_device")
    conn.handle_action({"device_id": "x" * 500})
    assert "x" * 64 in results[0].get_message()
    assert "x" * 65 not in results[0].get_message()


def test_bad_device_id_still_redacts_the_recovery_password():
    # set_recovery_lock's own redaction (jamf_connector.py ~1480) never runs here - the ID
    # check rejects the action first - so the early exit must scrub the password itself.
    conn, results = _connector("set_recovery_lock")
    bad_id = "../x"
    conn.handle_action({"device_id": bad_id, "operation": "set", "password": "pw-123"})  # pragma: allowlist secret
    stored = results[0].get_param()
    assert stored["password"] == consts.REDACTED
    assert stored["device_id"] == bad_id  # non-secret fields are untouched


# ----- make_request: backstop for paths built from any other value -----


@pytest.mark.parametrize(
    "endpoint",
    [
        "/proclassic/computergroups/name/..",  # url_quote leaves a group_name of ".." as-is
        "/proclassic/computergroups/name/.",
        "/proclassic/computergroups/name/%2e%2E",
        "/proclassic/commandflush/computers/id/../../computers/id/7",
        "/pro/v2/mobile-devices/7?x=1",
        "/pro/v2/mobile-devices/7#frag",
        "/pro/v2/mobile-devices/7\\..",
        "/pro/v2/mobile-devices/7 8",
        "/pro/v2/mobile-devices/7\r\nX-Injected: 1",
        "pro/v2/mobile-devices/7",
    ],
)
def test_make_request_refuses_unsafe_paths_without_a_token_or_request(endpoint):
    client = JamfClient(JamfConnector(), CONFIG)
    ar = ActionResult()
    ret, body = client.make_request(endpoint, ar, method="put")
    assert (ret, body) == (phantom.APP_ERROR, None)
    assert "This request was not sent" in ar.get_message()


@pytest.mark.parametrize(
    "endpoint",
    [
        consts.JAMF_COMMAND_FLUSH_ENDPOINT.format(id_type="computers", id="7", status="Failed"),
        consts.JAMF_CLASSIC_COMPUTER_GROUP_BY_NAME_ENDPOINT.format(name=jamf_client.url_quote("SOAR Test – Macs", safe="")),
        consts.JAMF_CLASSIC_COMPUTER_GROUP_BY_NAME_ENDPOINT.format(name=jamf_client.url_quote("a/../b?#", safe="")),
        "/pro/v4/computers-inventory-detail/2",
    ],
)
def test_real_endpoints_are_not_flagged(endpoint):
    assert JamfClient._unsafe_endpoint(endpoint) is False


def test_gate_runs_before_the_id_check():
    # A turned-off action with a bad ID reports that it's turned off - the more useful message.
    conn, results = _connector("send_custom_mdm_command")
    conn.handle_action({"device_id": "../x"})
    assert "is turned off in this version" in results[0].get_message()


# ----- group_name dot segments, through the real group handlers -----


@pytest.mark.parametrize("name", [".", "..", " .. ", "../../x", "a/../b", "a/ .. /b", "..\\x", "x/."])
@pytest.mark.parametrize("device_type", ["computer", "mobile"])
@pytest.mark.parametrize("action_id", ["add_to_static_group", "remove_from_static_group", "list_group_members"])
def test_dot_segment_group_name_fails_closed_before_any_request(action_id, device_type, name):
    conn, results = _connector(action_id)
    ret = conn.handle_action({"device_id": "2", "device_type": device_type, "group_name": name})
    assert ret == phantom.APP_ERROR
    assert results[0].get_status() == phantom.APP_ERROR
    assert "Invalid group_name" in results[0].get_message()
    assert "No request was sent" in results[0].get_message()


@pytest.mark.parametrize("name", ["IR.Quarantine..v2", "Macs/IR", "a/...b", ".hidden/x"])
def test_group_name_with_dots_or_slashes_inside_is_not_rejected(name):
    conn, _ = _connector("list_group_members")
    called = []
    conn._handle_list_group_members = lambda p: called.append(p) or phantom.APP_SUCCESS
    assert conn.handle_action({"group_name": name}) == phantom.APP_SUCCESS
    assert len(called) == 1


# ----- every real endpoint template passes the backstop -----


def _formatted_endpoints():
    """Every *_ENDPOINT constant, formatted with each realistic value its fields can take."""
    fields = {
        "id": ["7"],
        "id_type": list(consts.CLASSIC_DEVICE_PATH.values()),
        "status": list(consts.FLUSH_STATUS_VALUES),
        "name": [jamf_client.url_quote(n, safe="") for n in ("SOAR Test – Macs", "a/../b?#", "100%")],
        "uuid": ["616e6479-6973-6173-7461-6c6c696f6e21"],
        "action": [consts.DEVICE_ACTION_RESTART, consts.DEVICE_ACTION_SHUT_DOWN],
    }
    for const, template in vars(consts).items():
        if not (const.endswith("_ENDPOINT") and isinstance(template, str)):
            continue
        names = sorted({f for _, f, _, _ in string.Formatter().parse(template) if f})
        assert set(names) <= set(fields), f"{const} uses a field this test doesn't know: {names}"
        for combo in itertools.product(*(fields[n] for n in names)):
            yield const, template.format(**dict(zip(names, combo)))


def test_every_endpoint_template_passes_the_backstop():
    endpoints = list(_formatted_endpoints())
    assert len(endpoints) > 20
    flagged = [(const, ep) for const, ep in endpoints if JamfClient._unsafe_endpoint(ep)]
    assert flagged == []


def test_backstop_does_not_stop_dotless_sub_paths():
    # Documents the limit: the backstop only catches dot segments and query/fragment/control
    # characters, so the handle_action ID check is what stops "7/detail" style injection.
    assert JamfClient._unsafe_endpoint("/pro/v2/mobile-devices/7/detail") is False
