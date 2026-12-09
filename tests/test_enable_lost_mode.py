# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `enable lost mode` action (#45).

enable lost mode is mobile-only and goes through the gateway's Classic command API: an XML
EnableLostMode <mobile_device_command> POSTed to /proclassic/mobiledevicecommands/command
(moved there while the gateway didn't serve /pro/v2/mdm/commands; live-verified, so it stays). This file covers the mobile-only guard,
the "message or phone" rule, the XML the client builds (escaped, always_enforce_lost_mode
false), the reply check (a command record that lists this device), and the manifest guard.
Uses the phantom/requests stubs from conftest.py - never touches a live tenant.
"""

import json
import os
from pathlib import Path

import phantom.app as phantom
import pytest

import jamf_consts as consts
from jamf_client import JamfClient
from jamf_connector import JamfConnector


MANIFEST = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "jamf.json")


def _manifest_data_leaves(identifier):
    actions = json.loads(Path(MANIFEST).read_text())["actions"]
    action = next(a for a in actions if a["identifier"] == identifier)
    prefix = "action_result.data.*."
    return {o["data_path"][len(prefix) :] for o in action["output"] if o["data_path"].startswith(prefix)}


MOBILE_BASIC = consts.JAMF_MOBILE_DEVICE_ENDPOINT.format(id="77")
COMMAND = consts.JAMF_CLASSIC_MOBILE_COMMAND_ENDPOINT
MOBILE_REC = {"id": "77", "name": "iPad", "managementId": "MID-M"}
UUID_1 = "8e648dbd-9899-4939-925c-895c343078be"


def _reply(uuid=UUID_1, device_id="77"):
    """The Classic 201 reply, shaped exactly like the live one (2026-10-16)."""
    uuid_el = f"<uuid>{uuid}</uuid>" if uuid else ""
    return (
        '<?xml version="1.0" encoding="UTF-8"?><mobile_device_command>'
        f"{uuid_el}<command>EnableLostMode</command><mobile_devices><mobile_device><id>{device_id}</id>"
        "<management_id>MID-M</management_id><status/></mobile_device></mobile_devices></mobile_device_command>"
    )


def _routes(reply=None):
    return {MOBILE_BASIC: (phantom.APP_SUCCESS, MOBILE_REC), COMMAND: (phantom.APP_SUCCESS, _reply() if reply is None else reply)}


def _sent_xml(capture):
    return capture[COMMAND]["data"].decode("utf-8")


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
            capture[endpoint] = {"method": method, "data": kwargs.get("data"), "headers": kwargs.get("headers")}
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


def test_handle_enable_lost_mode_happy_path():
    capture = {}
    conn = _connector(_routes(), capture=capture)
    ret = conn._handle_enable_lost_mode({"device_id": "77", "message": "Lost - please call", "phone_number": "555-0100"})
    ar = conn._captured["ar"]
    assert ret == phantom.APP_SUCCESS
    assert ar.get_data() == [
        {"command_uuid": UUID_1, "command_type": "ENABLE_LOST_MODE", "management_id": "MID-M", "device_id": "77", "device_type": "mobile"}
    ]
    assert ar.get_summary() == {"command_uuids": UUID_1, "total": 1}
    assert ar.get_message() == consts.JAMF_SUCC_ENABLE_LOST_MODE.format(id="77", device_type="mobile", uuids=UUID_1)
    # Sent as a Classic XML command, not on /pro/v2/mdm/commands.
    assert capture[COMMAND]["method"] == "post" and capture[COMMAND]["headers"]["Content-Type"] == "text/xml"
    assert consts.JAMF_MDM_COMMANDS_ENDPOINT not in capture


def test_enable_lost_mode_xml_carries_fields_target_and_no_re_enforce():
    capture = {}
    conn = _connector(_routes(), capture=capture)
    conn._handle_enable_lost_mode({"device_id": "77", "message": "Lost", "phone_number": "555-0100", "footnote": "Reward"})
    xml = _sent_xml(capture)
    assert "<command>EnableLostMode</command>" in xml
    assert "<lost_mode_message>Lost</lost_mode_message>" in xml
    assert "<lost_mode_phone>555-0100</lost_mode_phone>" in xml
    assert "<lost_mode_footnote>Reward</lost_mode_footnote>" in xml
    # Classic defaults this to true (Lost Mode returns after wipe + re-enroll); the Pro command
    # it replaced had no such behaviour, so it is sent as false.
    assert "<always_enforce_lost_mode>false</always_enforce_lost_mode>" in xml
    assert "<mobile_devices><mobile_device><id>77</id></mobile_device></mobile_devices>" in xml


def test_enable_lost_mode_only_supplied_fields_are_sent():
    capture = {}
    conn = _connector(_routes(), capture=capture)
    conn._handle_enable_lost_mode({"device_id": "77", "phone_number": "555-0100", "message": "  "})
    xml = _sent_xml(capture)
    assert "<lost_mode_phone>555-0100</lost_mode_phone>" in xml
    assert "lost_mode_message" not in xml and "lost_mode_footnote" not in xml


def test_enable_lost_mode_values_are_xml_escaped():
    capture = {}
    conn = _connector(_routes(), capture=capture)
    conn._handle_enable_lost_mode({"device_id": "77", "message": "</lost_mode_message><command>EraseDevice</command>&"})
    xml = _sent_xml(capture)
    assert xml.count("<command>") == 1
    assert "&lt;/lost_mode_message&gt;&lt;command&gt;EraseDevice&lt;/command&gt;&amp;" in xml


@pytest.mark.parametrize("param", [{}, {"footnote": "Reward only"}, {"message": "   ", "footnote": ""}])
def test_enable_lost_mode_needs_a_message_or_phone(param):
    # Classic rejects EnableLostMode without a message or phone; a footnote alone isn't enough.
    conn = _connector({})  # any API call would raise
    ret = conn._handle_enable_lost_mode({"device_id": "77", **param})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_LOST_MODE_NEEDS_FIELD


def test_enable_lost_mode_non_mobile_takes_precedence_over_missing_fields():
    # Guard ordering: a computer with NO fields must hit the mobile-only error first. No API call.
    conn = _connector({})
    ret = conn._handle_enable_lost_mode({"device_id": "77", "device_type": "computer"})
    assert phantom.is_fail(ret)
    msg = conn._captured["ar"].get_message()
    assert "mobile" in msg.lower() and msg != consts.JAMF_ERR_LOST_MODE_NEEDS_FIELD


def test_enable_lost_mode_mixed_case_mobile_accepted():
    conn = _connector(_routes())
    ret = conn._handle_enable_lost_mode({"device_id": "77", "message": "x", "device_type": "Mobile"})
    assert ret == phantom.APP_SUCCESS
    assert conn._captured["ar"].get_data()[0]["device_type"] == "mobile"


def test_enable_lost_mode_coerces_non_string_field():
    # Defensive: a non-string field must not crash .strip() - it's str()-coerced.
    capture = {}
    conn = _connector(_routes(), capture=capture)
    assert conn._handle_enable_lost_mode({"device_id": "77", "phone_number": 5550100}) == phantom.APP_SUCCESS
    assert "<lost_mode_phone>5550100</lost_mode_phone>" in _sent_xml(capture)


def test_enable_lost_mode_rejects_non_mobile():
    conn = _connector({})
    ret = conn._handle_enable_lost_mode({"device_id": "77", "message": "x", "device_type": "computer"})
    assert phantom.is_fail(ret)
    assert "mobile" in conn._captured["ar"].get_message().lower()


def test_enable_lost_mode_default_device_type_is_mobile():
    conn = _connector(_routes())
    assert conn._handle_enable_lost_mode({"device_id": "77", "message": "x"}) == phantom.APP_SUCCESS
    assert conn._captured["ar"].get_data()[0]["device_type"] == "mobile"


@pytest.mark.parametrize(
    "reply",
    [
        None,
        {},
        [],
        "",
        "<html>gateway error</html>",
        _reply(device_id="78"),  # another device
        _reply(device_id="770"),  # prefix of ours must not match
        _reply(uuid=None),  # no command UUID
        _reply(uuid="not-a-uuid"),
        "<mobile_device><general><id>77</id></general></mobile_device>",  # not a command record
        # our id appears, but not as a listed <mobile_device>
        "<mobile_device_command><uuid>8e648dbd-9899-4939-925c-895c343078be</uuid><site><id>77</id></site>"
        "<mobile_devices><mobile_device><id>5</id></mobile_device></mobile_devices></mobile_device_command>",
    ],
)
def test_enable_lost_mode_does_not_over_claim_on_an_unexpected_reply(reply):
    # Not a Classic command record, no command UUID, or this device not listed: can't confirm it's queued.
    routes = _routes()
    routes[COMMAND] = (phantom.APP_SUCCESS, reply)
    conn = _connector(routes)
    assert phantom.is_fail(conn._handle_enable_lost_mode({"device_id": "77", "message": "x"}))
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_ENABLE_LOST_MODE_BAD_RESPONSE.format(device_type="mobile", id="77")


def test_enable_lost_mode_device_not_found_sends_no_command():
    conn = _connector({MOBILE_BASIC: (phantom.APP_ERROR, None)}, errors={MOBILE_BASIC: "HTTP 404"})
    assert phantom.is_fail(conn._handle_enable_lost_mode({"device_id": "77", "message": "x"}))


def test_enable_lost_mode_missing_device_id():
    conn = _connector({})
    ret = conn._handle_enable_lost_mode({"device_id": "  ", "message": "x"})
    assert phantom.is_fail(ret)
    assert conn._captured["ar"].get_message() == consts.JAMF_ERR_NO_DEVICE_ID


def test_enable_lost_mode_surfaces_permission_failure():
    # A rejected POST keeps the raw HTTP status AND names the capabilities this route needs.
    routes = _routes()
    routes[COMMAND] = (phantom.APP_ERROR, None)
    conn = _connector(routes, errors={COMMAND: "Jamf Pro API error: HTTP 403 - BAD_PERMISSIONS"})
    assert phantom.is_fail(conn._handle_enable_lost_mode({"device_id": "77", "message": "x"}))
    msg = conn._captured["ar"].get_message()
    assert "403" in msg and "destructive-device-actions:execute" in msg and "devices:create" in msg


def test_enable_lost_mode_unsupervised_500_is_actionable():
    # An unsupervised iPad (or one already in Lost Mode) returns HTTP 500. Fail loudly with the
    # raw detail and a supervision hint, never a false "queued".
    routes = _routes()
    routes[COMMAND] = (phantom.APP_ERROR, None)
    conn = _connector(routes, errors={COMMAND: "Jamf Pro API error: HTTP 500 - Unable to perform MDM operation"})
    assert phantom.is_fail(conn._handle_enable_lost_mode({"device_id": "77", "message": "Lost - please call"}))
    msg = conn._captured["ar"].get_message()
    assert "500" in msg and "Unable to perform MDM operation" in msg
    assert "supervised" in msg.lower() and "already in Lost Mode" in msg
    assert "queued" not in msg.lower()


# ============================ manifest-contract drift guard ============================


def test_manifest_enable_lost_mode_matches_emitted_row():
    conn = _connector(_routes())
    conn._handle_enable_lost_mode({"device_id": "77", "message": "x"})
    row = conn._captured["ar"].get_data()[0]
    assert set(row.keys()) == _manifest_data_leaves("enable_lost_mode")
