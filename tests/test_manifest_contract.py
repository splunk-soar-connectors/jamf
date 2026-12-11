# Copyright (c) 2026 Jamf Software, LLC

"""Drift guard: the manifest's declared data.* output datapaths for the name /
username device-lookup actions must exactly match the keys the normalizers emit.
Catches manifest<->connector drift (a common App Inspector / playbook breakage).

NOTE: actions added later carry their OWN manifest-contract drift guard inside their
per-action test file (the same `set(row.keys()) == manifest data.* leaves` assertion),
so look there too - e.g.
test_get_filevault_recovery_key.py::test_manifest_get_filevault_matches_emitted_row,
and the equivalents in test_set_recovery_lock.py / test_disable_lost_mode.py /
test_redeploy_management_framework.py / etc.
"""

import json
import os
import re
from pathlib import Path

import phantom.app as phantom
from phantom.action_result import ActionResult

import jamf_consts as consts
from jamf_client import JamfClient
from jamf_connector import JamfConnector


MANIFEST = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "jamf.json")

_COMPUTER_REC = {
    "id": "1",
    "udid": "u",
    "general": {"name": "n", "managementId": "m"},
    "hardware": {"serialNumber": "s", "macAddress": "x"},
    "userAndLocation": {"username": "user", "email": "e"},
}
_MOBILE_REC = {
    "mobileDeviceId": 2,
    "general": {"displayName": "n", "udid": "u", "managementId": "m"},
    "hardware": {"serialNumber": "s", "wifiMacAddress": "x"},
    "userAndLocation": {"username": "user", "emailAddress": "e"},
}


def _manifest_data_leaves(identifier):
    actions = json.loads(Path(MANIFEST).read_text())["actions"]
    action = next(a for a in actions if a["identifier"] == identifier)
    prefix = "action_result.data.*."
    return {o["data_path"][len(prefix) :] for o in action["output"] if o["data_path"].startswith(prefix)}


def _record_leaves(record):
    leaves = set()
    for key, value in record.items():
        if isinstance(value, dict):
            leaves.update(f"{key}.{sub}" for sub in value)
        else:
            leaves.add(key)
    return leaves


def _emitted_leaves():
    comp = JamfClient._normalize_device(_COMPUTER_REC, consts.DEVICE_TYPE_COMPUTER)
    mob = JamfConnector._normalize_mobile_detail(_MOBILE_REC)
    return _record_leaves(comp) | _record_leaves(mob)


# A configuration profile is a different record than a device, so it gets its own
# fixtures + emitted-leaves: computer profiles carry id/removable/username/last_installed,
# mobile profiles carry version (uuid stands in for id). The manifest's data.* leaves must
# equal the union of both normalized shapes.
_COMPUTER_PROFILE = {
    "id": 5,
    "displayName": "n",
    "profileIdentifier": "i",
    "removable": True,
    "username": "u",
    "lastInstalled": "t",
}
_MOBILE_PROFILE = {"uuid": "x", "displayName": "n", "identifier": "i", "version": "1"}


def _emitted_profile_leaves():
    comp = JamfClient._normalize_profile(_COMPUTER_PROFILE, consts.DEVICE_TYPE_COMPUTER)
    mob = JamfClient._normalize_profile(_MOBILE_PROFILE, consts.DEVICE_TYPE_MOBILE)
    return _record_leaves(comp) | _record_leaves(mob)


def test_get_device_by_name_manifest_matches_emitted_record():
    assert _manifest_data_leaves("get_device_by_name") == _emitted_leaves()


def test_get_device_by_username_manifest_matches_emitted_record():
    assert _manifest_data_leaves("get_device_by_username") == _emitted_leaves()


def test_get_device_by_mac_address_manifest_matches_emitted_record():
    # by-MAC was rewritten onto the shared _search_devices/_normalize_* path, so its
    # data.* outputs must track the same shared record shape (pins #33's jamf.json edits).
    assert _manifest_data_leaves("get_device_by_mac_address") == _emitted_leaves()


def test_get_configuration_profiles_manifest_matches_emitted_record():
    # #35 emits a profile record (not a device), so it's pinned against the profile
    # normalizer. Catches a future rename of a profile datapath before App Inspector does.
    assert _manifest_data_leaves("get_configuration_profiles") == _emitted_profile_leaves()


def test_get_local_user_accounts_manifest_matches_emitted_record():
    # #40 emits a local-account record {username, admin}; pin the manifest data.* leaves
    # to the normalizer so a future field rename is caught before App Inspector.
    emitted = _record_leaves(JamfClient._normalize_local_user_account({"username": "u", "admin": True}))
    assert _manifest_data_leaves("get_local_user_accounts") == emitted


def _emitted_group_membership_leaves():
    # #38's row is assembled in the connector (_extract_group_memberships), not a shared
    # client normalizer - so this is extra worth pinning: a future rename of a row key
    # wouldn't be caught until App Inspector otherwise.
    rows = JamfConnector._extract_group_memberships(
        {"groupMemberships": [{"groupId": "1", "groupName": "n", "smartGroup": True}]},
        "1",
        consts.DEVICE_TYPE_COMPUTER,
    )
    return _record_leaves(rows[0])


def test_get_group_membership_manifest_matches_emitted_record():
    assert _manifest_data_leaves("get_group_membership") == _emitted_group_membership_leaves()


def _emitted_application_leaves():
    # #39 has the widest computer/mobile divergence of any action: computer-only
    # path/mac_app_store/size_mb/update_available, mobile-only short_version. The
    # manifest data.* leaves must equal the union of both normalized shapes. Extra
    # worth pinning since the app row is built by _normalize_application, not a device
    # normalizer - a future rename would otherwise only surface at App Inspector.
    comp = JamfClient._normalize_application({"name": "n"}, consts.DEVICE_TYPE_COMPUTER)
    mob = JamfClient._normalize_application({"name": "n"}, consts.DEVICE_TYPE_MOBILE)
    return _record_leaves(comp) | _record_leaves(mob)


def test_get_installed_applications_manifest_matches_emitted_record():
    assert _manifest_data_leaves("get_installed_applications") == _emitted_application_leaves()


def _emitted_compliance_leaves():
    # #34 emits a compliance record (device_id/applicable/compliance_state/
    # compliance_vendor/vendor_device_ids) from a single client normalizer. Pinning it
    # catches a future datapath rename before App Inspector does. The manifest declares
    # the list leaf as `vendor_device_ids.*`; _record_leaves flattens a list value to the
    # bare key, so normalize that here.
    rec = JamfClient._normalize_compliance_record(
        {
            "deviceId": "1",
            "applicable": True,
            "complianceState": "COMPLIANT",
            "complianceVendor": "Microsoft Intune",
            "complianceVendorDeviceInformation": [{"deviceIds": ["x"]}],
        },
    )
    leaves = _record_leaves(rec)
    leaves.discard("vendor_device_ids")
    leaves.add("vendor_device_ids.*")
    return leaves


def test_get_compliance_status_manifest_matches_emitted_record():
    assert _manifest_data_leaves("get_compliance_status") == _emitted_compliance_leaves()


# #41's location record carries one conditionally-emitted key (`note`, set only when a
# real device has no recognized Security wrapper), so an exact set equality is awkward.
# Instead derive the always-emitted and conditional key sets from the normalizer itself
# (no hardcoding) and assert the two robust invariants: every always-emitted key is
# declared in the manifest, and the manifest declares no orphan data leaf (every leaf is
# either always-emitted or one of the known conditional keys).
def _lost_mode_always_and_full_leaves():
    # A minimal record (no general.id, no Security wrapper) emits only the always-present
    # keys; a real device (general.id) lacking a Security wrapper additionally emits `note`.
    always = JamfClient._normalize_lost_mode_location({}, "x")
    with_conditional = JamfClient._normalize_lost_mode_location({"general": {"id": 1}}, "x")
    return _record_leaves(always), _record_leaves(with_conditional)


def test_get_lost_mode_location_manifest_matches_emitted_record():
    declared = _manifest_data_leaves("get_lost_mode_location")
    always, full = _lost_mode_always_and_full_leaves()
    # Every always-emitted key must be declared (no missing datapath).
    assert always <= declared
    # No orphan leaf: every declared leaf is either always-emitted or a known conditional.
    assert declared <= full
    # The conditional `note` datapath isn't caught by the always<=declared<=full check
    # (it's only in `full`), so assert it's declared explicitly - playbooks read the
    # caveat off this leaf on every no-location result.
    assert "note" in declared


def _emitted_update_inventory_leaves():
    # #13's data row isn't a shared normalizer: update_inventory returns
    # {device_id, device_type, command} and the handler adds status="queued" before
    # add_data. Reproduce that composition so the manifest data.* leaves are pinned to
    # exactly what the action emits (extra worth - the row is assembled across the
    # client + handler, so a rename would otherwise only surface at App Inspector).
    client = JamfClient.__new__(JamfClient)  # no __init__ - we only need make_request stubbed

    def fake(endpoint, action_result, method="get", **kwargs):
        return phantom.APP_SUCCESS, ""

    client.make_request = fake
    _, data = client.update_inventory(ActionResult(), "1", consts.DEVICE_TYPE_MOBILE)
    data["status"] = "queued"  # the handler's queued-not-updated addition
    return _record_leaves(data)


def test_update_inventory_manifest_matches_emitted_record():
    assert _manifest_data_leaves("update_inventory") == _emitted_update_inventory_leaves()


def _emitted_update_extension_attribute_leaves():
    # The data row is the client's info dict (the handler adds no extra key); a rename of
    # either the manifest leaf or the dict key would otherwise only surface at App Inspector.
    client = JamfClient.__new__(JamfClient)  # no __init__ - we only need make_request stubbed

    def fake(endpoint, action_result, method="get", **kwargs):
        return phantom.APP_SUCCESS, {}

    client.make_request = fake
    _, info = client.update_extension_attribute(ActionResult(), "1", "1", "v", device_type=consts.DEVICE_TYPE_COMPUTER, ea_name="n")
    return _record_leaves(info)


def test_update_extension_attribute_manifest_matches_emitted_record():
    assert _manifest_data_leaves("update_extension_attribute") == _emitted_update_extension_attribute_leaves()


def test_add_to_static_group_manifest_matches_emitted_record():
    # The result row is assembled inline in _handle_add_to_static_group (not a client
    # normalizer), so pin the manifest data.* leaves to the keys it emits.
    emitted = {"device_id", "device_type", "group_id", "group_name", "action"}
    assert _manifest_data_leaves("add_to_static_group") == emitted


def test_lock_device_manifest_matches_emitted_record():
    # #6's lock row is assembled inline in _handle_lock_device (command_uuid/command_type/
    # management_id/device_id/device_type/pin), not a shared client normalizer - so a future
    # rename of a row key (esp. the load-bearing `pin`) would otherwise only surface at App
    # Inspector. Pin the manifest data.* leaves to the keys the handler emits.
    emitted = {"command_uuid", "command_type", "management_id", "device_id", "device_type", "pin"}
    assert _manifest_data_leaves("lock_device") == emitted


def test_remove_from_static_group_manifest_matches_emitted_record():
    # #10 row is assembled inline in _handle_remove_from_static_group (same shape as #9's
    # add, action="removed"); pin the manifest data.* leaves to the keys it emits.
    emitted = {"device_id", "device_type", "group_id", "group_name", "action"}
    assert _manifest_data_leaves("remove_from_static_group") == emitted


def test_clear_passcode_manifest_matches_emitted_record():
    # #43's row is built inline in _handle_clear_passcode (same shape as the other MDM
    # command actions: command_uuid/command_type/management_id/device_id/device_type),
    # not a shared client normalizer - so pin the manifest data.* leaves to it.
    emitted = {"command_uuid", "command_type", "management_id", "device_id", "device_type"}
    assert _manifest_data_leaves("clear_passcode") == emitted


def test_app_version_constant_matches_manifest():
    # The User-Agent version is built from consts.JAMF_APP_VERSION; it must track the
    # manifest's app_version so the adoption dashboard reports the real shipped version.
    manifest_version = json.loads(Path(MANIFEST).read_text())["app_version"]
    assert consts.JAMF_APP_VERSION == manifest_version
    assert consts.JAMF_USER_AGENT.endswith("/" + manifest_version)


# ID params that never reach a URL path (ea_id goes into the JSON/XML request body).
BODY_ONLY_ID_PARAMS = {"ea_id"}


def test_every_id_param_is_path_validated_or_known_body_only():
    # handle_action() only validates the params in JAMF_PATH_ID_PARAMS, and the make_request()
    # backstop can't stop dotless sub-paths ("7/detail"). So a new *_id param must be added to
    # one of the two sets deliberately, never silently skip validation.
    actions = json.loads(Path(MANIFEST).read_text())["actions"]
    id_params = {p for a in actions for p in a.get("parameters", {}) if p.endswith("_id")}
    unclassified = id_params - set(consts.JAMF_PATH_ID_PARAMS) - BODY_ONLY_ID_PARAMS
    assert unclassified == set(), f"classify these ID params: {sorted(unclassified)}"


def test_no_constant_is_defined_twice():
    # A second assignment silently replaces the first (JAMF_ERR_NO_SERIAL once did exactly
    # that), so one action ends up with another action's message.
    source = Path(consts.__file__).read_text()
    names = re.findall(r"^([A-Z][A-Z0-9_]+)\s*=", source, re.MULTILINE)
    duplicates = sorted({n for n in names if names.count(n) > 1})
    assert duplicates == []
