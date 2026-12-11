# Copyright (c) 2026 Jamf Software, LLC

"""Jamf Pro connector for Splunk SOAR.

Foundation: asset config, Jamf Platform API Gateway client-credentials auth (with a
customer-selectable token-handling mode), and the mandatory `test connectivity` action. Real actions are
added as thin `_handle_*` methods that call jamf_client and populate the action result.
"""

import json
import re

import phantom.app as phantom
from phantom.action_result import ActionResult
from phantom.base_connector import BaseConnector

import jamf_consts as consts
from jamf_client import JamfClient


class JamfConnector(BaseConnector):
    """Splunk SOAR connector exposing Jamf Pro device lookups and management actions."""

    def __init__(self):
        super().__init__()
        self._client = None

    def initialize(self):
        # load_state() rehydrates persisted state (e.g. a cached token in reuse mode). The client
        # writes the token into this same dict, so finalize()'s save_state keeps it.
        self._state = self.load_state() or {}
        try:
            self._client = JamfClient(self, self.get_config())
        except ValueError as e:
            # Bad asset config caught at construction (an unknown region or a malformed tenant
            # ID) - fail the action cleanly with the reason rather than sending doomed requests.
            return self.set_status(phantom.APP_ERROR, str(e))
        return phantom.APP_SUCCESS

    def handle_action(self, param):
        action_id = self.get_action_identifier()
        self.debug_print(f"action_identifier={action_id}")

        if action_id in consts.JAMF_GATEWAY_UNAVAILABLE_ACTIONS:
            # Turned off in this version (see the constant) - fail before any API call, with a
            # reason the analyst can act on.
            self.debug_print(f"refused {action_id}: turned off in this version")
            action_result = self.add_action_result(ActionResult(self._redact_early_exit_param(param)))
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_GATEWAY_UNAVAILABLE.format(action=action_id.replace("_", " ")))

        # IDs that end up in URL paths must be plain Jamf Pro IDs (see JAMF_PATH_ID_PARAMS).
        # A missing/blank ID is left to the handler, which reports it in its own words.
        for key in consts.JAMF_PATH_ID_PARAMS:
            value = str(param.get(key) or "").strip()
            if value and not re.fullmatch(consts.JAMF_PATH_ID_PATTERN, value):
                self.debug_print(f"refused {action_id}: invalid {key} {value[:64]!r}")
                action_result = self.add_action_result(ActionResult(self._redact_early_exit_param(param)))
                return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_INVALID_PATH_ID.format(param=key, value=value[:64]))
        group_name = str(param.get(consts.JAMF_PARAM_GROUP_NAME) or "").strip()
        if any(part.strip() in consts.JAMF_DOT_SEGMENT_NAMES for part in re.split(r"[/\\]", group_name)):
            self.debug_print(f"refused {action_id}: dot-segment group_name {group_name!r}")
            action_result = self.add_action_result(ActionResult(self._redact_early_exit_param(param)))
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_INVALID_GROUP_NAME.format(value=group_name))

        handler = {
            "test_connectivity": self._handle_test_connectivity,
            "get_device_by_name": self._handle_get_device_by_name,
            "get_device_by_username": self._handle_get_device_by_username,
            "get_device": self._handle_get_device,
            "get_device_by_serial": self._handle_get_device_by_serial,
            "get_extension_attributes": self._handle_get_extension_attributes,
            "update_extension_attribute": self._handle_update_extension_attribute,
            "get_device_by_mac_address": self._handle_get_device_by_mac_address,
            "get_group_membership": self._handle_get_group_membership,
            "get_installed_applications": self._handle_get_installed_applications,
            "list_devices": self._handle_list_devices,
            "get_configuration_profiles": self._handle_get_configuration_profiles,
            "get_local_user_accounts": self._handle_get_local_user_accounts,
            "get_filevault_recovery_key": self._handle_get_filevault_recovery_key,
            "get_compliance_status": self._handle_get_compliance_status,
            "get_lost_mode_location": self._handle_get_lost_mode_location,
            "restart_device": self._handle_restart_device,
            "update_inventory": self._handle_update_inventory,
            "redeploy_management_framework": self._handle_redeploy_management_framework,
            "shut_down_device": self._handle_shut_down_device,
            "send_blank_push": self._handle_send_blank_push,
            "flush_mdm_commands": self._handle_flush_mdm_commands,
            "add_to_static_group": self._handle_add_to_static_group,
            "remove_from_static_group": self._handle_remove_from_static_group,
            "set_recovery_lock": self._handle_set_recovery_lock,
            "enable_lost_mode": self._handle_enable_lost_mode,
            "lock_device": self._handle_lock_device,
            "clear_passcode": self._handle_clear_passcode,
            "wipe_device": self._handle_wipe_device,
            "list_group_members": self._handle_list_group_members,
            "disable_lost_mode": self._handle_disable_lost_mode,
            "send_custom_mdm_command": self._handle_send_custom_mdm_command,
        }.get(action_id)

        if handler is None:
            return self.set_status(phantom.APP_ERROR, f"Unsupported action: {action_id}")
        return handler(param)

    def _handle_test_connectivity(self, param):
        action_result = self.add_action_result(ActionResult(dict(param)))

        self.save_progress(consts.JAMF_PROGRESS_GET_TOKEN)
        # force=True: always prove the CURRENT credentials against /auth/token. A cached token
        # would let the test pass after the secret was changed or mistyped.
        ret_val, _token = self._client.get_token(action_result, force=True)
        if phantom.is_fail(ret_val):
            self.save_progress(consts.JAMF_ERR_TEST_CONNECTIVITY)
            return action_result.get_status()

        self.save_progress(consts.JAMF_PROGRESS_TEST_READ)
        ret_val, _resp = self._client.make_request(consts.JAMF_VERSION_ENDPOINT, action_result)
        if phantom.is_fail(ret_val):
            self.save_progress(consts.JAMF_ERR_TEST_CONNECTIVITY)
            return action_result.get_status()

        self.save_progress(consts.JAMF_SUCC_TEST_CONNECTIVITY)
        return action_result.set_status(phantom.APP_SUCCESS, consts.JAMF_SUCC_TEST_CONNECTIVITY)

    # ----- investigate: device lookups -----
    def _handle_get_device_by_name(self, param):
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_name = (param.get("device_name") or "").strip()
        if not device_name:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_MISSING_PARAM.format("device_name"))

        # Contains/wildcard match (RSQL "*term*"): matches partial names and is
        # case-insensitive, so an analyst needn't paste the exact stored name (e.g.
        # the curly apostrophe macOS auto-names devices with). Strip the RSQL string
        # delimiter (") and the wildcard metachar (*) from the input: a stray " could
        # break out of the quoted value, and a stray * would silently broaden the
        # match (e.g. "*" -> match-all). Other RSQL operators are literal inside the
        # quoted value. Computers filter on general.name; /detail filters on displayName.
        term = device_name.replace('"', "").replace("*", "")
        if not term:  # input was only quotes/wildcards -> would build a match-all filter
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_EMPTY_SEARCH_TERM.format("device_name"))
        self.save_progress(consts.JAMF_PROGRESS_SEARCHING_DEVICES)
        ret_val, devices, skipped = self._search_devices(
            action_result,
            computer_filter=f'general.name=="*{term}*"',
            mobile_filter=f'displayName=="*{term}*"',
        )
        if phantom.is_fail(ret_val):
            # _search_devices has already set the specific diagnosis (all-platforms-failed
            # vs inconclusive-negative) - propagate it rather than flattening both to one.
            return action_result.get_status()

        for device in devices:
            action_result.add_data(device)
        summary = {"total": len(devices)}
        if skipped:
            summary["skipped"] = "; ".join(skipped)
        action_result.update_summary(summary)

        if devices:
            msg = f"Retrieved {len(devices)} device(s) matching name '{device_name}'"
        else:
            msg = f"No device found matching name '{device_name}'"
        if skipped:
            msg += " (skipped {})".format("; ".join(skipped))
        return action_result.set_status(phantom.APP_SUCCESS, msg)

    def _handle_get_device_by_username(self, param):
        action_result = self.add_action_result(ActionResult(dict(param)))

        username = (param.get("username") or "").strip()
        if not username:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_MISSING_PARAM.format("username"))

        # Exact (case-insensitive) match on the assigned user - a username is an
        # identifier, so we don't wildcard it the way the name lookup does (that
        # would let "jdoe" also match "jdoe2"). Strip the RSQL string delimiter (")
        # and wildcard metachar (*) so the value stays literal. The username field
        # differs by platform: computers filter on userAndLocation.username; the
        # mobile /detail endpoint filters on bare username (it rejects
        # userAndLocation.username with HTTP 400).
        term = username.replace('"', "").replace("*", "")
        if not term:  # input was only quotes/wildcards
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_EMPTY_SEARCH_TERM.format("username"))
        self.save_progress(consts.JAMF_PROGRESS_SEARCHING_DEVICES)
        ret_val, devices, skipped = self._search_devices(
            action_result,
            computer_filter=f'userAndLocation.username=="{term}"',
            mobile_filter=f'username=="{term}"',
        )
        if phantom.is_fail(ret_val):
            # _search_devices has already set the specific diagnosis (all-platforms-failed
            # vs inconclusive-negative) - propagate it rather than flattening both to one.
            return action_result.get_status()

        for device in devices:
            action_result.add_data(device)
        summary = {"total": len(devices)}
        if skipped:
            summary["skipped"] = "; ".join(skipped)
        action_result.update_summary(summary)

        if devices:
            msg = f"Retrieved {len(devices)} device(s) assigned to user '{username}'"
        else:
            msg = f"No device found for user '{username}'"
        if skipped:
            msg += " (skipped {})".format("; ".join(skipped))
        return action_result.set_status(phantom.APP_SUCCESS, msg)

    def _search_devices(self, action_result, computer_filter, mobile_filter):
        """Query computers (Pro v4 computers-inventory) and mobile devices (Pro v2
        mobile-devices/detail) by RSQL filter and return a merged list. Both are
        normalized to one device-record shape (id, type, general.name, serial_number,
        mac_address, management_id, username, email, udid): computers reuse the shared
        JamfClient._normalize_device; mobile uses _normalize_mobile_detail, since the
        /detail record is nested differently than the flat record the shared
        normalizer expects (and /detail is the only mobile endpoint that honors the
        filter). Names are not unique, so all matches across both platforms are
        returned.

        Partly best-effort: the two platforms are queried independently, so a platform
        the credential can't read (e.g. an HTTP 403 on the mobile search) is skipped with a recorded reason rather than aborting the
        other platform. BUT a zero-result answer is only returned as success when BOTH
        platforms were actually searched - see the fail-closed rule below.

        Returns (status, devices, skipped). APP_ERROR when both platforms fail, OR when
        nothing matched and at least one platform was unsearchable (`devices` is None on
        either error path)."""
        devices, skipped = [], []

        ok_computer = self._query_platform(
            action_result,
            consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT,
            {
                "filter": computer_filter,
                "section": consts.COMPUTER_INVENTORY_SECTIONS,
                "page-size": consts.DEFAULT_PAGE_SIZE,
            },
            lambda r: JamfClient._normalize_device(r, consts.DEVICE_TYPE_COMPUTER),
            devices,
            skipped,
            "computers",
        )
        ok_mobile = self._query_platform(
            action_result,
            consts.JAMF_MOBILE_DEVICES_DETAIL_ENDPOINT,
            {
                "filter": mobile_filter,
                "section": consts.MOBILE_DETAIL_SECTIONS,
                "page-size": consts.DEFAULT_PAGE_SIZE,
            },
            self._normalize_mobile_detail,
            devices,
            skipped,
            "mobile devices",
        )

        if not ok_computer and not ok_mobile:
            # Surface EVERY reason, not just the last platform's (PR #65) - and set it here
            # so all three callers get the same diagnosis without repeating the wording.
            action_result.update_summary({"skipped": "; ".join(skipped)})
            action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_ALL_PLATFORMS_FAILED.format("; ".join(skipped)))
            return phantom.APP_ERROR, None, skipped

        # FAIL CLOSED on an unprovable negative. A partial search that found SOMETHING is
        # still a useful positive answer, but "no device found" is only credible if every
        # platform was actually searched - otherwise it is indistinguishable from "we
        # could not look", and a containment playbook branching on 0 results would treat
        # a whole unreachable fleet as unmanaged.
        # This is not hypothetical: the computer endpoint is Pro v4 (#112), which returns
        # HTTP 404 on Jamf Pro versions that predate it (verified working on 11.30.1; absent on two
        # older instances - Jamf does not document the floor) while the v2 mobile query still succeeds
        # with 0 matches - previously yielding APP_SUCCESS + a confident "No device found".
        # A genuine no-match with BOTH platforms searched (skipped empty) stays a success.
        if not devices and skipped:
            action_result.update_summary({"skipped": "; ".join(skipped)})
            action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_SEARCH_INCONCLUSIVE.format("; ".join(skipped)))
            return phantom.APP_ERROR, None, skipped
        # Clear any APP_ERROR a skipped platform left on action_result, so the object agrees
        # with the status returned here (a caller propagating get_status() on the success path
        # would otherwise fail a successful action with a stale per-platform message).
        action_result.set_status(phantom.APP_SUCCESS)
        return phantom.APP_SUCCESS, devices, skipped

    def _query_platform(self, action_result, endpoint, params, normalizer, devices, skipped, label):
        """Run one platform's search. On success, append its normalized records to
        `devices` and return True. On failure, append a visible '<label>: <reason>'
        note to `skipped` and return False - without aborting the other platform.

        "Success" here means WE COULD ACTUALLY READ THE RESULT SET, not merely that the
        transport returned 2xx. `make_request` passes an empty 2xx through as
        (SUCCESS, None) and a non-JSON one as (SUCCESS, "<str>"), so a bare truthiness
        read would treat an unreadable body as "searched, zero matches" - manufacturing
        exactly the unprovable negative _search_devices' fail-closed rule exists to
        prevent (and `.get()` on a str body would raise). A body we can't interpret is
        therefore recorded as a SKIP so it feeds that rule, mirroring the
        `not isinstance(resp, dict)` guard every by-id read already enforces.

        Deliberately NOT requiring a `results` key: the v4 search schema
        (ComputerInventorySearchResultsV4) marks neither `results` nor `totalCount`
        required, so `{"totalCount": 0}` is a legitimate empty result set and must stay a
        successful search. The interpretable test is therefore "carries at least one of
        the two known keys", plus a contradiction check - a positive `totalCount` from
        which we extracted no records means we are reading the wrong wrapper (e.g. a
        renamed results key), which is unreadable rather than empty."""
        ret_val, body = self._client.make_request(endpoint, action_result, params=params)
        if phantom.is_fail(ret_val):
            skipped.append("{}: {}".format(label, action_result.get_message() or "query failed"))
            return False

        records, readable = JamfClient.read_search_results(body)
        if not readable:
            skipped.append(f"{label}: {consts.JAMF_ERR_SEARCH_BAD_RESPONSE.format(endpoint=endpoint)}")
            return False
        for record in records:
            devices.append(normalizer(record))
        return True

    @staticmethod
    def _normalize_mobile_detail(record):
        """Flatten a mobile-devices/detail record into the shared device-record shape
        (the same keys JamfClient._normalize_device emits). /detail nests fields under
        general/hardware/userAndLocation and keys the id as mobileDeviceId, so it can't
        go through the shared normalizer's flat mobile branch - but the output contract
        is identical, so playbooks see one consistent shape across the device actions."""
        general = record.get("general") or {}
        hardware = record.get("hardware") or {}
        user = record.get("userAndLocation") or {}
        device_id = record.get("mobileDeviceId") or record.get("id")
        return {
            "id": str(device_id) if device_id is not None else None,
            "type": consts.DEVICE_TYPE_MOBILE,
            # Read each field from BOTH the section and the top level: the /detail search
            # shape isn't 100% consistent about where these live (managementId in
            # particular has been observed top-level), so fall back defensively rather
            # than return null for a field that's actually present elsewhere.
            "udid": general.get("udid") or record.get("udid"),
            "management_id": record.get("managementId") or general.get("managementId"),
            "serial_number": hardware.get("serialNumber") or record.get("serialNumber"),
            "mac_address": hardware.get("wifiMacAddress") or record.get("wifiMacAddress"),
            "username": user.get("username") or None,
            "email": user.get("emailAddress") or None,
            "general": {"name": general.get("displayName") or record.get("name")},
        }

    def _handle_get_device(self, param):
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        device_type = param.get(consts.JAMF_PARAM_DEVICE_TYPE, consts.DEFAULT_DEVICE_TYPE)

        self.save_progress(consts.JAMF_PROGRESS_GET_DEVICE.format(id=device_id, device_type=device_type))
        ret_val, device = self._client.get_device(action_result, device_id, device_type)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        action_result.add_data(device)
        action_result.update_summary({"total": 1})
        return action_result.set_status(phantom.APP_SUCCESS, consts.JAMF_SUCC_GET_DEVICE)

    def _handle_get_configuration_profiles(self, param):
        """Investigate: list the configuration profiles installed on one device.

        device_type (computer | mobile, default computer) selects the endpoint, since
        computers and mobile devices live in separate Jamf ID namespaces. Returns one
        normalized profile record per profile, so playbooks get a consistent shape
        regardless of platform.
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        device_type = param.get(consts.JAMF_PARAM_DEVICE_TYPE, consts.DEFAULT_DEVICE_TYPE)

        self.save_progress(consts.JAMF_PROGRESS_GET_PROFILES.format(id=device_id, device_type=device_type))
        ret_val, profiles, note = self._client.get_configuration_profiles(action_result, device_id, device_type)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        for profile in profiles:
            action_result.add_data(profile)
        summary = {"total": len(profiles)}
        if note:
            # An unrecognized mobile structure — surface it, don't report a false "0".
            # Use a dedicated `note` key: `summary.skipped` means "a whole platform was
            # skipped (403)" everywhere else, so a per-record parse warning doesn't belong
            # there (anything filtering on `skipped` would otherwise see two meanings).
            summary["note"] = note
            self.save_progress(note)
        action_result.update_summary(summary)

        message = consts.JAMF_SUCC_GET_PROFILES.format(count=len(profiles))
        if note:
            message += f" ({note})"
        return action_result.set_status(phantom.APP_SUCCESS, message)

    def _handle_get_installed_applications(self, param):
        """Investigate: list the applications installed on one device.

        device_type (computer | mobile, default computer) selects the endpoint. Returns
        one normalized application record per app (name/version/bundle_id/type, plus
        computer path/size/update-available or mobile short_version), so playbooks get a
        consistent shape across platforms. Core to the malicious-file scenario: confirm
        whether a flagged app is present and gather version data for triage.
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        device_type = param.get(consts.JAMF_PARAM_DEVICE_TYPE, consts.DEFAULT_DEVICE_TYPE)

        self.save_progress(consts.JAMF_PROGRESS_GET_APPS.format(id=device_id, device_type=device_type))
        ret_val, apps, note = self._client.get_installed_applications(action_result, device_id, device_type)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        for app in apps:
            action_result.add_data(app)
        summary = {"total": len(apps)}
        if note:
            # Unrecognized mobile structure - surface it (own `note` key, not `skipped`
            # which means "a whole platform was skipped" elsewhere), don't report a false "0".
            summary["note"] = note
            self.save_progress(note)
        action_result.update_summary(summary)

        message = consts.JAMF_SUCC_GET_APPS.format(count=len(apps))
        if note:
            message += f" ({note})"
        return action_result.set_status(phantom.APP_SUCCESS, message)

    def _handle_get_device_by_serial(self, param):
        action_result = self.add_action_result(ActionResult(dict(param)))

        serial = (param.get(consts.JAMF_PARAM_SERIAL_NUMBER) or "").strip()
        if not serial:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_SERIAL)
        # Strip the RSQL string delimiter (") and wildcard metachar (*) before the value is
        # built into hardware.serialNumber=="..." - a stray " could break out of the quoted
        # value and inject a predicate; a stray * would broaden the match (same guard as the
        # name/username lookups). A serial has neither char legitimately.
        serial = serial.replace('"', "").replace("*", "")
        if not serial:  # input was only metacharacters -> would build a match-all filter
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_EMPTY_SEARCH_TERM.format("serial_number"))

        self.save_progress(consts.JAMF_PROGRESS_GET_DEVICE_BY_SERIAL.format(serial=serial))
        ret_val, devices, skipped = self._client.get_devices_by_serial(action_result, serial)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        for device in devices:
            action_result.add_data(device)
        summary = {"total": len(devices)}
        if skipped:
            summary["skipped"] = "; ".join(skipped)
        action_result.update_summary(summary)

        if devices:
            message = consts.JAMF_SUCC_GET_DEVICE_BY_SERIAL.format(count=len(devices), serial=serial)
        else:
            message = consts.JAMF_MSG_NO_MATCH_SERIAL.format(serial=serial)
        if skipped:
            message += " (skipped {})".format("; ".join(skipped))
        return action_result.set_status(phantom.APP_SUCCESS, message)

    def _handle_get_extension_attributes(self, param):
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        device_type = param.get(consts.JAMF_PARAM_DEVICE_TYPE, consts.DEFAULT_DEVICE_TYPE)

        self.save_progress(consts.JAMF_PROGRESS_GET_EA.format(id=device_id, device_type=device_type))
        ret_val, attributes = self._client.get_extension_attributes(action_result, device_id, device_type)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        for attribute in attributes:
            action_result.add_data(attribute)
        action_result.update_summary({"total": len(attributes)})
        return action_result.set_status(phantom.APP_SUCCESS, consts.JAMF_SUCC_GET_EA.format(count=len(attributes)))

    def _handle_get_local_user_accounts(self, param):
        """Investigate: list the local user accounts on a macOS computer.

        macOS-only (mobile has no local-accounts equivalent), so there's no device_type
        param - the input is a computer ID. Surfaces username + admin so a playbook can
        spot unexpected admin accounts in the compromised-user scenario.
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)

        self.save_progress(consts.JAMF_PROGRESS_GET_LOCAL_ACCOUNTS.format(id=device_id))
        ret_val, accounts = self._client.get_local_user_accounts(action_result, device_id)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        for account in accounts:
            action_result.add_data(account)
        action_result.update_summary({"total": len(accounts)})
        return action_result.set_status(phantom.APP_SUCCESS, consts.JAMF_SUCC_GET_LOCAL_ACCOUNTS.format(count=len(accounts)))

    def _handle_get_filevault_recovery_key(self, param):
        """Investigate (macOS-only): retrieve a computer's FileVault personal recovery key.

        SENSITIVE read. The recovery key IS returned in the result data (that is the action's
        purpose), but is deliberately kept OUT of the status message, summary, save_progress,
        and any debug log - playbooks should treat the `recovery_key` datapath as a secret
        (mask it / restrict role visibility). macOS-only: no device_type param (mobile has no
        FileVault). A 200 with no escrowed key is a clean success with a distinct message
        (FileVault off / key not escrowed), not an error.
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)

        # Note: progress/messages carry only the device id, never the key.
        self.save_progress(consts.JAMF_PROGRESS_GET_FILEVAULT.format(id=device_id))
        ret_val, record = self._client.get_filevault_recovery_key(action_result, device_id)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        action_result.add_data(record)
        # summary carries a non-secret presence flag, never the key itself.
        has_key = bool(record.get("recovery_key"))
        action_result.update_summary({"total": 1, "key_present": has_key})
        message = consts.JAMF_SUCC_GET_FILEVAULT.format(id=device_id) if has_key else consts.JAMF_SUCC_GET_FILEVAULT_NO_KEY.format(id=device_id)
        return action_result.set_status(phantom.APP_SUCCESS, message)

    # ----- contain: MDM commands (queued/async) -----
    def _handle_shut_down_device(self, param):
        """Contain: request a shut down for one device.

        Same path as restart device (#47): the Device Management Actions API, via
        send_device_action (Jamf Pro id -> serial -> exactly one Platform device -> POST
        shutdown). Reports the queued command UUID(s) - never a false "device shut down". The
        command is QUEUED; the device acts on its next check-in (it may be offline), and on
        mobile it must be supervised or the device rejects it.
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        device_type = (param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEFAULT_DEVICE_TYPE).lower()

        self.save_progress(consts.JAMF_PROGRESS_SHUT_DOWN.format(id=device_id, device_type=device_type))
        ret_val, uuids, management_id, platform_id = self._client.send_device_action(
            action_result, device_id, device_type, consts.DEVICE_ACTION_SHUT_DOWN
        )
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        # One row per queued command UUID; a null-UUID row if Jamf queued without returning
        # one, so a contain action never emits zero rows (matches restart device).
        rows = uuids or [None]
        for uuid in rows:
            action_result.add_data(
                {
                    "command_uuid": uuid,
                    "command_type": consts.JAMF_COMMAND_SHUT_DOWN_DEVICE,
                    "management_id": management_id,
                    "platform_device_id": platform_id,
                    "device_id": device_id,
                    "device_type": device_type,
                }
            )
        action_result.update_summary({"command_uuids": ", ".join(uuids) if uuids else "", "total": len(uuids)})

        if uuids:
            message = consts.JAMF_SUCC_SHUT_DOWN.format(id=device_id, device_type=device_type, uuids=", ".join(uuids))
        else:
            message = consts.JAMF_SUCC_SHUT_DOWN_NO_UUID.format(id=device_id, device_type=device_type)
        return action_result.set_status(phantom.APP_SUCCESS, message)

    def _handle_enable_lost_mode(self, param):
        """Contain (mobile-only): queue an Enable Lost Mode (ENABLE_LOST_MODE) MDM command.

        Lost Mode is an iOS/iPadOS *supervised* feature with no macOS equivalent, so this
        is mobile-only: device_type defaults to 'mobile' and an explicit non-mobile value
        is rejected up front (mirrors update inventory / get lost mode location). We require
        a message or a phone_number (Classic EnableLostMode rejects a command with neither; a
        footnote is extra text), so a call without one is rejected up front rather than sent.
        Sent as a Classic XML command (see JAMF_CLASSIC_MOBILE_COMMAND_ENDPOINT); reports
        the queued command UUID(s) - never "enabled" (the device acts on its next check-in;
        it may be offline).
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        device_type = str(param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEVICE_TYPE_MOBILE).strip().lower()
        if device_type != consts.DEVICE_TYPE_MOBILE:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_ENABLE_LOST_MODE_MOBILE_ONLY.format(device_type=device_type))

        # Build commandData from whichever lock-screen fields were supplied (skip blanks).
        # str()-coerce defensively (a non-string param can't crash .strip()). Require >=1
        # (an empty Lost Mode lock screen is pointless / rejected), so fail before queuing.
        message = str(param.get(consts.JAMF_PARAM_MESSAGE) or "").strip()
        phone_number = str(param.get(consts.JAMF_PARAM_PHONE_NUMBER) or "").strip()
        footnote = str(param.get(consts.JAMF_PARAM_FOOTNOTE) or "").strip()
        if not (message or phone_number):
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_LOST_MODE_NEEDS_FIELD)

        self.save_progress(consts.JAMF_PROGRESS_ENABLE_LOST_MODE.format(id=device_id, device_type=device_type))
        ret_val, uuids, management_id = self._client.enable_lost_mode(
            action_result, device_id, message=message, phone=phone_number, footnote=footnote
        )
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        # One row per queued command UUID; null-UUID fallback so a contain action never
        # emits zero rows (matches restart / shut down).
        rows = uuids or [None]
        for uuid in rows:
            action_result.add_data(
                {
                    "command_uuid": uuid,
                    "command_type": consts.JAMF_COMMAND_ENABLE_LOST_MODE,
                    "management_id": management_id,
                    "device_id": device_id,
                    "device_type": device_type,
                }
            )
        action_result.update_summary({"command_uuids": ", ".join(uuids) if uuids else "", "total": len(uuids)})

        if uuids:
            message = consts.JAMF_SUCC_ENABLE_LOST_MODE.format(id=device_id, device_type=device_type, uuids=", ".join(uuids))
        else:
            message = consts.JAMF_SUCC_ENABLE_LOST_MODE_NO_UUID.format(id=device_id, device_type=device_type)
        return action_result.set_status(phantom.APP_SUCCESS, message)

    def _handle_disable_lost_mode(self, param):
        """Correct (mobile-only): queue a Disable Lost Mode (DISABLE_LOST_MODE) MDM command.

        The recovery step that reverses enable lost mode (#45): once a supervised
        iOS/iPadOS device is recovered, take it out of Lost Mode (unlock, drop the
        lost-mode message, stop location reporting). Mobile-only - Lost Mode has no macOS
        equivalent - so device_type defaults to 'mobile' and a non-mobile value is rejected
        up front. Unlike enable, there are NO commandData fields. Rides the shared MDM
        engine: resolve the managementId, POST DISABLE_LOST_MODE to /pro/v2/mdm/commands, and report the
        queued command UUID(s) - never "disabled" (the device acts on its next check-in; it
        may be offline).
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        device_type = str(param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEVICE_TYPE_MOBILE).strip().lower()
        if device_type != consts.DEVICE_TYPE_MOBILE:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_DISABLE_LOST_MODE_MOBILE_ONLY.format(device_type=device_type))

        self.save_progress(consts.JAMF_PROGRESS_DISABLE_LOST_MODE.format(id=device_id, device_type=device_type))
        ret_val, uuids, management_id = self._client.send_mdm_command(
            action_result, device_id, device_type, consts.JAMF_COMMAND_DISABLE_LOST_MODE
        )
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        # One row per queued command UUID; null-UUID fallback so the action never emits
        # zero rows (matches enable lost mode / restart / shut down).
        rows = uuids or [None]
        for uuid in rows:
            action_result.add_data(
                {
                    "command_uuid": uuid,
                    "command_type": consts.JAMF_COMMAND_DISABLE_LOST_MODE,
                    "management_id": management_id,
                    "device_id": device_id,
                    "device_type": device_type,
                }
            )
        action_result.update_summary({"command_uuids": ", ".join(uuids) if uuids else "", "total": len(uuids)})

        if uuids:
            message = consts.JAMF_SUCC_DISABLE_LOST_MODE.format(id=device_id, device_type=device_type, uuids=", ".join(uuids))
        else:
            message = consts.JAMF_SUCC_DISABLE_LOST_MODE_NO_UUID.format(id=device_id, device_type=device_type)
        return action_result.set_status(phantom.APP_SUCCESS, message)

    def _handle_clear_passcode(self, param):
        """Contain (mobile-only): queue a Clear Passcode (CLEAR_PASSCODE) MDM command.

        CLEAR_PASSCODE removes the passcode/PIN on a supervised iOS/iPadOS device - the
        remote-unlock step in a lost/stolen or locked-out mobile scenario. A Mac has no
        equivalent clearable passcode via this MDM command, so this is mobile-only:
        device_type defaults to 'mobile' and an explicit non-mobile value is rejected up
        front (mirrors update inventory / enable lost mode / get lost mode location). Rides the
        shared MDM engine: resolve the managementId, POST CLEAR_PASSCODE to
        /pro/v2/mdm/commands with the device's escrowed unlockToken, and report the queued
        command UUID(s) - never "passcode cleared" (the device acts on its next check-in; it
        may be offline).
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        # device_type is optional (defaults to mobile). Reject any non-mobile value before
        # any API call: this command only has a mobile path. str()-coerce defensively so a
        # non-string param can't crash .lower(). (The client guards this too, but failing
        # here avoids even the device-lookup call.)
        device_type = str(param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEVICE_TYPE_MOBILE).strip().lower()
        if device_type != consts.DEVICE_TYPE_MOBILE:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_CLEAR_PASSCODE_MOBILE_ONLY.format(device_type=device_type))

        self.save_progress(consts.JAMF_PROGRESS_CLEAR_PASSCODE.format(id=device_id, device_type=device_type))
        ret_val, uuids, management_id = self._client.clear_passcode(action_result, device_id, device_type)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        # One row per queued command UUID; null-UUID fallback so a contain action never
        # emits zero rows (matches restart / shut down / enable lost mode).
        rows = uuids or [None]
        for uuid in rows:
            action_result.add_data(
                {
                    "command_uuid": uuid,
                    "command_type": consts.JAMF_COMMAND_CLEAR_PASSCODE,
                    "management_id": management_id,
                    "device_id": device_id,
                    "device_type": device_type,
                }
            )
        action_result.update_summary({"command_uuids": ", ".join(uuids) if uuids else "", "total": len(uuids)})

        if uuids:
            message = consts.JAMF_SUCC_CLEAR_PASSCODE.format(id=device_id, device_type=device_type, uuids=", ".join(uuids))
        else:
            message = consts.JAMF_SUCC_CLEAR_PASSCODE_NO_UUID.format(id=device_id, device_type=device_type)
        return action_result.set_status(phantom.APP_SUCCESS, message)

    def _handle_update_extension_attribute(self, param):
        """Correct (write): set/update one extension attribute's value on a device.

        Pairs with `get extension attributes` (#36): same device_type asymmetry and
        EA targeting. The attribute is identified by ea_id (its definition ID - the
        stable identifier both the computer Pro PATCH and the mobile Classic API
        accept); ea_name is optional and only echoed back for readability. A transport
        rejection (HTTP 4xx/5xx) fails the action, and the mobile Classic path also
        best-effort-rejects a 2xx that wraps an <errors> body (see the client) - so a
        write that didn't take isn't reported as success. The emitted value is the
        *requested* value (a successful 2xx is "accepted", not a confirmed read).
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        ea_id = (param.get(consts.JAMF_PARAM_EA_ID) or "").strip()
        if not ea_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_EA_ID)
        # value is required, but "" is a legitimate value (clears the attribute,
        # live-verified 2026-09-11 - see jamf_client.update_extension_attribute), so
        # only a missing key is an error - don't treat an empty string as missing.
        # (SOAR strips a blank param before this handler runs anyway, so this path
        # is currently unreachable in practice; kept for when that SOAR limitation
        # is worked around, e.g. via an explicit sentinel value.)
        if param.get(consts.JAMF_PARAM_VALUE) is None:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_VALUE)
        value = param.get(consts.JAMF_PARAM_VALUE)
        ea_name = param.get(consts.JAMF_PARAM_EA_NAME)
        device_type = (param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEFAULT_DEVICE_TYPE).lower()

        self.save_progress(consts.JAMF_PROGRESS_UPDATE_EA.format(id=device_id, device_type=device_type))
        ret_val, info = self._client.update_extension_attribute(action_result, device_id, ea_id, value, device_type=device_type, ea_name=ea_name)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        action_result.add_data(info)
        action_result.update_summary({"ea_id": info["ea_id"], "device_id": info["device_id"]})
        return action_result.set_status(
            phantom.APP_SUCCESS,
            consts.JAMF_SUCC_UPDATE_EA.format(device_type=info["device_type"], id=info["device_id"]),
        )

    def _handle_get_group_membership(self, param):
        """Investigate: return the Jamf groups (smart + static) a device belongs to.

        Lets a playbook confirm a device is already in a containment/quarantine group
        before acting, or verify an add/remove took effect. Group membership lives in
        the device's inventory-detail record and is returned uniformly for both device
        types - see _extract_group_memberships for the per-type key differences.
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        device_type = (param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEFAULT_DEVICE_TYPE).lower()

        self.save_progress(consts.JAMF_PROGRESS_GET_GROUP_MEMBERSHIP.format(id=device_id, device_type=device_type))
        ret_val, raw = self._client.get_device_detail(action_result, device_id, device_type)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        groups = self._extract_group_memberships(raw, device_id, device_type)
        for group in groups:
            action_result.add_data(group)
        action_result.update_summary({"total": len(groups)})
        return action_result.set_status(phantom.APP_SUCCESS, consts.JAMF_SUCC_GET_GROUP_MEMBERSHIP.format(count=len(groups)))

    def _handle_list_group_members(self, param):
        """Investigate: list the devices that are members of a group - the inverse of get
        group membership (#42 vs #38). Given a group (by id and/or name) + device_type, returns
        one row per member device. Lets a playbook enumerate a quarantine/containment group, or
        audit who's in a group. Reads the Classic group record (the only uniform path across
        smart/static - see JamfClient.list_group_members); the group's smart/static nature is
        surfaced as `smart_group` on each row + in the summary.
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        group_id = (param.get(consts.JAMF_PARAM_GROUP_ID) or "").strip()
        group_name = (param.get(consts.JAMF_PARAM_GROUP_NAME) or "").strip()
        if not group_id and not group_name:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_GROUP)
        device_type = (param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEFAULT_DEVICE_TYPE).lower()
        group_label = group_id or group_name

        self.save_progress(consts.JAMF_PROGRESS_LIST_GROUP_MEMBERS.format(device_type=device_type, group=group_label))
        ret_val, result = self._client.list_group_members(action_result, group_id or None, group_name or None, device_type)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        smart = result["is_smart"]
        resolved_id, resolved_name = result["group_id"], result["group_name"]
        for member in result["members"]:
            action_result.add_data(
                {
                    "device_id": member["device_id"],
                    "device_name": member["device_name"],
                    "serial_number": member["serial_number"],
                    "group_id": resolved_id,
                    "device_type": device_type,
                    "smart_group": smart,
                }
            )
        count = len(result["members"])
        dropped = result.get("dropped", 0)
        summary = {"total": count, "smart_group": smart, "group_name": resolved_name}
        if dropped:
            summary["dropped"] = dropped
        action_result.update_summary(summary)
        msg = consts.JAMF_SUCC_LIST_GROUP_MEMBERS.format(count=count, device_type=device_type, group=resolved_name or group_label)
        if dropped:  # never let a malformed-record undercount be silent
            msg += consts.JAMF_WARN_LIST_GROUP_MEMBERS_DROPPED.format(dropped=dropped)
        return action_result.set_status(phantom.APP_SUCCESS, msg)

    @staticmethod
    def _extract_group_memberships(raw, device_id, device_type):
        """Flatten the device's group memberships into one record per group.

        The two device types key this differently (computer side verified vs Jamf Pro
        API v11.x; mobile side empirically observed live - the top-level `groups`
        array isn't in the published MobileDeviceDetailsV2 spec, so re-verify if a
        future Jamf release changes the mobile payload):
          - computers (computers-inventory-detail): `groupMemberships`, smart flag
            `smartGroup`
          - mobile (mobile-devices/{id}/detail): `groups`, smart flag `smart`
        Both carry groupId/groupName. We read whichever array is present and normalize
        to one shape carrying the device id/type, so a playbook iterating over rows
        knows whose membership it is. Tolerates the section being absent (falls back
        to the other type's key) or empty (returns no rows). The empty-list case is
        kept distinct from absent via `is None` on purpose: a computer with
        `groupMemberships: []` is genuinely in no groups and must NOT fall through to
        a mobile `groups` key."""
        raw = raw if isinstance(raw, dict) else {}
        memberships = raw.get("groupMemberships")
        if memberships is None:
            memberships = raw.get("groups") or []
        rows = []
        for m in memberships:
            if not isinstance(m, dict):
                continue
            group_id = m.get("groupId")
            smart = m.get("smartGroup")
            if smart is None:
                smart = m.get("smart")
            rows.append(
                {
                    "group_id": str(group_id) if group_id is not None else None,
                    "group_name": m.get("groupName"),
                    "smart_group": smart,
                    "device_id": str(device_id),
                    "device_type": device_type,
                }
            )
        return rows

    def _handle_get_compliance_status(self, param):
        """Investigate: return a device's conditional-access / compliance status.

        device_type (computer | mobile, default computer) selects the endpoint, since
        computers and mobile devices live in separate Jamf ID namespaces. Returns one
        normalized record per compliance vendor (compliance_state UNKNOWN /
        NON_COMPLIANT / COMPLIANT, vendor, applicability), so a playbook can branch on
        whether a device is currently compliant before granting/denying access or
        escalating. An empty list means no compliance vendor applies to the device; an
        unresolvable device ID fails loudly as device-not-found (never a false "0").
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        device_type = param.get(consts.JAMF_PARAM_DEVICE_TYPE, consts.DEFAULT_DEVICE_TYPE)

        self.save_progress(consts.JAMF_PROGRESS_GET_COMPLIANCE.format(id=device_id, device_type=device_type))
        ret_val, records = self._client.get_compliance_status(action_result, device_id, device_type)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        for record in records:
            action_result.add_data(record)
        action_result.update_summary({"total": len(records)})
        return action_result.set_status(phantom.APP_SUCCESS, consts.JAMF_SUCC_GET_COMPLIANCE.format(count=len(records)))

    def _handle_get_lost_mode_location(self, param):
        """Investigate (mobile-only): return a mobile device's last Lost Mode GPS location.

        Given a Jamf Pro mobile device ID, returns the last known latitude/longitude (plus
        any altitude/speed/course/accuracy and the report timestamp) the device sent back
        while in Lost Mode - so a playbook responding to a lost/stolen-device alert can act
        on where it was last seen. The coordinates live only in the Classic API mobile
        record's Security section, so this is the connector's one Classic call.

        Mobile-only: there is no computer Lost Mode location. device_type is optional and
        defaults to 'mobile'; an explicit 'computer' is rejected with a clear message
        rather than silently doing the wrong thing. A device that simply isn't in Lost
        Mode / has no location is a clean success with has_location=False (not an error);
        a missing device IS an error. The Classic coordinate field names are inferred and
        unverified, so NO no-location result is reported as a confident "is not in Lost
        Mode": every such message carries the unverified-coordinates caveat (a reported
        location may be under a key we don't recognize on this Jamf version).
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        # device_type is optional (defaults to mobile). Reject any non-mobile value:
        # this action only has a mobile path, so a 'computer' request is a user error.
        # str()-coerce defensively so a non-string param can't crash .lower().
        device_type = str(param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEVICE_TYPE_MOBILE).lower()
        if device_type != consts.DEVICE_TYPE_MOBILE:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_LOST_MODE_MOBILE_ONLY.format(device_type=device_type))

        self.save_progress(consts.JAMF_PROGRESS_GET_LOST_MODE_LOCATION.format(id=device_id))
        ret_val, location = self._client.get_lost_mode_location(action_result, device_id)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        action_result.add_data(location)
        # Surface whether the device's Security section was even present (the honest
        # wrapper-presence flag, used only to pick a message - never to suppress the
        # caveat note). Safe-direction default: assume NOT present if the key is missing.
        section_present = location.get("security_section_present", False)
        action_result.update_summary({"has_location": location["has_location"], "security_section_present": section_present})

        # No confident negative while the Classic coordinate field names are unverified.
        # On a real device the normalizer now attaches a caveat note to EVERY no-location
        # result, so every no-location branch below carries the unverified-coords caveat;
        # the branch only picks the wording by context, it never claims a bare confident
        # "is NOT in Lost Mode".
        if location["has_location"]:
            message = consts.JAMF_SUCC_LOST_MODE_LOCATION.format(id=device_id)
        elif location["lost_mode_enabled"]:
            # Lost Mode IS flagged but no coordinates resolved. Do NOT say "hasn't reported
            # yet" - the coordinate keys are inferred, so a location may be under a key we
            # don't recognize on this Jamf version.
            message = consts.JAMF_MSG_LOST_MODE_NO_LOCATION_YET.format(id=device_id)
        elif not section_present:
            # No coordinates and the Security wrapper was absent from the Classic record.
            message = consts.JAMF_MSG_LOST_MODE_NO_SECURITY_SECTION.format(id=device_id)
        else:
            # Wrapper present, lost_mode_enabled resolved False, no coordinates: looks like
            # "not in Lost Mode", but stays caveated (the coordinate keys are inferred, so a
            # present location could be missed if the keys differ) - never a confident negative.
            message = consts.JAMF_MSG_NO_LOST_MODE_LOCATION.format(id=device_id)
        # Surface the per-record caveat note in the action message too (not only in a
        # datapath), mirroring how the profiles/apps handlers append summary.note - so the
        # unverified-coordinate caveat is visible in the action result message itself.
        note = location.get("note")
        if note:
            message += f" ({note})"
        return action_result.set_status(phantom.APP_SUCCESS, message)

    def _list_devices_one_platform(self, action_result, device_type, limit):
        """Shared by _handle_list_devices: page through one platform, tag each record's
        `type`, and (mobile only) mirror the top-level `name` into `general.name` so the
        shared Name column populates the same way computer records already do. Returns
        (ret_val, records_added); records_added is 0 on failure.
        """
        if device_type == consts.DEVICE_TYPE_COMPUTER:
            self.save_progress(consts.JAMF_PROGRESS_LIST_DEVICES.format(device_type="computers"))
            endpoint, extra_params = consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT, {"section": "GENERAL"}
        else:
            self.save_progress(consts.JAMF_PROGRESS_LIST_DEVICES.format(device_type="mobile devices"))
            endpoint, extra_params = consts.JAMF_MOBILE_DEVICES_ENDPOINT, None

        ret_val, records = self._client.get_paged(endpoint, action_result, limit=limit, params=extra_params)
        if phantom.is_fail(ret_val):
            return ret_val, 0

        added = 0
        for rec in records or []:
            rec["type"] = device_type
            if device_type == consts.DEVICE_TYPE_MOBILE:
                name = rec.get("name") or (rec.get("general") or {}).get("name")
                if name:
                    rec.setdefault("general", {})["name"] = name
            action_result.add_data(rec)
            added += 1
        return phantom.APP_SUCCESS, added

    def _handle_list_devices(self, param):
        """Investigate: enumerate the managed fleet (computers and/or mobile).

        device_type = computer | mobile | all (default all). Optional limit caps the
        total returned. Paging is handled by jamf_client.get_paged. In 'all' mode a
        mobile failure (e.g. a missing 'Read Mobile Devices' role) is non-fatal so it
        never sinks the computer list; when mobile was explicitly requested it's fatal.
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_type = (param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEVICE_TYPE_ALL).lower()
        if device_type not in (consts.DEVICE_TYPE_COMPUTER, consts.DEVICE_TYPE_MOBILE, consts.DEVICE_TYPE_ALL):
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_INVALID_LIST_TYPE.format(device_type=device_type))

        limit = param.get(consts.JAMF_PARAM_LIMIT)
        if limit in (None, ""):
            limit = None
        else:
            try:
                limit = int(limit)
            except (ValueError, TypeError):
                return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_INVALID_LIMIT)
            if limit <= 0:
                return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_INVALID_LIMIT)

        found = 0
        skipped = None  # in 'all' mode, why a non-fatal platform was left out (surfaced in the result)

        if device_type in (consts.DEVICE_TYPE_COMPUTER, consts.DEVICE_TYPE_ALL):
            ret_val, added = self._list_devices_one_platform(action_result, consts.DEVICE_TYPE_COMPUTER, limit)
            if phantom.is_fail(ret_val):
                return action_result.get_status()
            found += added

        # Mobile devices (respect any remaining limit)
        if device_type in (consts.DEVICE_TYPE_MOBILE, consts.DEVICE_TYPE_ALL):
            remaining = None if limit is None else max(0, limit - found)
            if remaining is None or remaining > 0:
                ret_val, added = self._list_devices_one_platform(action_result, consts.DEVICE_TYPE_MOBILE, remaining)
                if phantom.is_fail(ret_val):
                    if device_type == consts.DEVICE_TYPE_MOBILE:
                        return action_result.get_status()
                    # 'all' mode: don't let a mobile-side failure sink the computer
                    # list, but surface WHY in the result so the omission isn't silent
                    # (a missing 'Read Mobile Devices' role otherwise looks like "no
                    # mobile devices" instead of "couldn't read them").
                    skipped = "mobile: {}".format(action_result.get_message() or "listing failed")
                    self.save_progress(f"Mobile listing skipped ({skipped}).")
                else:
                    found += added

        summary = {"total": found}
        if skipped:
            summary["skipped"] = skipped
        action_result.update_summary(summary)

        message = consts.JAMF_SUCC_LIST_DEVICES.format(count=found)
        if skipped:
            message += f" ({skipped})"
        return action_result.set_status(phantom.APP_SUCCESS, message)

    def _handle_get_device_by_mac_address(self, param):
        """Investigate: resolve a network MAC address to its Jamf device record(s).

        Routes through the shared ``_search_devices`` (same as get device by name and
        by username — but NOT by serial, which has its own dual-platform search in
        ``JamfClient.get_devices_by_serial``; this docstring previously claimed serial
        shared this path, and that inaccuracy is what let a #114 fix miss the serial
        function). Computers filter on ``hardware.macAddress``, mobile on the ``/detail``
        ``wifiMacAddress``, and both come back in the one normalized device-record shape
        (serial, MAC, assigned user, ``management_id``). Partly best-effort across
        platforms — a denied mobile read is surfaced in ``summary.skipped`` rather than
        silently dropped, but a zero-result answer with any platform unsearchable fails
        rather than claiming the device is absent — and the result names the matched
        device(s) as evidence.

        LIMITATION (Jamf API, confirmed live 2026-06-16): computers-inventory rejects
        filtering by ``hardware.altMacAddress`` (HTTP 400). A Mac's Wi-Fi MAC is often the
        *alternate* interface, so only the primary MAC is server-side searchable.
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        # Jamf stores MACs uppercase and the RSQL == is case-sensitive, so normalize the
        # caller's input (a lowercase paste otherwise silently matches nothing).
        mac = (param.get("mac_address") or "").strip().upper()
        if not mac:
            return action_result.set_status(phantom.APP_ERROR, "Missing required parameter: 'mac_address'")
        # Strip the RSQL string delimiter (") and wildcard metachar (*) before building the
        # hardware.macAddress=="..." filter, so a crafted value can't break out of the quoted
        # value / broaden the match (same guard as the name/username/serial lookups). A MAC
        # has neither char legitimately.
        mac = mac.replace('"', "").replace("*", "")
        if not mac:  # input was only metacharacters -> would build a match-all filter
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_EMPTY_SEARCH_TERM.format("mac_address"))

        self.save_progress(consts.JAMF_PROGRESS_SEARCHING_DEVICES)
        ret_val, devices, skipped = self._search_devices(
            action_result,
            computer_filter=f'hardware.macAddress=="{mac}"',
            mobile_filter=f'wifiMacAddress=="{mac}"',
        )
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        names = []  # resolved device names — surfaced so it's clear WHICH device matched
        for device in devices:
            action_result.add_data(device)
            names.append((device.get("general") or {}).get("name") or "device id {}".format(device.get("id")))

        summary = {"total_devices": len(devices), "device_names": ", ".join(names)}
        if skipped:
            summary["skipped"] = "; ".join(skipped)
        action_result.update_summary(summary)

        if devices:
            message = "Found {} device(s) for MAC {}: {}".format(len(devices), mac, ", ".join(names))
        else:
            message = f"No devices found for MAC {mac}"
        if skipped:
            message += " (skipped {})".format("; ".join(skipped))
        return action_result.set_status(phantom.APP_SUCCESS, message)

    # ----- MDM commands (async: queued, not synchronous) -----
    def _handle_restart_device(self, param):
        """Contain: queue a restart (RESTART_DEVICE) MDM command for one device.

        The command is QUEUED, not executed - the device restarts on its next MDM
        check-in, so this reports the queued command UUID(s), not "device restarted"
        (it may be offline). Emits one data row per queued command UUID so a playbook can
        track the command's later status. Goes through the Device Management Actions API via
        send_device_action (Jamf Pro id -> serial -> exactly one Platform device -> POST).
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        device_type = (param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEFAULT_DEVICE_TYPE).lower()

        self.save_progress(consts.JAMF_PROGRESS_RESTART.format(id=device_id, device_type=device_type))
        ret_val, uuids, management_id, platform_id = self._client.send_device_action(
            action_result, device_id, device_type, consts.DEVICE_ACTION_RESTART
        )
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        # One row per queued command UUID. Jamf normally queues exactly one; if it
        # returned none (unexpected/version drift), still record that the command was
        # accepted, with a null UUID, rather than emitting zero rows (a silent "nothing
        # happened" on a containment action).
        rows = uuids or [None]
        for uuid in rows:
            action_result.add_data(
                {
                    "command_uuid": uuid,
                    "command_type": consts.JAMF_COMMAND_RESTART_DEVICE,
                    "management_id": management_id,
                    "platform_device_id": platform_id,
                    "device_id": device_id,
                    "device_type": device_type,
                }
            )
        action_result.update_summary({"command_uuids": ", ".join(uuids) if uuids else "", "total": len(uuids)})

        if uuids:
            message = consts.JAMF_SUCC_RESTART.format(id=device_id, device_type=device_type, uuids=", ".join(uuids))
        else:
            message = consts.JAMF_SUCC_RESTART_NO_UUID.format(id=device_id, device_type=device_type)
        return action_result.set_status(phantom.APP_SUCCESS, message)

    # ----- correct: queued MDM commands -----
    def _handle_update_inventory(self, param):
        """Correct (mobile-only): queue an inventory update (recon) command on a device.

        MOBILE-ONLY. UpdateInventory is only a valid command on the Classic API
        mobile-device commands endpoint; macOS recon is run on-device by the `jamf`
        binary via a policy, not as an MDM command - so device_type is optional,
        defaults to 'mobile', and an explicit 'computer' is rejected up front rather
        than silently doing the wrong thing (mirrors get lost mode location). This is
        an MDM-QUEUED command - Jamf delivers it on the device's next check-in, and the
        device may be offline - so on success the result reports the command was
        *queued*, not that inventory was updated. The data record carries status="queued" so a
        playbook can branch on it; no per-command UUID is surfaced (the Classic command response is not parsed).
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        # device_type is optional (defaults to mobile). Reject any non-mobile value
        # before any API call: this action only has a mobile path. str()-coerce
        # defensively so a non-string param can't crash .lower().
        device_type = str(param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEVICE_TYPE_MOBILE).lower()
        if device_type != consts.DEVICE_TYPE_MOBILE:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_UPDATE_INVENTORY_MOBILE_ONLY.format(device_type=device_type))

        self.save_progress(consts.JAMF_PROGRESS_UPDATE_INVENTORY.format(id=device_id, device_type=device_type))
        ret_val, data = self._client.update_inventory(action_result, device_id, device_type)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        data["status"] = "queued"  # NOT "updated": the device applies it on next check-in
        action_result.add_data(data)
        action_result.update_summary({"command": data["command"], "status": "queued"})
        return action_result.set_status(
            phantom.APP_SUCCESS,
            consts.JAMF_SUCC_UPDATE_INVENTORY.format(id=device_id, device_type=data["device_type"]),
        )

    def _handle_redeploy_management_framework(self, param):
        """Correct (computer-only): queue a redeploy of the Jamf management framework.

        Reinstalls the management framework on a Mac whose management has degraded - a
        remediation step before further policy/profile actions can succeed. Uses its own
        Pro endpoint (not the shared MDM-command engine), so there is no device_type
        branch: it is computer-only by nature (no mobile equivalent), and the endpoint
        404s on an unknown computer id. MDM-QUEUED (delivered on the device's next
        check-in), so the result reports the command was *queued* with its UUID, never
        "redeployed".
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)

        self.save_progress(consts.JAMF_PROGRESS_REDEPLOY_FRAMEWORK.format(id=device_id))
        ret_val, data = self._client.redeploy_management_framework(action_result, device_id)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        # On success the client guarantees a command_uuid (a UUID-less 2xx fails loudly there).
        action_result.add_data(data)
        action_result.update_summary({"total": 1, "command_uuid": data["command_uuid"]})
        return action_result.set_status(
            phantom.APP_SUCCESS,
            consts.JAMF_SUCC_REDEPLOY_FRAMEWORK.format(id=device_id, uuid=data["command_uuid"]),
        )

    def _handle_send_blank_push(self, param):
        """Correct: send a blank push to wake a device into checking in with Jamf.

        Often used to nudge a device before/after queuing other commands. The dedicated
        blank-push endpoint reports success per device via an errorUuids list; if this
        device's managementId comes back in that list the push errored, which we fail on
        so a playbook doesn't treat a failed wake as success.
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        device_type = (param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEFAULT_DEVICE_TYPE).lower()

        self.save_progress(consts.JAMF_PROGRESS_BLANK_PUSH.format(id=device_id, device_type=device_type))
        ret_val, errored, management_id = self._client.send_blank_push(action_result, device_id, device_type)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        action_result.add_data(
            {
                "management_id": management_id,
                "errored": errored,
                "device_id": device_id,
                "device_type": device_type,
            }
        )
        action_result.update_summary({"errored": errored})

        if errored:
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_BLANK_PUSH_FAILED.format(id=device_id, device_type=device_type),
            )
        return action_result.set_status(phantom.APP_SUCCESS, consts.JAMF_SUCC_BLANK_PUSH.format(id=device_id, device_type=device_type))

    def _handle_flush_mdm_commands(self, param):
        """Correct: flush a device's pending/failed MDM command queue.

        Clears a stuck command backlog that can block new commands from reaching the
        device (a common remediation step). `status` selects which commands to clear
        (Pending / Failed / Pending+Failed, default Pending+Failed). Classic-API-backed
        (the Jamf Pro API has no equivalent), but that's hidden inside the client.
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        device_type = (param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEFAULT_DEVICE_TYPE).lower()
        status = param.get(consts.JAMF_PARAM_FLUSH_STATUS) or consts.FLUSH_STATUS_DEFAULT
        if status not in consts.FLUSH_STATUS_VALUES:
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_INVALID_FLUSH_STATUS.format(status=status, allowed=", ".join(consts.FLUSH_STATUS_VALUES)),
            )

        self.save_progress(consts.JAMF_PROGRESS_FLUSH.format(status=status, id=device_id, device_type=device_type))
        ret_val, _ok = self._client.flush_command_queue(action_result, device_id, device_type, status)
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        action_result.add_data(
            {
                "device_id": device_id,
                "device_type": device_type,
                "status_flushed": status,
            }
        )
        action_result.update_summary({"status_flushed": status})
        return action_result.set_status(phantom.APP_SUCCESS, consts.JAMF_SUCC_FLUSH.format(status=status, id=device_id, device_type=device_type))

    # ----- contain: state-changing writes -----
    def _handle_add_to_static_group(self, param):
        """Contain: add a device to a STATIC group (issue #9).

        device_type (computer | mobile, default computer) selects the endpoint, since
        computers and mobile devices have separate group endpoints + ID namespaces. The
        target group is addressed by group_id and/or group_name (at least one required;
        group_id wins when both are given). The underlying client uses the Classic API's
        additive membership body, so an existing device isn't duplicated and other members
        aren't disturbed. A typical use: drop a compromised device into a quarantine group
        that's scoped to a restrictive profile.
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        group_id = (param.get(consts.JAMF_PARAM_GROUP_ID) or "").strip()
        group_name = (param.get(consts.JAMF_PARAM_GROUP_NAME) or "").strip()
        if not group_id and not group_name:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_GROUP)
        device_type = (param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEFAULT_DEVICE_TYPE).lower()

        # A human-readable handle on the group for the progress/result messages.
        group_label = group_id or group_name

        self.save_progress(consts.JAMF_PROGRESS_ADD_TO_STATIC_GROUP.format(device_type=device_type, device_id=device_id, group=group_label))
        ret_val, resolved = self._client.add_to_static_group(
            action_result, device_id, group_id=group_id or None, group_name=group_name or None, device_type=device_type
        )
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        # Surface the group identity the client RESOLVED (it backfills the numeric id from a
        # name lookup, and vice versa) rather than the raw input - so a by-name add still
        # carries the real group_id for the audit trail / downstream chaining.
        resolved = resolved or {}
        result_group_id = resolved.get("group_id") or (group_id or None)
        result_group_name = resolved.get("group_name") or (group_name or None)
        result_label = result_group_id or result_group_name
        action_result.add_data(
            {
                "device_id": device_id,
                "device_type": device_type,
                "group_id": result_group_id,
                "group_name": result_group_name,
                "action": "added",
            }
        )
        action_result.update_summary({"device_id": device_id, "group": result_label, "action": "added"})
        return action_result.set_status(
            phantom.APP_SUCCESS,
            consts.JAMF_SUCC_ADD_TO_STATIC_GROUP.format(device_type=device_type, device_id=device_id, group=result_label),
        )

    def _handle_remove_from_static_group(self, param):
        """Generic: remove a device from a STATIC group (issue #10) - the inverse of add to
        static group (#9).

        device_type (computer | mobile, default computer) selects the endpoint, since
        computers and mobile devices have separate group endpoints + ID namespaces. The target
        group is addressed by group_id and/or group_name (at least one required; group_id wins
        when both are given). The client uses the Classic API's deletive membership body and
        VERIFIES the removal by re-reading the group (so a 201 for a bad device id / smart group
        can't report a false "removed"); removing a device that isn't a member is a clean no-op
        success. A typical use: pull a device back out of a quarantine group once remediated.
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        group_id = (param.get(consts.JAMF_PARAM_GROUP_ID) or "").strip()
        group_name = (param.get(consts.JAMF_PARAM_GROUP_NAME) or "").strip()
        if not group_id and not group_name:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_GROUP)
        device_type = (param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEFAULT_DEVICE_TYPE).lower()

        group_label = group_id or group_name
        self.save_progress(consts.JAMF_PROGRESS_REMOVE_FROM_STATIC_GROUP.format(device_type=device_type, device_id=device_id, group=group_label))
        ret_val, resolved = self._client.remove_from_static_group(
            action_result, device_id, group_id=group_id or None, group_name=group_name or None, device_type=device_type
        )
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        # Surface the group identity the client RESOLVED (backfilled from a name lookup) rather
        # than the raw input - so a by-name removal still carries the real group_id for audit /
        # downstream chaining.
        resolved = resolved or {}
        result_group_id = resolved.get("group_id") or (group_id or None)
        result_group_name = resolved.get("group_name") or (group_name or None)
        result_label = result_group_id or result_group_name
        action_result.add_data(
            {
                "device_id": device_id,
                "device_type": device_type,
                "group_id": result_group_id,
                "group_name": result_group_name,
                "action": "removed",
            }
        )
        action_result.update_summary({"device_id": device_id, "group": result_label, "action": "removed"})
        return action_result.set_status(
            phantom.APP_SUCCESS,
            consts.JAMF_SUCC_REMOVE_FROM_STATIC_GROUP.format(device_type=device_type, device_id=device_id, group=result_label),
        )

    def _handle_set_recovery_lock(self, param):
        """Contain: queue a Set Recovery Lock (SET_RECOVERY_LOCK) MDM command on a Mac.

        COMPUTER-ONLY: Recovery Lock is a macOS (Apple Silicon) feature with no mobile
        equivalent, so an explicit non-computer device_type is rejected up front. Rides the
        shared send_mdm_command engine with an extra `newPassword` commandData field.

        An explicit `operation` (set | clear, default set) picks the intent rather than
        overloading the password's emptiness: ``set`` requires a `password` (the new
        recovery-lock password, stored in Jamf Pro); ``clear`` sends ``newPassword: ""`` to
        remove the lock and ignores the password field. This is deliberate - `password` can't
        be a required-empty-string "clear" because SOAR rejects a blank required parameter
        before the action runs (found in live testing), and an explicit operation also keeps
        the destructive clear a conscious choice rather than a stray-empty default.

        The command is QUEUED - the device applies it on its next check-in (it may be
        offline) - so this reports the queued command UUID(s), never a confirmed "lock set".
        The password is never written to the action result/summary/message/progress (it's a
        secret). NOTE: the manifest `password` param is `data_type: string`, not `password`:
        live testing showed SOAR 8.5 fails a password-type ACTION param before the handler
        runs (the set never executed), so string is used to keep the action functional - at
        the cost of the input not being masked in the UI. (SOAR stores an action's params in
        its run record regardless of masking, so the recommended pattern is to source the
        password from the vault / an upstream credential in a playbook, not type it by hand.)
        Revisit the masked type if a newer SOAR fixes password-type action params.
        """
        # Store a REDACTED copy of the params in the action result so the cleartext password
        # never lands in this connector's result record (action_result.parameter), which SOAR
        # persists. We still read the real value from the original `param` below to build the
        # command. (SOAR may retain the raw invocation in its own internal log - outside our
        # control - but our result record won't carry the secret.)
        safe_param = dict(param)
        if safe_param.get(consts.JAMF_PARAM_RECOVERY_PASSWORD):
            safe_param[consts.JAMF_PARAM_RECOVERY_PASSWORD] = consts.REDACTED
        action_result = self.add_action_result(ActionResult(safe_param))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        # Computer-only: reject any explicit non-computer device_type before any API call
        # (defaults to computer when omitted). str()-coerce so a non-string can't crash .lower().
        device_type = str(param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEVICE_TYPE_COMPUTER).lower()
        if device_type != consts.DEVICE_TYPE_COMPUTER:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_RECOVERY_LOCK_COMPUTER_ONLY.format(device_type=device_type))

        operation = str(param.get(consts.JAMF_PARAM_RECOVERY_OPERATION) or consts.RECOVERY_OP_SET).lower()
        if operation not in consts.RECOVERY_OP_VALUES:
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_RECOVERY_INVALID_OPERATION.format(operation=operation, allowed=", ".join(consts.RECOVERY_OP_VALUES)),
            )
        if operation == consts.RECOVERY_OP_CLEAR:
            password = ""  # clear: newPassword "" removes the lock; any supplied password is ignored
        else:
            # set: a password is required. Reject a missing/blank one rather than silently
            # sending "" (which would CLEAR the lock - the opposite of the intent). str()-coerce
            # for parity with the device_type/operation guards (a non-string can't reach the body).
            password = str(param.get(consts.JAMF_PARAM_RECOVERY_PASSWORD) or "")
            if not password:
                return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_RECOVERY_PASSWORD_REQUIRED)
        cleared = operation == consts.RECOVERY_OP_CLEAR

        self.save_progress(consts.JAMF_PROGRESS_SET_RECOVERY_LOCK.format(id=device_id))
        ret_val, uuids, management_id = self._client.send_mdm_command(
            action_result,
            device_id,
            device_type,
            consts.JAMF_COMMAND_SET_RECOVERY_LOCK,
            command_data={"newPassword": password},
        )
        if phantom.is_fail(ret_val):
            message = action_result.get_message() or ""
            if password and password in message:
                # A failure message quotes Jamf's reply; never let it echo the password back.
                action_result.set_status(phantom.APP_ERROR, message.replace(password, consts.REDACTED))
            return action_result.get_status()

        # One row per queued command UUID; a null-UUID row if Jamf queued without returning one
        # (never zero rows on a contain action). `cleared` records the intent (operation=clear);
        # the password itself is NOT stored in the result.
        rows = uuids or [None]
        for uuid in rows:
            action_result.add_data(
                {
                    "command_uuid": uuid,
                    "command_type": consts.JAMF_COMMAND_SET_RECOVERY_LOCK,
                    "management_id": management_id,
                    "device_id": device_id,
                    "device_type": device_type,
                    "cleared": cleared,
                }
            )
        action_result.update_summary({"command_uuids": ", ".join(uuids) if uuids else "", "total": len(uuids), "cleared": cleared})

        if uuids:
            message = consts.JAMF_SUCC_SET_RECOVERY_LOCK.format(id=device_id, uuids=", ".join(uuids))
        else:
            message = consts.JAMF_SUCC_SET_RECOVERY_LOCK_NO_UUID.format(id=device_id)
        return action_result.set_status(phantom.APP_SUCCESS, message)

    def _handle_lock_device(self, param):
        """Contain: queue a Lock Device (DEVICE_LOCK) MDM command for one device.

        Rides the shared MDM engine: resolve the device's managementId and POST
        DEVICE_LOCK to /pro/v2/mdm/commands - the command is QUEUED, so this reports the
        queued command UUID(s), never "locked" (the device applies it on next check-in; it
        may be offline).

        Computer vs mobile differ in how the device is unlocked afterward (the DeviceLockCommand
        field names are spec-verified vs Jamf Pro API v11.29.0; the 6-digit-PIN requirement is
        THIS connector's rule, grounded in macOS DeviceLock behavior - the Jamf spec types
        ``pin`` as a free, optional string. Computer path LIVE-VERIFIED through the gateway
        2026-10-22 (first on direct Jamf Pro 2026-06-22): a Mac locked and the surfaced PIN
        unlocked it; the mobile path is not yet live-run):
          - COMPUTER (macOS): locking a Mac sets a 6-digit PIN that is the ONLY way to unlock
            it. So `pin` is REQUIRED and validated as exactly 6 digits here, and the success
            message surfaces it PROMINENTLY (plus a `pin` data field) - an operator who loses
            it cannot unlock the Mac (Jamf does not return it in the command response; it can
            be re-read later via the view-device-lock-pin endpoint or the device's command
            history). The PIN is stored in the action's data/message/summary because surfacing
            it IS the action's purpose - unlike a recovery-lock password (a secret we redact),
            an unlock PIN the operator must keep is the deliverable.
          - MOBILE (iOS/iPadOS): no PIN - the device unlocks with its existing passcode; an
            optional `message`/`phone_number` is shown on the lock screen. A supplied `pin` is
            ignored for mobile (not applicable).
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        # str()-coerce so a non-string param can't crash .lower(); default computer (matches
        # restart/shut down).
        device_type = str(param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEFAULT_DEVICE_TYPE).strip().lower()
        # Reject an unknown device_type up front, so the PIN-requirement decision below is made
        # against a known-valid type (not "anything that isn't computer") rather than leaning on
        # the engine's later rejection as the only guard.
        if device_type not in (consts.DEVICE_TYPE_COMPUTER, consts.DEVICE_TYPE_MOBILE):
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_INVALID_DEVICE_TYPE.format(
                    device_type=device_type,
                    computer=consts.DEVICE_TYPE_COMPUTER,
                    mobile=consts.DEVICE_TYPE_MOBILE,
                ),
            )

        pin = str(param.get(consts.JAMF_PARAM_LOCK_PIN) or "").strip()
        message = str(param.get(consts.JAMF_PARAM_MESSAGE) or "").strip()
        phone_number = str(param.get(consts.JAMF_PARAM_PHONE_NUMBER) or "").strip()

        # Computer lock REQUIRES a valid 6-digit PIN (the unlock code). Reject up front rather
        # than queue an un-unlockable lock or rely on Jamf to invent one. Mobile ignores pin.
        is_computer = device_type == consts.DEVICE_TYPE_COMPUTER
        mobile_pin_ignored = False
        if is_computer:
            if not pin:
                return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_LOCK_PIN_REQUIRED)
            # isascii() guard: str.isdigit() is True for non-ASCII digits (Arabic-Indic,
            # fullwidth, superscripts) that Apple's keypad cannot accept - forwarding one as
            # the unlock code could brick the Mac, so require plain ASCII 0-9.
            if not (pin.isascii() and pin.isdigit() and len(pin) == consts.LOCK_PIN_LENGTH):
                return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_LOCK_PIN_INVALID.format(pin=pin))
        else:
            mobile_pin_ignored = bool(pin)  # a PIN was supplied, but a mobile lock doesn't use one
            pin = ""  # mobile: never send / surface a PIN

        self.save_progress(consts.JAMF_PROGRESS_LOCK_DEVICE.format(id=device_id, device_type=device_type))
        ret_val, uuids, management_id = self._client.lock_device(
            action_result,
            device_id,
            device_type,
            pin=pin or None,
            message=message or None,
            phone_number=phone_number or None,
        )
        if phantom.is_fail(ret_val):
            message = action_result.get_message() or ""
            if is_computer and consts.JAMF_WRITE_OUTCOME_UNKNOWN_MARKER in message:
                # The lock may have been queued: make sure the operator still has the PIN.
                note = consts.JAMF_LOCK_OUTCOME_UNKNOWN_PIN_NOTE.format(pin=pin, id=device_id)
                return action_result.set_status(phantom.APP_ERROR, message + note)
            return action_result.get_status()

        # One row per queued command UUID; a null-UUID row if Jamf queued without returning one
        # (never zero rows on a contain action - matches restart / shut down). The `pin` is
        # carried on the row for computers (empty for mobile) so a playbook can persist it.
        rows = uuids or [None]
        for uuid in rows:
            action_result.add_data(
                {
                    "command_uuid": uuid,
                    "command_type": consts.JAMF_COMMAND_DEVICE_LOCK,
                    "management_id": management_id,
                    "device_id": device_id,
                    "device_type": device_type,
                    "pin": pin,
                }
            )
        summary = {"command_uuids": ", ".join(uuids) if uuids else "", "total": len(uuids)}
        if is_computer:
            summary["pin"] = pin  # surface the unlock PIN in the summary too
        action_result.update_summary(summary)

        if is_computer:
            if uuids:
                message = consts.JAMF_SUCC_LOCK_DEVICE_COMPUTER.format(id=device_id, uuids=", ".join(uuids), pin=pin)
            else:
                message = consts.JAMF_SUCC_LOCK_DEVICE_COMPUTER_NO_UUID.format(id=device_id, pin=pin)
        else:
            if uuids:
                message = consts.JAMF_SUCC_LOCK_DEVICE_MOBILE.format(id=device_id, uuids=", ".join(uuids))
            else:
                message = consts.JAMF_SUCC_LOCK_DEVICE_MOBILE_NO_UUID.format(id=device_id)
            if mobile_pin_ignored:
                message += consts.JAMF_LOCK_MOBILE_PIN_IGNORED_NOTE
        return action_result.set_status(phantom.APP_SUCCESS, message)

    def _handle_send_custom_mdm_command(self, param):
        """Generic (state-changing): queue ANY Apple MDM command type against one device.

        The escape hatch for command types this connector has no dedicated action for - it
        POSTs an arbitrary commandType (validated against the MdmCommandType enum) to
        /pro/v2/mdm/commands via the shared send_mdm_command engine. The command is QUEUED,
        not executed (async, the device may be offline), so the result reports the queued
        command UUID(s), never a past-tense "done".

        Safety design (THIS connector's policy, NOT a Jamf rule - a decided two-tier gate):
          - command_type is validated against the enum (an unknown/typo'd value is rejected
            up front, no API call) - we never silently forward an arbitrary string.
          - A BLOCKED command_type (ERASE_DEVICE) is rejected outright, before the confirm-gate,
            so even confirm=true cannot send it here - the irreversible wipe must go through the
            dedicated wipe action (#7), which has wipe-specific safeguards.
          - A confirm-gated command_type (the passcode/restrictions clears, account
            deletion/logout, the auto-admin password reset, and the forced shutdown/restart)
            requires an explicit truthy `confirm`, else it is rejected. BLOCKED and gated are
            disjoint sets.
          - command_data, if supplied, is parsed here from a JSON string and MUST be a JSON
            object (dict); invalid JSON or a non-object is rejected loudly. It is passed to
            the engine as extra commandData fields (commandType always wins, so a caller
            can't override it).
        Turned off in this version by team decision (JAMF_GATEWAY_UNAVAILABLE_ACTIONS), so
        handle_action() rejects this action before it runs.
        """
        # Store a copy of the params with any secret keys inside command_data redacted, so a
        # password/pin an operator puts in the generic command_data never lands in cleartext in
        # the run record (action_result.parameter). The real value is still read from `param`
        # below to build/send the command (mirrors set_recovery_lock's redaction).
        action_result = self.add_action_result(ActionResult(self._redact_custom_command_param(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)
        device_type = str(param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEFAULT_DEVICE_TYPE).strip().lower()

        # command_type is required; normalize to upper-case (the enum is upper-case) so a
        # lower/mixed-case input still matches a real command rather than being rejected.
        command_type = str(param.get(consts.JAMF_PARAM_COMMAND_TYPE) or "").strip().upper()
        if not command_type:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_CUSTOM_COMMAND_REQUIRED)

        # command_data is optional. SOAR passes it as a string; parse it here and require a
        # JSON object - fail loudly on invalid JSON or a non-object (a list / scalar can't be
        # commandData fields). An empty/blank value means "no extra fields".
        command_data = None
        raw_command_data = param.get(consts.JAMF_PARAM_COMMAND_DATA)
        if isinstance(raw_command_data, dict):
            command_data = raw_command_data  # already-parsed (defensive; SOAR normally sends a string)
        elif raw_command_data is not None and str(raw_command_data).strip():
            try:
                command_data = json.loads(str(raw_command_data))
            except ValueError as e:
                return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_CUSTOM_COMMAND_DATA_INVALID_JSON.format(detail=e))
            if not isinstance(command_data, dict):
                return action_result.set_status(
                    phantom.APP_ERROR,
                    consts.JAMF_ERR_CUSTOM_COMMAND_DATA_NOT_OBJECT.format(kind=type(command_data).__name__),
                )

        confirm = self._is_truthy(param.get(consts.JAMF_PARAM_CONFIRM))

        self.save_progress(consts.JAMF_PROGRESS_CUSTOM_COMMAND.format(command=command_type, id=device_id, device_type=device_type))
        ret_val, uuids, management_id = self._client.send_custom_mdm_command(
            action_result,
            device_id,
            device_type,
            command_type,
            command_data=command_data,
            confirm=confirm,
        )
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        # One row per queued command UUID; a null-UUID fallback row so the action never emits
        # zero rows (matches restart / lock / disable lost mode).
        rows = uuids or [None]
        for uuid in rows:
            action_result.add_data(
                {
                    "command_uuid": uuid,
                    "command_type": command_type,
                    "management_id": management_id,
                    "device_id": device_id,
                    "device_type": device_type,
                }
            )
        action_result.update_summary({"command_uuids": ", ".join(uuids) if uuids else "", "total": len(uuids)})

        if uuids:
            message = consts.JAMF_SUCC_CUSTOM_COMMAND.format(command=command_type, id=device_id, device_type=device_type, uuids=", ".join(uuids))
        else:
            message = consts.JAMF_SUCC_CUSTOM_COMMAND_NO_UUID.format(command=command_type, id=device_id, device_type=device_type)
        return action_result.set_status(phantom.APP_SUCCESS, message)

    @staticmethod
    def _redact_early_exit_param(param):
        """Return a copy of `param` safe to persist when handle_action() rejects an action
        before its handler runs (gated action / invalid path ID / dot-segment group_name).

        These pre-dispatch exits build their own ActionResult and never reach a handler, so a
        handler's own redaction (the recovery-lock password scrub, _redact_custom_command_param
        for command_data) never fires - do both here so no early exit can persist a cleartext
        secret into action_result.parameter regardless of which action tripped it.
        """
        safe = JamfConnector._redact_custom_command_param(param)
        if safe.get(consts.JAMF_PARAM_RECOVERY_PASSWORD):
            safe[consts.JAMF_PARAM_RECOVERY_PASSWORD] = consts.REDACTED
        return safe

    @staticmethod
    def _redact_custom_command_param(param):
        """Return a copy of the send-custom-command params safe to persist in the run record.

        command_data is arbitrary caller JSON that can carry secrets (e.g. {"newPassword": ...}
        for the password-setting command types). Redact known secret keys (case-insensitive),
        recursing into nested dicts/lists so a secret nested one level down is caught too. If
        command_data isn't a JSON object (invalid JSON / list / scalar), redact the whole value
        rather than risk persisting a secret in an unparsed blob - the handler rejects such
        input loudly anyway, using the real (unredacted) param.
        """
        safe = dict(param)
        raw = safe.get(consts.JAMF_PARAM_COMMAND_DATA)
        if raw is None or not str(raw).strip():
            return safe
        try:
            parsed = raw if isinstance(raw, dict) else json.loads(str(raw))
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            safe[consts.JAMF_PARAM_COMMAND_DATA] = json.dumps(JamfConnector._redact_secrets(parsed))
        else:
            safe[consts.JAMF_PARAM_COMMAND_DATA] = consts.REDACTED
        return safe

    @staticmethod
    def _redact_secrets(obj):
        """Recursively redact values under a known secret key (case-insensitive) anywhere in a
        nested dict/list structure; leave everything else intact."""
        if isinstance(obj, dict):
            return {
                k: (consts.REDACTED if str(k).lower() in consts.JAMF_SECRET_COMMAND_DATA_KEYS else JamfConnector._redact_secrets(v))
                for k, v in obj.items()
            }
        if isinstance(obj, list):
            return [JamfConnector._redact_secrets(v) for v in obj]
        return obj

    @staticmethod
    def _is_truthy(value):
        """Interpret a SOAR bool/string confirm param as a boolean. SOAR may hand a real bool
        or a string ('true'/'yes'/'1'); treat the usual truthy strings as True, everything
        else (incl. None / 'false' / '0' / '') as False."""
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "yes", "1")

    def _handle_wipe_device(self, param):
        """Correct: queue an Erase Device (ERASE_DEVICE) MDM command - a DESTRUCTIVE,
        IRREVERSIBLE factory wipe (#7). POSTs to the per-platform Pro erase endpoint
        (JAMF_*_ERASE_ENDPOINT) - QUEUED, so this reports the queued
        command UUID, never "wiped" (the device erases on next check-in).

        Because the wipe is irreversible, this action has a CONFIRMATION GATE unique to it: the
        `confirm` parameter must EXACTLY equal the target `device_id`, else the action is
        rejected up front with NO API call - a deliberate guard against a fat-finger / mis-fired
        playbook erasing the wrong (or any) device. Per-platform options are forwarded only for
        the matching device_type: COMPUTER takes an optional `pin` (legacy Macs); MOBILE takes
        optional `preserve_data_plan` / `disallow_proximity_setup`. `obliteration_behavior` has
        no gateway equivalent, so a computer wipe that sets it is rejected (never silently
        erased with a different behavior than asked for). The supplied erase `pin` IS surfaced (computer row + summary
        + a message note) - a legacy Mac requires it to reinstall macOS after the wipe.
        """
        action_result = self.add_action_result(ActionResult(dict(param)))

        device_id = (param.get(consts.JAMF_PARAM_DEVICE_ID) or "").strip()
        if not device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_DEVICE_ID)

        # CONFIRMATION GATE (wipe-only): confirm must equal device_id, checked BEFORE anything
        # else touches the API. Strip both so trailing whitespace can't block a real match.
        confirm = (param.get(consts.JAMF_PARAM_CONFIRM) or "").strip()
        if confirm != device_id:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_WIPE_NOT_CONFIRMED.format(device_id=device_id))

        device_type = str(param.get(consts.JAMF_PARAM_DEVICE_TYPE) or consts.DEFAULT_DEVICE_TYPE).strip().lower()
        if device_type not in (consts.DEVICE_TYPE_COMPUTER, consts.DEVICE_TYPE_MOBILE):
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_INVALID_DEVICE_TYPE.format(
                    device_type=device_type,
                    computer=consts.DEVICE_TYPE_COMPUTER,
                    mobile=consts.DEVICE_TYPE_MOBILE,
                ),
            )
        is_computer = device_type == consts.DEVICE_TYPE_COMPUTER

        # Per-platform options - forward only those valid for the resolved device_type, so a
        # mobile option on a computer (or vice versa) is simply not sent. NOTE: the erase `pin`
        # is NOT format-validated (unlike lock #6's mandatory 6-digit unlock PIN) - it's
        # optional, only legacy Macs use it, and the device is being destroyed regardless, so a
        # malformed value can't make things worse.
        pin = None
        preserve_data_plan = disallow_proximity = None
        if is_computer:
            pin = str(param.get(consts.JAMF_PARAM_ERASE_PIN) or "").strip() or None
            obliteration = str(param.get(consts.JAMF_PARAM_OBLITERATION_BEHAVIOR) or "").strip()
            if obliteration:
                return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_WIPE_OBLITERATION_UNSUPPORTED.format(value=obliteration[:64]))
        else:
            # Forward the real tri-state (None = omit, True/False = send explicitly) so the
            # handler and client agree - the client sends any value that `is not None`. Coerce
            # to a real bool (a SOAR boolean param arrives as one) without conflating an
            # explicit False with "unset".
            pdp = param.get(consts.JAMF_PARAM_PRESERVE_DATA_PLAN)
            dps = param.get(consts.JAMF_PARAM_DISALLOW_PROXIMITY_SETUP)
            preserve_data_plan = bool(pdp) if pdp is not None else None
            disallow_proximity = bool(dps) if dps is not None else None

        self.save_progress(consts.JAMF_PROGRESS_WIPE_DEVICE.format(device_type=device_type, id=device_id))
        ret_val, uuids, management_id = self._client.wipe_device(
            action_result,
            device_id,
            device_type,
            pin=pin,
            preserve_data_plan=preserve_data_plan,
            disallow_proximity_setup=disallow_proximity,
        )
        if phantom.is_fail(ret_val):
            return action_result.get_status()

        # One row per queued UUID; a null-UUID row if Jamf queued without returning one (never
        # zero rows - same row/UUID shape as the other MDM-command actions). The supplied erase
        # `pin` rides every row (empty for mobile / when none given) for a uniform row shape; a
        # legacy Mac needs it post-wipe, so it's surfaced rather than dropped.
        pin_out = pin or ""
        rows = uuids or [None]
        for uuid in rows:
            action_result.add_data(
                {
                    "command_uuid": uuid,
                    "command_type": consts.JAMF_COMMAND_ERASE_DEVICE,
                    "management_id": management_id,
                    "device_id": device_id,
                    "device_type": device_type,
                    "pin": pin_out,
                }
            )
        summary = {"command_uuids": ", ".join(uuids) if uuids else "", "total": len(uuids)}
        if pin:
            summary["pin"] = pin  # surface the erase PIN (legacy Mac needs it to return to service)
        action_result.update_summary(summary)
        if uuids:
            message = consts.JAMF_SUCC_WIPE_DEVICE.format(device_type=device_type, id=device_id, uuids=", ".join(uuids))
        else:
            message = consts.JAMF_SUCC_WIPE_DEVICE_NO_UUID.format(device_type=device_type, id=device_id)
        if pin:  # prominent PIN note - it's the post-wipe macOS-reinstall code on legacy Macs
            message += consts.JAMF_WIPE_PIN_NOTE.format(pin=pin)
        return action_result.set_status(phantom.APP_SUCCESS, message)

    def finalize(self):
        if self._client is not None:
            self._client.cleanup()
        self.save_state(self._state)
        return phantom.APP_SUCCESS


def main():
    """Developer-local test harness: run one action from a test JSON file outside SOAR."""
    import argparse
    import getpass
    import os
    import sys

    import requests

    argparser = argparse.ArgumentParser()
    argparser.add_argument("input_test_json", help="Input Test JSON file")
    argparser.add_argument("-u", "--username", help="username", required=False)
    argparser.add_argument(
        "-p",
        "--password-insecure",
        dest="password",
        help="SOAR platform login password for local test-JSON runs only. Visible in shell "
        "history and ps output — never use with production SOAR credentials.",
        required=False,
    )
    argparser.add_argument("-v", "--verify", action="store_true", help="verify", required=False, default=False)
    args = argparser.parse_args()

    session_id = None
    username = args.username
    password = args.password
    verify = args.verify

    if username is not None and password is None:
        password = getpass.getpass("Password: ")

    csrftoken = None
    headers = None
    if username and password:
        login_url = BaseConnector._get_phantom_base_url() + "login"
        try:
            r = requests.get(login_url, verify=verify, timeout=consts.DEFAULT_TIMEOUT)
            csrftoken = r.cookies["csrftoken"]
            data = {"username": username, "password": password, "csrfmiddlewaretoken": csrftoken}
            headers = {"Cookie": f"csrftoken={csrftoken}", "Referer": login_url}
            r2 = requests.post(login_url, verify=verify, data=data, headers=headers, timeout=consts.DEFAULT_TIMEOUT)
            session_id = r2.cookies["sessionid"]
        except Exception as e:
            print(f"Unable to get a session id from the platform. Error: {e}")
            sys.exit(1)

    # Developer-local test utility (standard SOAR connector harness). Nothing in the app's runtime
    # call chain reaches main(): SOAR loads this module and calls its handlers directly. The path
    # comes from whoever types the command, so as a guard rail it must resolve inside their home
    # directory. Keep test JSONs (they hold credentials) out of the repo working tree.
    resolved = os.path.realpath(args.input_test_json)
    home_dir = os.path.realpath(os.path.expanduser("~"))
    if not resolved.startswith(home_dir + os.sep):
        print(f"Input test JSON {args.input_test_json!r} must be inside {home_dir}")
        sys.exit(1)

    with open(resolved) as f:  # NOSONAR - python:S8707 / pythonsecurity:S8707: local-only dev harness, path confined to $HOME above
        in_json = json.loads(f.read())

    connector = JamfConnector()
    connector.print_progress_message = True

    if session_id is not None:
        in_json["user_session_token"] = session_id
        connector._set_csrf_info(csrftoken, headers["Referer"])

    ret_val = connector._handle_action(json.dumps(in_json), None)
    print(json.dumps(json.loads(ret_val), indent=4))
    sys.exit(0)


if __name__ == "__main__":
    main()
