# Copyright (c) 2026 Jamf Software, LLC

"""Constants for the Jamf Pro SOAR connector: endpoints, config keys, messages."""

# --- App identity / outbound User-Agent ---
# JAMF_APP_VERSION must stay in lockstep with jamf.json "app_version" (a manifest-
# contract test guards this). The User-Agent mirrors the Jamf Pro Splunk add-on's
# "splunkbase_<product>/<version>" convention so Jamf's API-gateway "Add On version
# frequency" dashboard can count Splunk SOAR connector adoption alongside the add-on.
# The connector appends " soar/<action>" at request time when the action is known.
JAMF_APP_VERSION = "2.0.0"
JAMF_USER_AGENT_PRODUCT = "splunkbase_soar-jamf-connector"
JAMF_USER_AGENT = f"{JAMF_USER_AGENT_PRODUCT}/{JAMF_APP_VERSION}"

# --- Jamf Platform API Gateway (auth + routing) ---
# Every call goes through the regional gateway, https://{region}.api.jamfcloud.com, and
# carries the tenant UUID in X-Tenant-Id (missing -> 400 REQUEST_CONTEXT_NOT_PROVIDED,
# wrong -> 404 ENVIRONMENT_NOT_FOUND, or 403 OWNERSHIP_FORBIDDEN for another org's tenant). The tenant can't be discovered from the token, so it
# is an asset config field. Live-verified on the EU test tenant, 2026-10-13..15.
JAMF_GATEWAY_URL_TEMPLATE = "https://{region}.api.jamfcloud.com"
JAMF_GATEWAY_REGIONS = ("us", "eu", "apac")
JAMF_TENANT_HEADER = "X-Tenant-Id"
# OAuth 2.0 client credentials (a Jamf Account > Integrations client; username/password is
# not supported). Tokens are opaque, last 900s, have no refresh and are region-locked. Do
# not send `scope` - an empty `scope=` is rejected with 400 invalid_scope.
JAMF_TOKEN_ENDPOINT = "/auth/token"

# --- Jamf Pro API endpoints (Pro-first) ---
# Gateway routing: the Jamf Pro API (/api/... on a Jamf Pro host) is served under /pro/...
# and the Classic API (JSSResource/...) under /proclassic/..., with the same version
# segments. tests/test_endpoint_versions.py fails if an *_ENDPOINT uses any other prefix.
# The gateway answers 403 BAD_PERMISSIONS (not 404) for a route it doesn't serve, so a new
# endpoint must be checked against the platform-api specs, not just the Jamf Pro ones.
# Lightweight authenticated read used by Test Connectivity:
JAMF_VERSION_ENDPOINT = "/pro/v1/jamf-pro-version"
# Device lookups (investigate actions).
#
# COMPUTER INVENTORY IS ON v4 (#112). Keep it there; tests/test_endpoint_versions.py fails
# if these regress to an older version.
#
#   * SPEC (jamf-developer MCP, 2026-07-30): these paths are published at **v4 only**.
#     GET /v1/computers-inventory-detail/{id} -> "Method GET not found for path"; a
#     search-endpoints sweep for `computers-inventory` returns 15 paths, all v4.
#   * The v4 contract is identical FOR EVERYTHING THIS CONNECTOR USES (v4 does deprecate
#     three fields, none of which the normalizers read): same `filter`
#     (RSQL) / `section` / `page` / `page-size` params, same {totalCount, results[]} wrapper,
#     the same field names the normalizers read, and a byte-identical PATCH body
#     (ComputerInventoryUpdateRequest). This was a version-string change, not a re-map.
#   * LIVE-VERIFIED on **Jamf Pro 11.30.1** (2026-07-31): 13 of the 14 directly-affected
#     actions ran green against v4, plus the MDM management-id resolution path. The ONE
#     exception is `update extension attribute` - the only WRITE among them - because the
#     test tenant has no EA definitions. Its merge-vs-replace question (jamf_client.py)
#     was subsequently CLOSED: the write is live-verified on 11.30.1 and the PATCH MERGES by
#     definitionId (writing one EA leaves the device's others intact), so no read-modify-write
#     is needed. See the update_extension_attribute docstring for the two gaps that remain.
#
# MINIMUM VERSION: **Jamf Pro 11.30**. v4 does NOT exist on older instances - it 404s (with
# Jamf's own error envelope and an EMPTY `errors: []`, which is the tell) on two older fleet
# tenants where v1 still serves fine. The floor is sourced, not inferred: Jamf's API changelog
# (developer.jamf.com/jamf-pro/changelog) records computer inventory moving v3 -> v4 in
# **11.30**, which matches what we measured. We have live-verified 11.30.1 specifically;
# 11.30.0 was not tested, so if a customer reports a v4 404 on 11.30.0 that is worth a look
# before assuming it is our bug. Note 11.30.1 still answers on v1/v2/v3/v4 alike - Jamf keeps
# deprecated versions serving after deprecation (Jamf's API owners put the window at about a
# year - per Alec Quinn and a Jamf support case, NOT stated on the changelog pages) - so a
# revert stays possible, though not indefinitely.
# v4 is the deliberate choice (Jamf Cloud auto-upgrades customers, and Jamf's own API owners
# recommended v4 over building on a version we would have to migrate off within the year).
# See #112 and the Decisions Log.
JAMF_COMPUTERS_INVENTORY_ENDPOINT = "/pro/v4/computers-inventory"  # Pro v4, RSQL filter + sections
JAMF_MOBILE_DEVICES_DETAIL_ENDPOINT = "/pro/v2/mobile-devices/detail"  # Pro v2, RSQL filter
# Single-device GET by Jamf ID (get device, #3). Computer detail is sectioned
# (general/hardware/userAndLocation/...); the basic mobile endpoint is flat and,
# unlike .../detail, exposes managementId at the top level - the UUID later
# MDM-command actions target.
JAMF_COMPUTER_INVENTORY_DETAIL_ENDPOINT = "/pro/v4/computers-inventory-detail/{id}"
JAMF_MOBILE_DEVICE_ENDPOINT = "/pro/v2/mobile-devices/{id}"
# Per-device mobile detail-by-id. Unlike the basic mobile endpoint, .../detail
# carries the extensionAttributes array (#36); a top-level `groups` array (group
# membership, #38; smart flag `smart` - observed live, not in the published spec);
# and, nested under the platform sub-object (ios/tvos/watchos/visionos) keyed by
# `type`, both configurationProfiles (#35) and applications (#39).
JAMF_MOBILE_DEVICE_DETAIL_ENDPOINT = "/pro/v2/mobile-devices/{id}/detail"
# get compliance status (#34): conditional-access device-compliance-information, keyed
# by Jamf device ID. The computer and mobile responses share the same shape (an array of
# DeviceComplianceInformation records); only the path segment differs, so device_type
# just selects which segment. Verified vs Jamf Pro API v11.28.0.
JAMF_COMPUTER_COMPLIANCE_ENDPOINT = "/pro/v1/conditional-access/device-compliance-information/computer/{id}"
JAMF_MOBILE_COMPLIANCE_ENDPOINT = "/pro/v1/conditional-access/device-compliance-information/mobile/{id}"
# update extension attribute (#12, state-changing write). Computer EA values are
# set on the Pro PATCH (JSON, EA keyed by definitionId, value under general.
# extensionAttributes - matching how #36 reads computer EAs). Mobile has NO Pro
# per-device EA value write (the /pro/v1/mobile-device-extension-attributes/{id} PUT
# updates the EA *definition*, not a device's value), so per the Jamf "Creating and
# Populating Values" guide the mobile value update uses the Classic API PUT (XML body,
# EA keyed by id) via JAMF_CLASSIC_MOBILE_DEVICE_ENDPOINT, defined in the Classic block
# below (shared with #41). Endpoints/request bodies spec-verified vs Jamf Pro API
# v11.28.0. The COMPUTER path is LIVE-VERIFIED on Jamf Pro 11.30.1 (2026-07-31) and the
# PATCH merges by definitionId; both paths, incl. the MOBILE (Classic XML) one, are
# live-verified with read-back through the gateway (2026-10-15).
# get configuration profiles (#35): request the CONFIGURATION_PROFILES section off
# computer inventory-detail (top-level array); the platform keys for mobile profiles.
CONFIGURATION_PROFILES_SECTION = "CONFIGURATION_PROFILES"
# get local user accounts (#40): the inventory-detail section carrying a computer's
# local accounts (top-level `localUserAccounts` array). macOS-only - mobile has no equivalent.
LOCAL_USER_ACCOUNTS_SECTION = "LOCAL_USER_ACCOUNTS"
# get FileVault recovery key (#37): macOS-only. Returns the ComputerInventoryFileVault record
# (personalRecoveryKey + encryption state/validity). Its own endpoint - NOT a section read.
# The endpoint path + ComputerInventoryFileVault schema are spec-verified vs Jamf Pro API
# v11.29.0 (re-verified on v4 2026-07-30, #112 - same ComputerInventoryFileVault schema); the
# gateway capability is disk-encryption-recovery-key:read (NOT devices:read). The route and the
# 404-on-no-FileVault-record behaviour are live-verified through the gateway (2026-10-15/19).
JAMF_FILEVAULT_ENDPOINT = "/pro/v4/computers-inventory/{id}/filevault"
MOBILE_PLATFORM_TYPES = ["ios", "tvos", "watchos", "visionos"]
# Computer EAs are filed under the inventory section matching each EA's Inventory
# Display setting (or the top-level "Extension Attributes" section), so get
# extension attributes (#36) gathers from all of these + top level.
COMPUTER_EA_SECTIONS = ["general", "hardware", "userAndLocation", "operatingSystem", "purchasing"]
# update inventory (#13, corrective): trigger a recon. MOBILE-ONLY. UpdateInventory
# is only a valid command on the Classic API mobile-device commands endpoint
# (it accepts the Pro bearer token on Jamf Pro 10.35.0+); it is NOT a valid command on the
# Classic computer-commands endpoint. macOS inventory collection (recon) is performed on-device by the `jamf`
# binary via a policy, not as an MDM command - a future "run policy" item, not this
# action. The mobile UpdateInventory command is DEPRECATED by Jamf (2026-03-13) but
# still accepted. It is a path-param-only POST (NO request body), so no Classic XML
# *body* support is needed; we just request a JSON response. Mobile command verified
# vs Jamf Pro API v11.28.0 (Classic API). `id` is the integer Jamf device ID.
JAMF_MOBILE_UPDATE_INVENTORY_ENDPOINT = "/proclassic/mobiledevicecommands/command/UpdateInventory/id/{id}"
# The queued MDM command's name, surfaced in the action result.
JAMF_UPDATE_INVENTORY_COMMAND = "UpdateInventory"
# Paged list endpoints (list devices, #4): both return {"totalCount", "results": [...]}.
JAMF_MOBILE_DEVICES_ENDPOINT = "/pro/v2/mobile-devices"
JAMF_MAX_PAGES = 1000  # pagination safety valve (~100k records) against runaway loops

# get lost mode location (#41), MOBILE-ONLY. The Lost Mode GPS coordinates a device
# reports back are NOT in the Pro API: the MobileDeviceDetailsV2 (.../detail) `security`
# sub-object carries lostModeEnabled / data-protection flags but no lat/lon. The
# coordinates live only in the CLASSIC API mobile device record, under a Security
# sub-object (the "Inventory > Security" category in the Jamf Pro UI). This is the
# connector's first Classic (XML) call - Classic honors `Accept: application/json`,
# so we request JSON and read the wrapped record.
# NOTE: the Classic security/location field names (the wrapper key and the
# lost_location_* keys below) are INFERRED from Jamf admin-guide/KB references and a
# community Go SDK - no Pro API spec documents this Classic data, and a negative/empty
# result is pending live verification against a device actually in Lost Mode. The
# normalizer therefore tries both wrapper spellings (`security_object` and `security`),
# plus a camelCase fallback per field.
JAMF_CLASSIC_MOBILE_DEVICE_ENDPOINT = "/proclassic/mobiledevices/id/{id}"
# Classic JSON wraps the record under `mobile_device`; the Lost Mode fields nest under
# its Security sub-object (mirrors the XML element names).
JAMF_CLASSIC_MOBILE_DEVICE_KEY = "mobile_device"
JAMF_CLASSIC_SECURITY_OBJECT_KEY = "security_object"
# Alternate wrapper spelling tried as a fallback (inferred - see note above).
JAMF_CLASSIC_SECURITY_OBJECT_KEY_ALT = "security"

# --- MDM command endpoints (async-command actions) ---
# MDM commands are QUEUED, not synchronous - the device may be offline - so every command
# action reports "command queued" + the command UUID, never "done". The Jamf Pro engine
# POSTs a commandType + target managementId(s); 201 -> array of queued-command records (each
# carrying a UUID). Verified vs Jamf Pro API v11.29.0.
#
# The Platform API Gateway serves POST /pro/v2/mdm/commands from 2026-10-22 (live-probed:
# each command type reached Jamf Pro). The gateway picks the capability from the body's
# commandType (JAMF_MDM_COMMAND_CAPABILITIES), so a body without one gets 403
# BAD_PERMISSIONS. Lock, clear passcode, disable lost mode and set recovery lock use it.
# Restart and shut down stay on the Device Management Actions API (JAMF_DEVICE_ACTION_ENDPOINT),
# wipe on the Pro erase endpoints (JAMF_*_ERASE_ENDPOINT) and enable lost mode on the Classic
# command API (JAMF_CLASSIC_MOBILE_COMMAND_ENDPOINT): they were moved there while this route
# was missing and are live-verified.
JAMF_MDM_COMMANDS_ENDPOINT = "/pro/v2/mdm/commands"
# Actions turned off in this version (the name dates from when the gateway had no route for
# them; it now means turned off by team decision). handle_action() rejects them with a clear error before
# any API call. Send custom MDM command is kept off by team decision: it can send any command
# type, each needing a different gateway capability. The handler is left intact: re-enabling
# it is just removing it from this set.
JAMF_GATEWAY_UNAVAILABLE_ACTIONS = frozenset({"send_custom_mdm_command"})
JAMF_ERR_GATEWAY_UNAVAILABLE = (
    "'{action}' is turned off in this version of the app. No request was sent to Jamf. Send this command from the Jamf Pro console instead"
)
# --- Platform Device Actions (restart / shut down) ---
# Their gateway route since Phase 4. They stay here now that /pro/v2/mdm/commands is served
# (decision 2026-10-22: this route is live-verified; moving back would only add risk).
# The Device Management Actions API takes the PLATFORM device id (a UUID), not the Jamf Pro
# numeric id, so restart/shut down resolve it first: Jamf Pro id -> serial (get_device) ->
# Device Inventory API filtered on serialNumber, which must match exactly one device. The
# spec says these APIs need X-Environment-Id, but X-Tenant-Id was accepted live (2026-10-15).
# The action POST has no body; 201 -> [{"deviceId": <uuid>, "commandId": <uuid>}].
JAMF_PLATFORM_DEVICES_ENDPOINT = "/devices/v1/devices"
JAMF_DEVICE_ACTION_ENDPOINT = "/device-actions/v1/devices/{uuid}/{action}"
DEVICE_ACTION_RESTART = "restart"
DEVICE_ACTION_SHUT_DOWN = "shutdown"
# Serials are alphanumeric; anything else is refused rather than put into an RSQL filter.
JAMF_SERIAL_PATTERN = r"[A-Za-z0-9]{1,64}"
JAMF_UUID_PATTERN = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
JAMF_ERR_DEVICE_ACTION_NO_SERIAL = (
    "Could not {action} {device_type} {id}: Jamf Pro has no usable serial number for it, so it can't be matched to a Platform device. "
    "No command was sent"
)
JAMF_ERR_PLATFORM_DEVICE_MATCH = (
    "Could not {action} {device_type} {id}: expected exactly one Platform device with serial {serial}, found {count}. No command was sent"
)
JAMF_ERR_PLATFORM_DEVICE_LOOKUP_FAILED = (
    "Could not {action} {device_type} {id}: looking up its Platform device by serial {serial} failed ({detail}). The Jamf "
    "Account integration needs devices:read for this lookup. No command was sent"
)
JAMF_ERR_PLATFORM_DEVICE_UNMANAGED = (
    "Could not {action} {device_type} {id}: the Platform device with serial {serial} isn't managed, so no command can be "
    "sent to it. No command was sent"
)
JAMF_ERR_PLATFORM_DEVICE_BAD_RESPONSE = (
    "Could not {action} {device_type} {id}: the Device Inventory API returned an unreadable response for serial {serial}. No command was sent"
)
JAMF_ERR_DEVICE_ACTION_FAILED = (
    "Could not {action} {device_type} {id}: {detail}. Common causes: the device is unmanaged or personally owned, its OS "
    "doesn't support the command (HTTP 422), or the Jamf Account integration lacks the device-actions:execute capability "
    "(or devices:read for the device lookups)"
)
JAMF_ERR_DEVICE_ACTION_BAD_RESPONSE = (
    "The {action} request for {device_type} {id} returned an unexpected response, so it can't be confirmed as queued. "
    "Check the device's management history in Jamf Pro before retrying"
)
# Jamf MdmCommandType values. Lock, clear passcode, disable lost mode and set recovery lock
# send these on the MDM engine; restart, shut down, enable lost mode and wipe use other
# gateway routes and keep their value only as the row's command_type label (so result rows
# read the same across routes).
JAMF_COMMAND_RESTART_DEVICE = "RESTART_DEVICE"
JAMF_COMMAND_SHUT_DOWN_DEVICE = "SHUT_DOWN_DEVICE"  # shut down (#48)
JAMF_COMMAND_SET_RECOVERY_LOCK = "SET_RECOVERY_LOCK"  # set recovery lock (#46), carries newPassword
JAMF_COMMAND_ENABLE_LOST_MODE = "ENABLE_LOST_MODE"  # enable lost mode (#45), mobile-only
# lock device (#6), same engine. DeviceLockCommand commandData fields (Jamf Pro API
# v11.29.0, MDM Commands spec; mirrors Apple's DeviceLock command keys Message/PhoneNumber/PIN):
#   pin (string)         - COMPUTER only: the 6-digit code required to UNLOCK the Mac.
#   message (string)     - optional lock-screen message (computer + mobile).
#   phoneNumber (string) - optional contact number on the lock screen (computer + mobile).
# Mobile uses the device's existing passcode to unlock (no pin supplied).
JAMF_COMMAND_DEVICE_LOCK = "DEVICE_LOCK"
JAMF_LOCK_PIN_COMMAND_KEY = "pin"  # commandData key (camelCase) for the Mac unlock PIN
JAMF_LOCK_MESSAGE_COMMAND_KEY = "message"  # commandData key for the lock-screen message
JAMF_LOCK_PHONE_COMMAND_KEY = "phoneNumber"  # commandData key for the lock-screen phone number
JAMF_COMMAND_DISABLE_LOST_MODE = "DISABLE_LOST_MODE"  # disable lost mode (#49), mobile-only, reverses #45
JAMF_COMMAND_CLEAR_PASSCODE = "CLEAR_PASSCODE"  # clear passcode (#43), mobile-only, same engine + unlockToken
JAMF_COMMAND_ERASE_DEVICE = "ERASE_DEVICE"  # the irreversible wipe - dedicated action #7; blocked from the #53 escape hatch
# send custom MDM command (#53): the full MdmCommandType enum accepted by POST /pro/v2/mdm/commands.
# Sourced verbatim from the Jamf Pro API v11.29.0 spec (MdmCommandType, the same enum the GET
# /pro/v2/mdm/commands response documents). We validate command_type against THIS tuple up front
# rather than forward an arbitrary string, so a typo'd / unsupported command is rejected before any
# API call. (Validates membership only - it does NOT promise every command works on every device
# type, nor that the connector knows each command's commandData fields; the caller supplies those.)
JAMF_MDM_COMMAND_TYPES = (
    "APPLY_REDEMPTION_CODE",
    "CERTIFICATE_LIST",
    "CLEAR_PASSCODE",
    "CLEAR_RESTRICTIONS_PASSWORD",
    "DECLARATIVE_MANAGEMENT",
    "DELETE_USER",
    "DEVICE_INFORMATION",
    "DEVICE_LOCATION",
    "DEVICE_LOCK",
    "DISABLE_LOST_MODE",
    "DISABLE_REMOTE_DESKTOP",
    "ENABLE_LOST_MODE",
    "ENABLE_REMOTE_DESKTOP",
    "ERASE_DEVICE",
    "INSTALLED_APPLICATION_LIST",
    "LOG_OUT_USER",
    "MANAGED_APPLICATION_LIST",
    "MANAGED_MEDIA_LIST",
    "REFRESH_CELLULAR_PLANS",
    "PLAY_LOST_MODE_SOUND",
    "PROFILE_LIST",
    "PROVISIONING_PROFILE_LIST",
    "RESTART_DEVICE",
    "REQUEST_MIRRORING",
    "SECURITY_INFO",
    "SETTINGS",
    "SET_AUTO_ADMIN_PASSWORD",
    "SET_RECOVERY_LOCK",
    "SHUT_DOWN_DEVICE",
    "STOP_MIRRORING",
    "UNLOCK_USER_ACCOUNT",
    "VALIDATE_APPLICATIONS",
    "VERIFY_RECOVERY_LOCK",
)
# send custom MDM command (#53) safety policy. This is THIS connector's policy, NOT a Jamf API
# constraint, and it is a DECIDED two-tier gate (no longer an open question):
#   1. BLOCKED outright - ERASE_DEVICE cannot be sent through this generic action at all, even
#      with confirm=true. The irreversible full wipe is too high-blast-radius for the escape
#      hatch; it belongs in the dedicated wipe action (#7), which carries wipe-specific
#      safeguards. The generic action rejects it before the confirm-gate (see send_custom_mdm_command).
#   2. CONFIRM-GATED - the commands below strip a security control or forcibly disrupt the
#      device/user (passcode/restrictions clears, account deletion/logout, an auto-admin
#      password reset, a forced shutdown/restart). They are reversible-but-disruptive, so they
#      are allowed only with an explicit truthy `confirm`; a non-destructive command ignores it.
# The two sets are DISJOINT (ERASE_DEVICE is blocked, so it is intentionally NOT in the gated
# set - it never reaches the confirm-gate). Every member of both sets must be a valid
# JAMF_MDM_COMMAND_TYPES enum value.
JAMF_BLOCKED_COMMAND_TYPES = frozenset(
    {
        JAMF_COMMAND_ERASE_DEVICE,  # irreversible full wipe - use the dedicated wipe action (#7)
    }
)
JAMF_DESTRUCTIVE_COMMAND_TYPES = frozenset(
    {
        "CLEAR_PASSCODE",  # removes the device passcode (leaves the device wide open)
        "CLEAR_RESTRICTIONS_PASSWORD",  # removes the restrictions password
        "DELETE_USER",  # deletes a managed (shared-iPad) user account
        "LOG_OUT_USER",  # forcibly logs out the current managed user
        "SET_AUTO_ADMIN_PASSWORD",  # resets the auto-admin (managed local admin) password
        "SHUT_DOWN_DEVICE",  # forces the device to power off
        "RESTART_DEVICE",  # forces the device to restart
    }
)
# wipe device (#7) - an erase (Erase All Content and Settings / factory reset). DESTRUCTIVE +
# IRREVERSIBLE. Request-body keys of the Pro erase endpoints below (JAMF_COMMAND_ERASE_DEVICE,
# above, is the row label and stays in the custom command's blocked set):
#   pin (string, COMPUTER)            - 6-digit code legacy (non-Apple-Silicon/T2) Macs need
#                                       to erase; modern Macs don't use it. OPTIONAL here
#                                       (unlike lock #6 where pin is mandatory).
#   preserveDataPlan (bool, MOBILE)   - keep the eSIM/cellular data plan after wipe.
#   disallowProximitySetup (bool, MOBILE) - skip the Proximity Setup pane in Setup Assistant.
# The mobile endpoint also takes clearActivationLock / returnToService; this connector
# doesn't expose them (yet).
JAMF_ERASE_PIN_COMMAND_KEY = "pin"
JAMF_ERASE_PRESERVE_DATA_PLAN_COMMAND_KEY = "preserveDataPlan"
JAMF_ERASE_DISALLOW_PROXIMITY_COMMAND_KEY = "disallowProximitySetup"
# obliterationBehavior allowed values - confirmed against the live Jamf EraseDeviceCommand
# schema (Jamf Pro API v11.29.0; the schema's enum is exactly these four, example "Default").
# The gateway's erase endpoints below have NO obliteration field, so wipe rejects any value
# rather than silently dropping it; the list stays to keep the manifest value_list in sync.
JAMF_OBLITERATION_BEHAVIORS = ["Default", "DoNotObliterate", "ObliterateWithWarning", "Always"]
# Wipe uses the per-platform Pro erase endpoints (moved there while the gateway didn't serve
# /pro/v2/mdm/commands; live-verified, so it stays). Both take the Jamf Pro numeric id and need
# destructive-device-actions:execute (plus devices:read for the device lookup first).
# 200 -> {"deviceId": "<jamf pro id>", "commandUuid": "<uuid>"}.
JAMF_COMPUTER_ERASE_ENDPOINT = "/pro/v4/computers-inventory/{id}/erase"
JAMF_MOBILE_ERASE_ENDPOINT = "/pro/v2/mobile-devices/{id}/erase"
# Blank push (#52) is its OWN endpoint (not a commandType): POST a list of managementIds;
# the 200 body lists only the UUIDs that ERRORED (empty errorUuids => all succeeded). The
# Classic BlankPush command was removed in Jamf Pro 11.28, so there is no Classic fallback.
JAMF_MDM_BLANK_PUSH_ENDPOINT = "/pro/v2/mdm/blank-push"
# redeploy management framework (#51): COMPUTER-only remediation - reinstalls the Jamf
# management framework (the management binary / MDM channel) on a Mac whose management has
# degraded. Its OWN Pro endpoint, NOT the /pro/v2/mdm/commands engine: POST with no request
# body; 202 -> {deviceId, commandUuid} (queued); 404 if the computer id doesn't exist.
# Endpoint + 202 response shape are spec-verified vs Jamf Pro API v11.29.0; the two required
# privileges ("Send Computer Remote Command to Install Package" AND "Read Computer Check-In")
# + the 403-on-missing behavior are from Jamf docs (privilege mapping), not live-verified.
JAMF_REDEPLOY_FRAMEWORK_ENDPOINT = "/pro/v1/jamf-management-framework/redeploy/{id}"
# Flush the pending/failed MDM command queue. The Jamf Pro API has NO equivalent
# (confirmed via Jamf support), so this is the one place we
# fall back to the Classic API per the Pro-first rule. Path takes the Jamf integer ID
# (NOT the managementId): /commandflush/{computers|mobiledevices}/id/{id}/status/{status}.
JAMF_COMMAND_FLUSH_ENDPOINT = "/proclassic/commandflush/{id_type}/id/{id}/status/{status}"
# commandflush status selector (which queued commands to clear):
FLUSH_STATUS_VALUES = ["Pending", "Failed", "Pending+Failed"]
FLUSH_STATUS_DEFAULT = "Pending+Failed"

# Static group membership (add device to static group, #9 - a 'contain' write).
# Uses the Classic API (XML) deliberately. The modern Pro endpoints exist
# (PUT /pro/v2/computer-groups/static-groups/{id}, PATCH
# /pro/v1|v2/mobile-device-groups/static-groups/{id}) but the COMPUTER Pro PUT takes
# the *full* member set ("Set of computer IDs to assign to the static group" -> a
# REPLACE) and Jamf exposes no Pro endpoint to read a static computer group's current
# member IDs, so a Pro "add" couldn't union safely and would silently wipe the group.
# Classic's <computer_additions>/<mobile_device_additions> bodies are *additive* (they
# add the listed members without disturbing existing membership) and idempotent for an
# already-member device - exactly the semantic an "add" action needs. Both Classic PUTs
# also support a /name/{name} variant, so a group can be addressed by id OR name.
# Endpoints + the is_smart field verified vs Jamf Classic API v11.28.0; the <*_additions>
# PUT body shape is Classic-API convention (the spec documents only that the PUT exists +
# 201s, no body schema) and is NOT live-verified yet (same caveat the sibling Classic
# writes carry).
JAMF_CLASSIC_COMPUTER_GROUP_BY_ID_ENDPOINT = "/proclassic/computergroups/id/{id}"
JAMF_CLASSIC_COMPUTER_GROUP_BY_NAME_ENDPOINT = "/proclassic/computergroups/name/{name}"
JAMF_CLASSIC_MOBILE_GROUP_BY_ID_ENDPOINT = "/proclassic/mobiledevicegroups/id/{id}"
JAMF_CLASSIC_MOBILE_GROUP_BY_NAME_ENDPOINT = "/proclassic/mobiledevicegroups/name/{name}"

# Sectioned reads return only GENERAL by default; request the sections we surface
# (HARDWARE carries serialNumber/macAddress for the normalized device record):
COMPUTER_INVENTORY_SECTIONS = ["GENERAL", "HARDWARE", "USER_AND_LOCATION"]
# mobile-devices/detail is the only mobile endpoint that honors the RSQL filter
# (the basic /mobile-devices ignores it); it also needs sections requested:
MOBILE_DETAIL_SECTIONS = ["GENERAL", "HARDWARE", "USER_AND_LOCATION"]
DEFAULT_PAGE_SIZE = 100  # device-name/username matches are few; one page is enough
JAMF_INVENTORY_PAGE_SIZE = 100  # a MAC matches at most one device; one page is plenty

# --- Asset configuration keys ---
JAMF_CONFIG_REGION = "region"  # gateway region: us | eu | apac (must match the integration's region)
JAMF_CONFIG_TENANT_ID = "tenant_id"  # Jamf Pro tenant UUID, sent as X-Tenant-Id
JAMF_CONFIG_CREDENTIAL_ID = "credential_id"  # integration Client ID
JAMF_CONFIG_CREDENTIAL_SECRET = "credential_secret"  # integration Client secret  # pragma: allowlist secret
JAMF_CONFIG_TOKEN_HANDLING = "token_handling"
# Region and tenant are validated at initialize(), so a typo fails the action with a clear
# reason instead of surfacing later as an opaque gateway 400/404.
JAMF_TENANT_ID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
JAMF_ERR_INVALID_REGION = "Region must be one of {allowed} (got '{region}'). Use the region the Jamf Account integration was created in."
JAMF_ERR_INVALID_TENANT_ID = "Tenant ID must be a UUID like e77c1408-10c8-4007-b177-abc9157fbcaa (got '{tenant_id}')"

# --- Action parameter keys ---
JAMF_PARAM_DEVICE_ID = "device_id"
JAMF_PARAM_DEVICE_TYPE = "device_type"
JAMF_PARAM_LIMIT = "limit"
JAMF_PARAM_SERIAL_NUMBER = "serial_number"
JAMF_PARAM_FLUSH_STATUS = "status"  # flush mdm commands: which queued commands to clear
JAMF_PARAM_EA_ID = "ea_id"
JAMF_PARAM_EA_NAME = "ea_name"
JAMF_PARAM_VALUE = "value"

JAMF_PARAM_GROUP_ID = "group_id"
JAMF_PARAM_GROUP_NAME = "group_name"

# --- URL-path safety ---
# device_id / group_id are formatted straight into URL paths, so anything but a Jamf Pro ID
# could re-target a request: "../../../computers/id/7#" on flush would become a DELETE on
# /proclassic/computers/id/7. handle_action() rejects such values before dispatch, and
# make_request() refuses any endpoint that isn't a plain path (the backstop for callers that
# build paths from other values). The backstop does NOT stop sub-path injection without dots
# ("7/detail"), so every new ID param that goes into a path must be added here.
JAMF_PATH_ID_PARAMS = (JAMF_PARAM_DEVICE_ID, JAMF_PARAM_GROUP_ID)
# Up to 19 digits: Jamf IDs are int64 (max 9223372036854775807, 19 digits). Use with
# re.fullmatch - a "$" anchor would accept a trailing newline.
JAMF_PATH_ID_PATTERN = r"[1-9][0-9]{0,18}"
# group_name is url-quoted into a path, but quoting leaves "." and ".." as-is - and those
# would resolve to the parent collection. A name whose "/" or "\" separated parts include
# one ("../../x") is refused too: it's quoted to "..%2F..%2Fx", which make_request's backstop
# lets through (legit names can contain "/"), and a server that decodes %2F would resolve it.
JAMF_DOT_SEGMENT_NAMES = (".", "..")
JAMF_ERR_INVALID_PATH_ID = "Invalid {param} '{value}': it must be a Jamf Pro ID (a positive whole number). No request was sent to Jamf"
JAMF_ERR_INVALID_GROUP_NAME = (
    "Invalid group_name '{value}': a group can't be looked up by that name. Use group_id instead. No request was sent to Jamf"
)
JAMF_ERR_UNSAFE_PATH = (
    "Refusing to call '{endpoint}': the path contains characters or segments that could re-target the request. This request was not sent"
)

# set recovery lock (#46): set vs clear is an explicit operation (not "empty password = clear"):
# SOAR rejects a blank REQUIRED param before the action runs, and an explicit operation keeps
# the destructive clear a conscious selection.
JAMF_PARAM_RECOVERY_PASSWORD = "password"  # the new password (set op)  # pragma: allowlist secret
JAMF_PARAM_RECOVERY_OPERATION = "operation"  # "set" | "clear"
RECOVERY_OP_SET = "set"
RECOVERY_OP_CLEAR = "clear"
RECOVERY_OP_VALUES = [RECOVERY_OP_SET, RECOVERY_OP_CLEAR]
# Placeholder stored in the action result's parameter block in place of the real password,
# so the secret isn't persisted in the connector's result record.
REDACTED = "***REDACTED***"
JAMF_PARAM_MESSAGE = "message"  # enable lost mode / lock device: lock-screen fields
JAMF_PARAM_PHONE_NUMBER = "phone_number"
JAMF_PARAM_FOOTNOTE = "footnote"
JAMF_PARAM_LOCK_PIN = "pin"  # lock device (#6): 6-digit unlock PIN (computer only); deliberately a plain string param, NOT a SOAR password - the PIN is the deliverable the operator must read in the result (cf. #46's redacted recovery-lock password; SOAR 8.5 password-field limitation also applies)
LOCK_PIN_LENGTH = 6
# send custom MDM command (#53): the generic escape hatch.
JAMF_PARAM_COMMAND_TYPE = "command_type"  # the MdmCommandType to queue (validated against the enum)
JAMF_PARAM_COMMAND_DATA = "command_data"  # optional JSON object (as a string) of extra commandData fields
# command_data is arbitrary caller JSON and can carry secrets for password-bearing command
# types (e.g. SET_RECOVERY_LOCK / SET_FIRMWARE_PASSWORD -> newPassword, EraseDevice/DeviceLock
# -> pin). These keys (matched case-insensitively) are redacted in the copy stored in the run
# record so a secret never lands in action_result.parameter (the real value is still sent).
JAMF_SECRET_COMMAND_DATA_KEYS = frozenset(
    {
        "password",
        "newpassword",
        "currentpassword",
        "pin",
        "unlocktoken",
        "passphrase",
        "bootstraptoken",
        "activationlockbypasscode",
        "recoverypassword",
        "secret",
    }
)
# `confirm` is shared: a required-truthy gate for a destructive command_type in #53, and the
# fat-finger gate for wipe #7 (where it must EQUAL the target device_id - enforced in the handler).
JAMF_PARAM_CONFIRM = "confirm"
# wipe device (#7) params (the DESTRUCTIVE action; `confirm` above must equal the target device_id).
JAMF_PARAM_ERASE_PIN = "pin"  # optional, computer (legacy Macs)
JAMF_PARAM_OBLITERATION_BEHAVIOR = "obliteration_behavior"  # optional, computer
JAMF_PARAM_PRESERVE_DATA_PLAN = "preserve_data_plan"  # optional bool, mobile
JAMF_PARAM_DISALLOW_PROXIMITY_SETUP = "disallow_proximity_setup"  # optional bool, mobile

# --- Device types (computers vs mobile are separate ID namespaces) ---
DEVICE_TYPE_COMPUTER = "computer"
DEVICE_TYPE_MOBILE = "mobile"
DEVICE_TYPE_ALL = "all"  # list devices: enumerate both computers and mobile
DEFAULT_DEVICE_TYPE = DEVICE_TYPE_COMPUTER

# device_type -> MdmClientType (the /mdm/commands body requires clientType per target). Its
# keys also serve as the computer/mobile allow-list for the command actions:
MDM_CLIENT_TYPE = {DEVICE_TYPE_COMPUTER: "COMPUTER", DEVICE_TYPE_MOBILE: "MOBILE_DEVICE"}
# device_type -> Classic commandflush idType path segment (flush mdm commands, #50):
CLASSIC_DEVICE_PATH = {DEVICE_TYPE_COMPUTER: "computers", DEVICE_TYPE_MOBILE: "mobiledevices"}

# --- Token handling modes (customer-selectable) ---
TOKEN_MODE_REUSE = "reuse"  # cache + reuse one token across actions (default)
# One fresh token per action run: held in memory for that action's requests, never written
# to the state file. The gateway has no invalidate endpoint, so the token is simply dropped
# in finalize and expires on its own (expires_in; 900s today).
TOKEN_MODE_PER_ACTION = "per_action"
DEFAULT_TOKEN_MODE = TOKEN_MODE_REUSE
TOKEN_EXPIRY_BUFFER_SECS = 60  # refresh slightly before real expiry
# Used when the token response has no usable expires_in (live gateway tokens report 900).
DEFAULT_TOKEN_TTL_SECS = 900

# --- Persistent state keys ---
STATE_TOKEN = "access_token"
STATE_TOKEN_EXPIRY = "token_expiry_epoch"
STATE_TOKEN_ENCRYPTED = "token_encrypted"  # True if STATE_TOKEN is encrypted at rest (reuse mode)
# "<region>/<tenant_id>/<client-id hash>" the cached token was issued for. Tokens are
# region-locked and belong to one integration, so a cached token is only reused when the
# asset still points at the same region, tenant AND Client ID (the ID is hashed so the
# state file doesn't carry it in clear).
STATE_TOKEN_CONTEXT = "token_context"

# --- Networking ---
DEFAULT_TIMEOUT = 30
# Gateway rate limit: 200 requests/second per client ID per the Platform API docs (HTTP 429,
# x-ratelimit-* headers). Nothing here depends on the number: 429s are handled from the reply.
# Only idempotent methods are retried automatically: GET/HEAD reads plus the PUT/DELETE
# writes (Classic mobile EA write, static-group add/remove, command flush), which are safe
# to repeat. Whether a 429'd request could still have reached Jamf Pro has not been
# verified, so a POST/PATCH (MDM commands, blank push, redeploy, the computer EA PATCH) is
# never re-sent - the action fails with a "re-run once the limit clears" message instead.
# The token request is always retried (fetching a second token is harmless).
RATE_LIMIT_RETRY_METHODS = frozenset({"get", "head", "put", "delete"})
# Gateway answers that don't say whether the request reached Jamf Pro: a destructive POST that
# gets one of these (or times out / loses its connection) may still have been queued.
HTTP_OUTCOME_UNKNOWN_STATUSES = frozenset({502, 503, 504})
JAMF_ERR_UNAUTHORIZED_WRITE = (
    "{method} {endpoint} was rejected as unauthorized (HTTP 401) with a cached token. A fresh token has been fetched, but "
    "{method} requests are not re-sent automatically (they aren't safe to repeat) - re-run the action"
)
JAMF_ERR_WRITE_OUTCOME_UNKNOWN = (
    "The {action} request for {device_type} {id} got no definite answer ({detail}). It MAY have been queued: check the "
    "device's management history in Jamf Pro before retrying, or the command could be sent twice"
)
JAMF_WRITE_OUTCOME_UNKNOWN_MARKER = "MAY have been queued"  # in both outcome-unknown messages; handlers test for it
# Answers that most likely mean the command was NOT queued, but don't prove it. The failure
# keeps its usual reason, plus this caution, so a retry is a conscious choice. Two documented
# cases skip the caution (see JamfClient._documented_not_queued): a Jamf Pro 500 on a route
# whose spec says "Failure, unable to queue command.", and the gateway's own rate-limit 429.
HTTP_PROBABLY_NOT_QUEUED_STATUSES = frozenset({429, 500})
# The gateway's rate-limit reply (Platform API fundamentals): x-ratelimit-remaining is 0 and the
# body is {"error": "Rate Limit Exceeded"}. A service's own 429 (an ApiError, TOO_MANY_REQUESTS)
# reached the backend, so it keeps the caution.
JAMF_GATEWAY_RATE_LIMIT_ERROR = "Rate Limit Exceeded"
JAMF_WRITE_PROBABLY_NOT_QUEUED_NOTE = (
    ". This answer doesn't prove the command wasn't queued (it MAY have been queued): check the device's management "
    "history in Jamf Pro before retrying"
)
RATE_LIMIT_MAX_RETRIES = 3
RATE_LIMIT_DEFAULT_WAIT_SECS = 1  # when the response doesn't say how long to wait
RATE_LIMIT_MIN_WAIT_SECS = 0.5  # never hammer the gateway with zero-delay retries
RATE_LIMIT_MAX_WAIT_SECS = 10  # never stall an action longer than this per retry

# --- Gateway error hints ---
# Appended to the HTTP error message when the gateway's error envelope carries one of these
# codes, so an analyst sees the likely fix rather than a bare status.
JAMF_GATEWAY_ERROR_HINTS = {
    "REQUEST_CONTEXT_NOT_PROVIDED": "the X-Tenant-Id header was missing - check the asset's Tenant ID",
    "ENVIRONMENT_NOT_FOUND": "the tenant was not found - check the asset's Tenant ID and Region",
    # A well-formed Tenant ID that belongs to another organization (live-verified 2026-10-15: 403).
    "OWNERSHIP_FORBIDDEN": "the Tenant ID is not part of this integration's organization - check the asset's Tenant ID",
    # The gateway also answers 403 BAD_PERMISSIONS for routes it doesn't serve at all
    # (live-verified 2026-10-15 against a made-up path and POST /pro/v2/mdm/commands).
    "BAD_PERMISSIONS": "the integration lacks a required capability, or the Jamf Platform API Gateway does not serve this endpoint",
}
JAMF_ERR_TOKEN_REQUEST = (
    "Token request to the Jamf Platform API Gateway failed: HTTP {status} - {body}. Check the Client ID/secret, "
    "and that the integration was created in the '{region}' region (Jamf Account defaults new integrations to US)."
)
JAMF_ERR_TOKEN_RATE_LIMITED = (
    "Rate limited by the Jamf Platform API Gateway (HTTP 429) on the token endpoint after {retries} retries. "
    "This is not a credentials problem - re-run the action once the limit clears."
)
JAMF_ERR_TOKEN_UNAVAILABLE = (
    "The Jamf Platform API Gateway token endpoint is unavailable (HTTP {status} - {body}). This is a service "
    "problem, not a credentials problem - re-run the action later."
)
JAMF_ERR_TOKEN_EMPTY = "The Jamf Platform API Gateway token response did not contain an access_token"
JAMF_ERR_RATE_LIMITED = (
    "Rate limited by the Jamf Platform API Gateway (HTTP 429) on {endpoint} after {retries} retries; re-run the action once the limit clears"
)
JAMF_ERR_RATE_LIMITED_WRITE = (
    "Rate limited by the Jamf Platform API Gateway (HTTP 429) on {method} {endpoint}. {method} requests are not "
    "retried automatically; re-run the action once the limit clears."
)
JAMF_PROGRESS_RATE_LIMITED = "Rate limited by the Jamf Platform API Gateway (HTTP 429); retry {attempt}/{max} in {wait:.1f}s..."

# --- Progress / status messages ---
JAMF_PROGRESS_GET_TOKEN = "Requesting an access token from the Jamf Platform API Gateway..."
JAMF_PROGRESS_TEST_READ = "Token acquired. Verifying access with a Jamf Pro version check..."
JAMF_SUCC_TEST_CONNECTIVITY = "Test Connectivity Passed"
JAMF_ERR_TEST_CONNECTIVITY = "Test Connectivity Failed"
JAMF_PROGRESS_SEARCHING_DEVICES = "Searching Jamf Pro for matching devices..."
JAMF_ERR_MISSING_PARAM = "Required parameter '{}' is missing"
JAMF_ERR_EMPTY_SEARCH_TERM = "Parameter '{}' has no searchable characters after removing quotes and wildcards"
JAMF_ERR_ALL_PLATFORMS_FAILED = "Device search failed on all platforms: {}"
# Fail-closed message for a search that matched nothing while a platform was unsearchable.
# Deliberately refuses to say "no device found": that would be an unprovable negative a
# containment playbook might act on. Names the v4 minimum-version cause up front, since
# that is the likeliest trigger (see #112 and the Jamf Pro version note in the docs).
# A 2xx whose body we cannot read is NOT "searched, found nothing". Recorded as a skip so the
# caller's fail-closed rule treats the negative as unprovable (a proxy/gateway 200, a 204, or a
# renamed results wrapper would otherwise read as a clean empty fleet).
# A paged walk that ends short of Jamf's advertised totalCount is not an error - the total can
# legitimately exceed what the endpoint serves (fleet changing mid-walk, or a server-side
# subset) - but it must not pass silently, or a playbook reasons about a fleet it only
# partly saw. Logged, not failed (#114 review round 2).
JAMF_WARN_PAGED_SHORTFALL = (
    "{endpoint}: returned {collected} record(s) but Jamf advertised totalCount={total} - the enumeration may be incomplete"
)
JAMF_ERR_SEARCH_BAD_RESPONSE = (
    "unreadable response from {endpoint} (2xx with no usable result set) - the platform could "
    "not be searched, so a 'not found' cannot be concluded from it"
)
JAMF_ERR_SEARCH_INCONCLUSIVE = (
    "Device search INCONCLUSIVE - nothing matched, but a platform could not be searched, "
    "so this is NOT a confirmed 'device not found'. Reason(s): {}. If this is an HTTP 404 "
    "on a /pro/v4/computers-inventory path, the Jamf Pro instance predates that endpoint "
    "(v4 is verified on 11.30.1) and computer lookups cannot work until it is upgraded."
)
JAMF_PROGRESS_GET_DEVICE = "Retrieving {device_type} {id} from Jamf Pro..."
JAMF_SUCC_GET_DEVICE = "Device retrieved"
JAMF_ERR_NO_DEVICE_ID = "Required parameter 'device_id' is missing or empty"
JAMF_ERR_INVALID_DEVICE_TYPE = "Invalid device_type '{device_type}'; expected '{computer}' or '{mobile}'"
JAMF_PROGRESS_LIST_DEVICES = "Listing {device_type} from Jamf Pro..."
JAMF_SUCC_LIST_DEVICES = "Listed {count} device(s)"
JAMF_ERR_INVALID_LIST_TYPE = "Invalid device_type '{device_type}'; expected 'computer', 'mobile', or 'all'"
JAMF_ERR_INVALID_LIMIT = "Parameter 'limit' must be a positive whole number"
JAMF_PROGRESS_GET_PROFILES = "Retrieving configuration profiles for {device_type} {id}..."
JAMF_SUCC_GET_PROFILES = "Retrieved {count} configuration profile(s)"
JAMF_PROGRESS_GET_LOCAL_ACCOUNTS = "Retrieving local user accounts for computer {id}..."
JAMF_SUCC_GET_LOCAL_ACCOUNTS = "Retrieved {count} local user account(s)"
JAMF_WARN_MOBILE_PROFILE_SHAPE = "mobile profiles: unrecognized record structure (type '{device_type}') - none read"
JAMF_PROGRESS_GET_APPS = "Retrieving installed applications for {device_type} {id}..."
JAMF_SUCC_GET_APPS = "Retrieved {count} installed application(s)"
JAMF_WARN_MOBILE_APP_SHAPE = "mobile applications: unrecognized record structure (type '{device_type}') - none read"
JAMF_WARN_COMPUTER_APP_SHAPE = "computer applications section absent (device may not have reported inventory) - none read"
JAMF_PROGRESS_GET_DEVICE_BY_SERIAL = "Searching Jamf Pro for serial {serial}..."
JAMF_SUCC_GET_DEVICE_BY_SERIAL = "Found {count} device(s) for serial {serial}"
JAMF_MSG_NO_MATCH_SERIAL = "No device found for serial {serial}"
JAMF_ERR_NO_SERIAL = "Required parameter 'serial_number' is missing or empty"
JAMF_PROGRESS_GET_EA = "Retrieving extension attributes for {device_type} {id}..."
JAMF_SUCC_GET_EA = "Retrieved {count} extension attribute(s)"
JAMF_ERR_DEVICE_NOT_FOUND = "No {device_type} found with ID {id} (Jamf Pro returned no usable record)"
# get FileVault recovery key (#37). The key is SENSITIVE - it lives in the result data only;
# none of these progress/success strings include it (no key in messages, summaries, or logs).
JAMF_PROGRESS_GET_FILEVAULT = "Retrieving FileVault recovery key for computer {id}..."
JAMF_SUCC_GET_FILEVAULT = "Retrieved FileVault personal recovery key for computer {id}"
JAMF_SUCC_GET_FILEVAULT_NO_KEY = (
    "No FileVault personal recovery key is escrowed for computer {id} (FileVault may be off, or the key isn't escrowed to Jamf Pro)"
)
# redeploy management framework (#51): queued (async) - report the command UUID, never "redeployed".
JAMF_PROGRESS_REDEPLOY_FRAMEWORK = "Queuing a management-framework redeploy for computer {id}..."
JAMF_SUCC_REDEPLOY_FRAMEWORK = "Jamf management framework redeploy queued for computer {id} (command UUID: {uuid})"
# The 202 spec guarantees a commandUuid. A 2xx dict WITHOUT one is an off-spec response on a
# single-command endpoint (no list fan-out to protect, unlike the shared MDM engine), so we
# fail loudly rather than report a queued success we can't confirm - this is a remediation write.
JAMF_ERR_REDEPLOY_NO_UUID = "Jamf Pro returned a success response for the management-framework redeploy on computer {id} but no command UUID; the redeploy may not have been queued"
JAMF_PROGRESS_GET_GROUP_MEMBERSHIP = "Retrieving group membership for {device_type} {id}..."
JAMF_SUCC_GET_GROUP_MEMBERSHIP = "Found {count} group membership(s)"
JAMF_PROGRESS_GET_COMPLIANCE = "Retrieving compliance status for {device_type} {id}..."
JAMF_SUCC_GET_COMPLIANCE = "Retrieved {count} compliance record(s)"
JAMF_ERR_UNEXPECTED_COMPLIANCE_RESPONSE = (
    "Unexpected response from the compliance endpoint for {device_type} {id} (expected a list of compliance records)"
)
JAMF_PROGRESS_GET_LOST_MODE_LOCATION = "Retrieving Lost Mode location for mobile device {id}..."
JAMF_SUCC_LOST_MODE_LOCATION = "Lost Mode location retrieved for mobile device {id}"
# No coordinates resolved AND the device does not appear to be in Lost Mode. Caveated
# (NOT a bare confident "is not in Lost Mode"): the Classic location field names are
# inferred/unverified, so a present location could be missed if the keys differ.
JAMF_MSG_NO_LOST_MODE_LOCATION = (
    "No Lost Mode location found for mobile device {id}; it does not appear to be in Lost Mode. "
    "NOTE: the Classic location field names are inferred/unverified, so a present location could be "
    "missed if the keys differ."
)
# Lost Mode IS enabled (recognized flag) but no coordinates resolved. Caveated: do NOT
# claim "hasn't reported a location yet" - because the coordinate keys are inferred, a
# location may simply be filed under a key we don't recognize on this Jamf version.
JAMF_MSG_LOST_MODE_NO_LOCATION_YET = (
    "Mobile device {id} is in Lost Mode, but no coordinates could be read - the Classic location "
    "field names are inferred/unverified, so a reported location may be under a key we don't "
    "recognize. Verify on a device in Lost Mode."
)
# Mobile-only: the action takes a mobile device id; there is no computer Lost Mode location.
JAMF_ERR_LOST_MODE_MOBILE_ONLY = "get lost mode location is mobile-only; device_type must be 'mobile' (got '{device_type}')"
# No coordinates resolved AND the Security wrapper was absent from the Classic record.
# Caveated: field names are inferred/unverified, so this is not a confident "no location".
JAMF_MSG_LOST_MODE_NO_SECURITY_SECTION = (
    "Could not read mobile device {id}'s Security section (absent in the Classic record); Lost Mode "
    "location unavailable. Field names inferred/unverified."
)
# General coordinate caveat attached to ANY no-location result on a real device. The
# wrapper key, lost_mode_enabled, and the lat/lon keys are independent inferred guesses,
# so a missing location is always ambiguous while the field names are unverified.
JAMF_NOTE_LOST_MODE_NO_SECURITY_SECTION = (
    "Could not read Lost Mode coordinates for {device_type} {id}; the Classic location field names "
    "are inferred and unverified - a reported location may be under an unrecognized key. Verify "
    "against a device actually in Lost Mode."
)
# --- restart device (#47) ---
# Every command action first checks the device has a managementId: without one it isn't
# MDM-enrolled, so no command should be sent to it.
JAMF_ERR_NO_MANAGEMENT_ID = (
    "Device {id} ({device_type}) has no management ID - it may not be enrolled in MDM, so MDM commands cannot be sent to it"
)
JAMF_PROGRESS_RESTART = "Queuing a restart command for {device_type} {id}..."
# "queued" not "restarted": MDM commands are async and the device may be offline.
JAMF_SUCC_RESTART = "Restart command queued for {device_type} {id} (command UUID(s): {uuids})"
JAMF_SUCC_RESTART_NO_UUID = "Restart command queued for {device_type} {id} (Jamf returned no command UUID)"
# make_request returns APP_SUCCESS for any 2xx (body may be None/str/list), so a write
# action must validate the body shape before claiming the command was queued - else a junk
# 200 reads as a false success on a contain action.
JAMF_ERR_MDM_COMMAND_BAD_RESPONSE = (
    "Jamf accepted the {command} command for {device_type} {id} but its reply didn't name the queued command, so it "
    "can't be confirmed as queued. Check the device's management history in Jamf Pro before retrying"
)
# When the POST itself is rejected (4xx/5xx), make_request's raw message ("HTTP 500 -
# Unable to perform MDM operation") doesn't tell an analyst what to do. Wrap it with the
# command/device context + the most common real causes: the device must be enrolled and,
# for supervised-only commands, supervised; the integration needs the command's capability
# (a missing capability is a 403). Keeps the original {detail} (incl. the HTTP status).
JAMF_ERR_MDM_COMMAND_FAILED = (
    "Could not queue the {command} command for {device_type} {id}: {detail}. Common causes: the device isn't enrolled or "
    "(for supervised-only commands like Lost Mode) isn't supervised, or the Jamf Account integration lacks the "
    "{capability} capability"
)
# Gateway capability per commandType for POST /pro/v2/mdm/commands (gateway spec, 2026-10-22).
# Any type not listed needs JAMF_MDM_COMMAND_DEFAULT_CAPABILITY.
JAMF_CAPABILITY_DESTRUCTIVE_DEVICE_ACTIONS = "destructive-device-actions:execute"
JAMF_MDM_COMMAND_CAPABILITIES = {
    "DEVICE_LOCK": JAMF_CAPABILITY_DESTRUCTIVE_DEVICE_ACTIONS,
    "ERASE_DEVICE": JAMF_CAPABILITY_DESTRUCTIVE_DEVICE_ACTIONS,
    "DELETE_USER": JAMF_CAPABILITY_DESTRUCTIVE_DEVICE_ACTIONS,
    "SET_AUTO_ADMIN_PASSWORD": "local-admin-passwords:execute",
    "SET_RECOVERY_LOCK": "recovery-lock:execute",
}
JAMF_MDM_COMMAND_DEFAULT_CAPABILITY = "device-actions:execute"
# Readable name for each re-enabled command in "outcome unknown" messages ("The lock request
# for computer 2 ..."); any other type is named by its commandType.
JAMF_MDM_COMMAND_LABELS = {
    "DEVICE_LOCK": "lock",
    "CLEAR_PASSCODE": "clear passcode",
    "DISABLE_LOST_MODE": "Disable Lost Mode",
    "SET_RECOVERY_LOCK": "Recovery Lock",
}
# Appended when a computer lock's outcome is unknown: if it was queued, the Mac can only be
# unlocked with the PIN this action sent.
JAMF_LOCK_OUTCOME_UNKNOWN_PIN_NOTE = (
    ". If it was queued, the Mac unlocks with PIN {pin} (also readable from GET /pro/v4/computers-inventory/{id}/view-device-lock-pin)"
)
# update inventory (#13): an MDM-queued command - the device may be offline, so the
# message reports the command was QUEUED, not that inventory was updated. Mobile-only
# (see the endpoint block above): an explicit 'computer' device_type is rejected.
JAMF_PROGRESS_UPDATE_INVENTORY = "Queuing an inventory update command for {device_type} {id}..."
JAMF_SUCC_UPDATE_INVENTORY = "Inventory update command queued for {device_type} {id} (the device applies it on next check-in; it may be offline)"
JAMF_ERR_UPDATE_INVENTORY_MOBILE_ONLY = "update inventory is mobile-only; device_type must be 'mobile' (got '{device_type}'). macOS inventory collection (recon) is run on-device by the jamf binary via a policy, not as an MDM command."
JAMF_ERR_UPDATE_INVENTORY_NOT_QUEUED = "Jamf returned a 2xx but the response indicates the inventory update was NOT queued (the device may be unmanaged or the command not applicable). Response: {body}"
# --- shut down device (#48): Device Management Actions API (same path as restart) ---
# "queued" not "shut down": async + the device may be offline (and mobile must be supervised).
JAMF_PROGRESS_SHUT_DOWN = "Queuing a shut-down command for {device_type} {id}..."
JAMF_SUCC_SHUT_DOWN = "Shut Down Device command queued for {device_type} {id} (command UUID(s): {uuids})"
JAMF_SUCC_SHUT_DOWN_NO_UUID = "Shut Down Device command queued for {device_type} {id} (Jamf returned no command UUID)"
# --- set recovery lock (#46): SET_RECOVERY_LOCK on the shared engine, COMPUTER-ONLY ---
# Recovery Lock is macOS Apple Silicon (no mobile equivalent) - reject non-computer up front.
# operation=set sends newPassword (stored in Jamf Pro); operation=clear sends "". "queued" not
# "set": async, device may be offline. The password param is data_type:string (SOAR 8.5 fails a
# password-type ACTION param before the handler) and is redacted from the stored result.
JAMF_ERR_RECOVERY_LOCK_COMPUTER_ONLY = (
    "set recovery lock is computer-only (Recovery Lock is a macOS Apple Silicon feature); device_type must be 'computer' (got '{device_type}')"
)
JAMF_ERR_RECOVERY_INVALID_OPERATION = "Invalid operation '{operation}'; expected one of: {allowed}"
JAMF_ERR_RECOVERY_PASSWORD_REQUIRED = (
    "A 'password' is required when operation is 'set'; to remove the Recovery Lock, set operation to 'clear' instead"
)
JAMF_PROGRESS_SET_RECOVERY_LOCK = "Queuing a set-recovery-lock command for computer {id}..."
JAMF_SUCC_SET_RECOVERY_LOCK = "Set Recovery Lock command queued for computer {id} (command UUID(s): {uuids})"
JAMF_SUCC_SET_RECOVERY_LOCK_NO_UUID = "Set Recovery Lock command queued for computer {id} (Jamf returned no command UUID)"
# --- send blank push (#52): a no-op MDM wake via its own endpoint ---
JAMF_PROGRESS_BLANK_PUSH = "Sending a blank push to {device_type} {id}..."
JAMF_SUCC_BLANK_PUSH = "Blank push sent to {device_type} {id}"
JAMF_ERR_BLANK_PUSH_FAILED = "Jamf reported the blank push errored for {device_type} {id} (management ID in errorUuids)"
JAMF_ERR_BLANK_PUSH_BAD_RESPONSE = (
    "Jamf returned an unexpected (non-JSON) response to the blank push for {device_type} {id}; cannot confirm it was sent"
)
# --- flush mdm commands (#50): clear the pending/failed command queue (Classic API) ---
JAMF_PROGRESS_FLUSH = "Flushing {status} MDM commands for {device_type} {id}..."
JAMF_SUCC_FLUSH = "Requested flush of {status} MDM commands for {device_type} {id}"
JAMF_ERR_INVALID_FLUSH_STATUS = "Invalid status '{status}'; expected one of: {allowed}"
JAMF_ERR_FLUSH_BAD_RESPONSE = (
    "Jamf returned an error response (not a flush acknowledgment) for {device_type} {id}; the command queue was not flushed"
)
# --- update extension attribute (#12): write an EA value (computer + mobile) ---
JAMF_PROGRESS_UPDATE_EA = "Updating extension attribute on {device_type} {id}..."
# Jamf's EA value write returns 204/201 with no body (no echo of the stored value),
# and a non-Text-Field EA (Script/LDAP/Popup) is accepted but silently not applied -
# so we report the request was ACCEPTED, not that the value is now definitively set
# (mirrors the "command queued" vs "device locked" convention for MDM actions).
JAMF_SUCC_UPDATE_EA = "Extension attribute update request accepted by Jamf Pro for {device_type} {id}"
JAMF_ERR_UPDATE_EA_NOT_APPLIED = "Jamf returned a 2xx but the response indicates the extension attribute write was NOT applied on {device_type} {id} (the device may be unmanaged or the attribute not applicable). Response: {body}"
JAMF_ERR_NO_EA_ID = "Required parameter 'ea_id' is missing or empty (the extension attribute definition ID identifies which attribute to set)"
# LIVE-VERIFIED 2026-07-31: SOAR STRIPS an empty-string parameter before the handler runs
# (the key is absent from `param` entirely), so the documented "pass an empty string to
# clear" route is UNREACHABLE through SOAR - the same wall #46 hit, which was fixed there
# with an explicit set/clear `operation` param. Do NOT advise the empty string here until
# #12 gets that treatment; the advice cannot be followed.
JAMF_ERR_NO_VALUE = "Required parameter 'value' is missing"
# --- add to static group (#9): add a device to a static group (Classic API, additive PUT) ---
JAMF_PROGRESS_ADD_TO_STATIC_GROUP = "Adding {device_type} {device_id} to static group {group}..."
JAMF_SUCC_ADD_TO_STATIC_GROUP = "Added {device_type} {device_id} to static group {group}"
JAMF_ERR_NO_GROUP = "A target group is required: provide 'group_id' and/or 'group_name'"
JAMF_ERR_GROUP_NOT_FOUND = "No group found in Jamf Pro for '{group}'"
JAMF_ERR_SMART_GROUP = "Group '{group}' is a smart group; its membership is computed and cannot be edited - choose a static group"
JAMF_ERR_ADD_NOT_CONFIRMED = "Jamf Pro accepted the request but device {device_id} is not confirmed in group '{group}' afterward - check the device ID and device_type, or it may be inventory read-lag right after the write (re-run to confirm)"
# Confirm-re-read tuning: a clustered Jamf Cloud membership read can briefly lag the write,
# so the add is re-checked up to N times with a short backoff before reporting not-confirmed.
STATIC_GROUP_CONFIRM_ATTEMPTS = 3
STATIC_GROUP_CONFIRM_BACKOFF_SECS = 1.0
JAMF_ERR_ADD_TO_GROUP_REJECTED = "Jamf returned a 2xx but the response indicates the add of device {device_id} to group '{group}' was rejected (the device may be unmanaged, the group locked, or a site/permission issue). Response: {body}"
# --- remove from static group (#10): remove a device from a static group (Classic API, deletive PUT) ---
# The mirror of #9: same Classic group endpoints + read-reject-smart -> PUT -> re-read flow,
# but the PUT body is <*_deletions> and step 3 confirms the device is ABSENT afterward. Reuses
# #9's JAMF_ERR_NO_GROUP / JAMF_ERR_GROUP_NOT_FOUND / JAMF_ERR_SMART_GROUP / JAMF_ERR_NO_DEVICE_ID
# and the STATIC_GROUP_CONFIRM_* retry tuning (a removal can lag on clustered Jamf Cloud too).
JAMF_PROGRESS_REMOVE_FROM_STATIC_GROUP = "Removing {device_type} {device_id} from static group {group}..."
JAMF_SUCC_REMOVE_FROM_STATIC_GROUP = "Removed {device_type} {device_id} from static group {group}"
JAMF_ERR_REMOVE_NOT_CONFIRMED = "Jamf Pro accepted the request but the removal of device {device_id} from group '{group}' could not be confirmed (the device is still a member, or the group membership could not be read back) - check the device ID and device_type, or it may be inventory read-lag right after the write (re-run to confirm)"
JAMF_ERR_REMOVE_FROM_GROUP_REJECTED = "Jamf returned a 2xx but the response indicates the removal of device {device_id} from group '{group}' was rejected (the device may be unmanaged, the group locked, or a site/permission issue). Response: {body}"
# --- enable lost mode (#45): MOBILE-ONLY, on the Classic mobile command API ---
# "queued" not "enabled": async + the device may be offline (and must be supervised).
# Moved to the Classic API while the gateway didn't serve /pro/v2/mdm/commands (live-verified,
# so it stays). Classic takes EnableLostMode as an XML command (needs
# destructive-device-actions:execute AND devices:create, plus devices:read for the device
# lookup first). Classic requires a message or a phone number (a footnote alone isn't enough). always_enforce_lost_mode
# defaults to TRUE on Classic (Lost Mode comes back after a wipe + re-enroll); the Pro command
# this replaced had no such behaviour, so it is sent explicitly as false. The 201 body is a
# Classic <mobile_device_command> record.
JAMF_CLASSIC_MOBILE_COMMAND_ENDPOINT = "/proclassic/mobiledevicecommands/command"
# Content type for every Classic XML request body/reply. Callers build a FRESH headers dict
# per request: make_request adds Authorization to the dict it's given, so a shared dict would
# carry one call's bearer token into the next.
JAMF_XML_CONTENT_TYPE = "text/xml"
JAMF_CLASSIC_ENABLE_LOST_MODE_COMMAND = "EnableLostMode"
JAMF_PROGRESS_ENABLE_LOST_MODE = "Queuing an enable-lost-mode command for {device_type} {id}..."
JAMF_SUCC_ENABLE_LOST_MODE = "Enable Lost Mode command queued for {device_type} {id} (command UUID(s): {uuids})"
JAMF_SUCC_ENABLE_LOST_MODE_NO_UUID = "Enable Lost Mode command queued for {device_type} {id} (Jamf returned no command UUID)"
JAMF_ERR_ENABLE_LOST_MODE_MOBILE_ONLY = "enable lost mode is mobile-only; device_type must be 'mobile' (got '{device_type}'). Lost Mode is an iOS/iPadOS supervised feature with no macOS equivalent."
# Require a message or a phone number (Classic EnableLostMode rejects a command with
# neither; a footnote is only extra text), so fail up front rather than send a doomed command.
JAMF_ERR_LOST_MODE_NEEDS_FIELD = (
    "enable lost mode requires a message or a phone_number (a footnote alone isn't enough - Jamf rejects a Lost Mode "
    "command without one of them). No command was sent."
)
JAMF_ERR_ENABLE_LOST_MODE_FAILED = (
    "Could not queue Enable Lost Mode for {device_type} {id}: {detail}. Common causes: the device isn't supervised, it's "
    "already in Lost Mode (both have shown as HTTP 500), or the Jamf Account integration lacks destructive-device-actions:execute, "
    "devices:create, or devices:read (for the device lookup)"
)
JAMF_ERR_ENABLE_LOST_MODE_BAD_RESPONSE = (
    "The Enable Lost Mode request for {device_type} {id} returned an unexpected response, so it can't be confirmed as "
    "queued. Check the device's management history in Jamf Pro before retrying"
)
# --- lock device (#6): contain, same async MDM-command engine, DEVICE_LOCK ---
# "queued" not "locked": async + the device may be offline. COMPUTER: a 6-digit PIN is
# required and MUST be surfaced - it is the ONLY way to unlock the Mac afterward, and
# Jamf does not pop it back in this response (it can be read later via the
# view-device-lock-pin endpoint, or from the device's command history in Jamf Pro).
# MOBILE: no PIN - the device unlocks with its existing passcode; message/phone_number
# are optional lock-screen decorations.
JAMF_PROGRESS_LOCK_DEVICE = "Queuing a lock command for {device_type} {id}..."
# Computer success ALWAYS echoes the PIN prominently (the operator can't unlock without it).
JAMF_SUCC_LOCK_DEVICE_COMPUTER = "Lock command queued for computer {id} (command UUID(s): {uuids}). UNLOCK PIN: {pin} - record this now; it is the only way to unlock the Mac."
JAMF_SUCC_LOCK_DEVICE_COMPUTER_NO_UUID = "Lock command queued for computer {id} (Jamf returned no command UUID). UNLOCK PIN: {pin} - record this now; it is the only way to unlock the Mac."
JAMF_SUCC_LOCK_DEVICE_MOBILE = "Lock command queued for mobile {id} (command UUID(s): {uuids}). The device unlocks with its existing passcode."
JAMF_SUCC_LOCK_DEVICE_MOBILE_NO_UUID = (
    "Lock command queued for mobile {id} (Jamf returned no command UUID). The device unlocks with its existing passcode."
)
# Computer lock needs a PIN to be unlockable; require a valid 6-digit numeric PIN up front.
JAMF_ERR_LOCK_PIN_REQUIRED = (
    "A 6-digit 'pin' is required to lock a computer (it is the code needed to unlock the Mac afterward). Provide exactly 6 digits."
)
JAMF_ERR_LOCK_PIN_INVALID = "Invalid pin '{pin}'; the computer unlock PIN must be exactly 6 ASCII digits (0-9)."
JAMF_LOCK_MOBILE_PIN_IGNORED_NOTE = " (a supplied PIN was ignored - a mobile device unlocks with its existing passcode, not a PIN)"
# --- clear passcode (#43): MOBILE-ONLY, same async MDM-command engine, CLEAR_PASSCODE ---
# Apple's ClearPasscode removes the device passcode on iOS/iPadOS; macOS has no equivalent
# clearable passcode via this MDM command, so an explicit 'computer' device_type is rejected
# up front. CLEAR_PASSCODE carries the escrowed unlockToken. "queued" not "cleared": async + the
# device may be offline (it applies on next check-in).
JAMF_PROGRESS_CLEAR_PASSCODE = "Queuing a clear-passcode command for {device_type} {id}..."
JAMF_SUCC_CLEAR_PASSCODE = "Clear Passcode command queued for {device_type} {id} (command UUID(s): {uuids})"
JAMF_SUCC_CLEAR_PASSCODE_NO_UUID = "Clear Passcode command queued for {device_type} {id} (Jamf returned no command UUID)"
# Jamf Pro needs the device's escrowed unlock token (mobile detail ios.unlockToken) in
# CLEAR_PASSCODE's commandData; a device that never reported one can't have its passcode cleared.
JAMF_CLEAR_PASSCODE_UNLOCK_TOKEN_KEY = "unlockToken"
JAMF_ERR_CLEAR_PASSCODE_NO_UNLOCK_TOKEN = (
    "Can't clear the passcode on mobile {id}: Jamf Pro has no escrowed unlock token for it (the device must be "
    "supervised and have reported one). Nothing was sent"
)
JAMF_ERR_CLEAR_PASSCODE_UNREADABLE_DETAIL = (
    "Can't clear the passcode on mobile {id}: Jamf Pro's device detail reply couldn't be read, so its escrowed unlock "
    "token couldn't be checked. Nothing was sent"
)
JAMF_ERR_CLEAR_PASSCODE_MOBILE_ONLY = "clear passcode is mobile-only; device_type must be 'mobile' (got '{device_type}'). CLEAR_PASSCODE removes an iOS/iPadOS device passcode; macOS has no equivalent clearable passcode via this MDM command."
# --- send custom MDM command (#53): the generic escape hatch, same async engine ---
# Queues ANY MdmCommandType via POST /pro/v2/mdm/commands. We validate command_type against the
# enum, gate a destructive command behind an explicit confirm, and parse command_data (a JSON
# object) up front; everything else is the shared send_mdm_command engine. "queued" not "done":
# async + the device may be offline. The destructive-gating policy is THIS connector's design and
# an OPEN decision (see the consts above / the action verbose).
JAMF_PROGRESS_CUSTOM_COMMAND = "Queuing a {command} command for {device_type} {id}..."
JAMF_SUCC_CUSTOM_COMMAND = "{command} command queued for {device_type} {id} (command UUID(s): {uuids})"
JAMF_SUCC_CUSTOM_COMMAND_NO_UUID = "{command} command queued for {device_type} {id} (Jamf returned no command UUID)"
# Reject an unknown/typo'd command_type up front (before any API call) - we do NOT silently forward
# arbitrary strings to Jamf.
JAMF_ERR_CUSTOM_COMMAND_REQUIRED = "Required parameter 'command_type' is missing or empty"
JAMF_ERR_CUSTOM_COMMAND_UNKNOWN = "Unknown command_type '{command}'; it is not a recognized Jamf MdmCommandType. Valid values: {allowed}"
# A BLOCKED command_type is rejected outright (before the confirm-gate) - even confirm=true
# cannot send it through the generic action; the operator must use the dedicated action instead.
JAMF_ERR_CUSTOM_COMMAND_BLOCKED = "Command type '{command}' is blocked in the generic send-custom-MDM-command action; use the dedicated wipe action (issue #7), which has wipe-specific safeguards."
# Confirm-gated commands need an explicit confirm (this connector's safety gate, NOT a Jamf rule).
JAMF_ERR_CUSTOM_COMMAND_NEEDS_CONFIRM = "command_type '{command}' is DESTRUCTIVE (e.g. a passcode/restrictions clear, account deletion, or a forced shutdown/restart); pass confirm=true to send it. This is a safety gate enforced by this connector, not by Jamf."
# command_data, if given, must be a JSON object (dict) - reject invalid JSON or a non-object loudly.
JAMF_ERR_CUSTOM_COMMAND_DATA_INVALID_JSON = (
    'command_data is not valid JSON: {detail}. Provide a JSON object of extra commandData fields, e.g. {{"DeviceName": "new-name"}}'
)
JAMF_ERR_CUSTOM_COMMAND_DATA_NOT_OBJECT = "command_data must be a JSON object (a {{...}} mapping of commandData fields), not a {kind}"
# --- wipe device (#7, correct): the DESTRUCTIVE Apple ERASE_DEVICE command ---
# Queued + irreversible. Confirmation gate: `confirm` must equal the target device_id.
JAMF_PROGRESS_WIPE_DEVICE = "Queuing an erase (wipe) command for {device_type} {id}..."
JAMF_SUCC_WIPE_DEVICE = "Erase (wipe) command queued for {device_type} {id} (command UUID(s): {uuids}). This is IRREVERSIBLE - the device erases on its next check-in."
JAMF_SUCC_WIPE_DEVICE_NO_UUID = "Erase (wipe) command queued for {device_type} {id} (Jamf returned no command UUID). This is IRREVERSIBLE - the device erases on its next check-in."
JAMF_ERR_WIPE_NOT_CONFIRMED = "Wipe NOT performed: the 'confirm' parameter must exactly equal the target device_id ('{device_id}') to authorize this irreversible erase. No command was sent."
# When an erase PIN was supplied for a computer, surface it - a legacy Mac REQUIRES it to
# reinstall macOS after the wipe (per Jamf's "returning an MDM-erased computer to service"),
# so it must not be lost. Appended to the success message; also carried in the row + summary.
JAMF_WIPE_PIN_NOTE = " ERASE PIN: {pin} - record this now; a legacy Mac requires it to reinstall macOS after the wipe."
JAMF_ERR_WIPE_OBLITERATION_UNSUPPORTED = (
    "Wipe NOT performed: obliteration_behavior ('{value}') isn't supported through the Jamf Platform API Gateway - its erase "
    "endpoint has no equivalent setting. Leave obliteration_behavior empty to erase with Jamf's default behavior. No command was sent."
)
JAMF_ERR_WIPE_FAILED = (
    "Could not queue the erase for {device_type} {id}: {detail}. Common causes: the device isn't enrolled, or the Jamf Account "
    "integration lacks the destructive-device-actions:execute capability (or devices:read for the device lookup)"
)
JAMF_ERR_WIPE_BAD_RESPONSE = (
    "The erase request for {device_type} {id} returned an unexpected response, so it can't be confirmed as queued. "
    "Check the device's management history in Jamf Pro before retrying - this is an IRREVERSIBLE action"
)
# --- list group members (#42, investigate): inverse of get group membership (#38) ---
# "what devices are in this group" vs #38's "what groups is this device in". Reads the
# Classic group record (computergroups/mobiledevicegroups by id/name - reused from #9) and
# lists its members. CLASSIC is the only uniform path: it returns is_smart + the member list
# (computers[]/mobile_devices[], each with id + name) in one shape for BOTH smart and static.
# The Pro API is fragmented and incomplete here - the Pro computer static-group-membership
# endpoint does not exist (404 live), and Pro computer-smart returns bare IDs with no names.
JAMF_PROGRESS_LIST_GROUP_MEMBERS = "Listing members of {device_type} group {group}..."
JAMF_SUCC_LIST_GROUP_MEMBERS = "Found {count} member(s) in {device_type} group '{group}'"
# A membership audit must never silently undercount. If the members value is an
# unexpected shape (not a list, not the single-object Classic quirk, not absent),
# fail loudly rather than report a false "0 members".
JAMF_ERR_GROUP_MEMBERS_BAD_SHAPE = (
    "Group {group} returned an unexpected '{members_key}' shape ({shape}); refusing to report a possibly-incomplete member list."
)
# Some member rows were malformed (non-object) and dropped from the count - surfaced
# in the summary/message so an undercount is visible, never silent.
JAMF_WARN_LIST_GROUP_MEMBERS_DROPPED = " ({dropped} malformed member record(s) skipped)"

# --- disable lost mode (#49): MOBILE-ONLY, same async MDM-command engine, DISABLE_LOST_MODE ---
# Reversal of enable lost mode (#45): instructs the device to leave Lost Mode
# (unlock, drop the message, stop location reporting) on next check-in. No commandData
# fields. "queued" not "disabled": async + the device may be offline. NB Jamf queues the
# command even on an unsupervised device (verified live); supervision is needed only for
# the device to actually apply it (unlike enabling Lost Mode, which Jamf rejects unsupervised).
JAMF_PROGRESS_DISABLE_LOST_MODE = "Queuing a disable-lost-mode command for {device_type} {id}..."
JAMF_SUCC_DISABLE_LOST_MODE = "Disable Lost Mode command queued for {device_type} {id} (command UUID(s): {uuids})"
JAMF_SUCC_DISABLE_LOST_MODE_NO_UUID = "Disable Lost Mode command queued for {device_type} {id} (Jamf returned no command UUID)"
JAMF_ERR_DISABLE_LOST_MODE_MOBILE_ONLY = "disable lost mode is mobile-only; device_type must be 'mobile' (got '{device_type}'). Lost Mode is an iOS/iPadOS supervised feature with no macOS equivalent."
