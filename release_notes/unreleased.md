**Unreleased**

## Overview

This is a complete rewrite of the Jamf Pro connector, replacing the previous
community-maintained version (basic-auth only, 3 actions: `test connectivity`,
`get system info`, `get user`) with a Jamf-authored connector built on the
modern Jamf Pro API.

**This is a breaking change for existing installs.** The action set, asset
configuration, and authentication model are all new — playbooks built against
the previous version's `get system info` / `get user` actions will need to be
rebuilt against the new action catalogue below. Re-run **Test Connectivity**
after upgrading.

**Breaking: the connector now talks to Jamf through the Jamf Platform API
Gateway.** Existing assets must be reconfigured after upgrading:

- **Base URL** and **Authentication method** are removed. Set **Region** (`us`,
  `eu` or `apac` — the region the integration was created in) and **Tenant ID**
  (your Jamf Pro tenant UUID) instead.
- Credentials must come from a **Jamf Account › Integrations** client with
  Tenant scope. Jamf Pro API Roles/Clients and username/password are no longer
  supported.
- Until a Region and Tenant ID are set, every action fails with a message naming
  the missing field.
- **Verify server certificate** is removed. TLS certificates are always
  verified, because the gateway is always a Jamf-owned `*.api.jamfcloud.com`
  host. An asset saved with verification turned off now verifies anyway.

## What's new

- **32 actions** across investigate, contain, and correct.
  - **Investigate (15)** — resolve a device by ID, serial, name, username, or
    MAC; list the fleet; read group membership and members, installed apps,
    configuration profiles, extension attributes, local accounts, compliance
    status, Lost Mode location, and the FileVault recovery key.
  - **Contain (8)** — lock, enable Lost Mode, clear passcode, restart, shut
    down, set Recovery Lock, add to a static group, and (destructive) wipe.
  - **Correct (6)** — update inventory, redeploy the management framework,
    send a blank push, flush MDM commands, update an extension attribute,
    disable Lost Mode.
  - **Generic / Test (3)** — remove from a static group, send a custom MDM
    command, test connectivity.
- Supports both computers (macOS) and mobile devices (iOS/iPadOS/tvOS).
- **Clearer results for device lookups and compliance status.** The five device
  lookups and get compliance status show a readable table, with "Not assigned" or
  "—" for empty fields, and the action's own message (for example "No device found
  for serial …") when a search finds nothing. Serial, device ID,
  name, username and MAC address open SOAR's action menu. Display only: the data and
  datapaths playbooks read are unchanged.
- Authenticates through the Jamf Platform API Gateway with a Jamf Account
  integration's client credentials (Client ID + secret), with a configurable
  token-reuse policy — see `manual_readme_content.md`. Requests throttled by the
  gateway (HTTP 429) are retried automatically when they are safe to repeat
  (reads, and the static-group, mobile extension-attribute and flush writes);
  MDM commands and other POST/PATCH requests are never re-sent and fail with a
  "re-run once the limit clears" message.
- Device searches (`get device by name`/`by username`/`by mac address`/`by
  serial`) check both computers and mobile devices; if one platform can't be
  searched (e.g. a missing read privilege) and nothing matched on the other,
  the action fails with an *INCONCLUSIVE* message rather than reporting a
  false empty success, so a playbook branching on "no device found" can trust
  the result.
- Destructive actions are guarded: **wipe device** requires a confirmation
  matching the target device ID, and **send custom MDM command** (turned off
  in this version — see Known issues) blocks `ERASE_DEVICE` and gates other
  destructive command types.
- **Device commands are never sent twice by the connector.** A rate-limited
  (HTTP 429) or unauthorized (HTTP 401) device command (restart, shut down,
  wipe, lock, clear passcode, Lost Mode on or off, Recovery Lock) fails with "re-run the action" rather than being re-sent. If the
  request times out, or the gateway answers 502/503/504, the action says the
  outcome is unknown and the command may have been queued — check the device's
  management history in Jamf Pro before retrying.
- **Enable Lost Mode** goes through the gateway's Classic command API and needs
  the `destructive-device-actions:execute` and `devices:create` capabilities.
  Lost Mode is not re-applied automatically after a wipe and re-enrollment.
- **Lock, clear passcode, disable Lost Mode and set Recovery Lock** go through
  the gateway's Jamf Pro MDM commands endpoint. Lock needs
  `destructive-device-actions:execute`, set Recovery Lock needs the
  `recovery-lock:execute` capability, and clear passcode and disable Lost Mode
  need `device-actions:execute` (all also need `devices:read`). These actions
  only report a command as queued when Jamf's reply names it; otherwise they
  say it can't be confirmed and to check management history before retrying.
- **Wipe** goes through the gateway's Jamf Pro erase endpoints and needs the
  `destructive-device-actions:execute` capability. The confirmation gate is
  unchanged.
- **Restart and shut down** go through the gateway's Device Management Actions
  API. The connector matches the device to exactly one Platform device by
  serial number, and sends nothing if it can't. Results add a
  `platform_device_id` field; the existing fields are unchanged. The Jamf
  Account integration needs `devices:read` and `device-actions:execute`.
- `device_id` and `group_id` must be Jamf Pro IDs (positive whole numbers).
  Any other value fails the action before anything is sent to Jamf, so an
  untrusted artifact or prompt value can't redirect a request to a different
  endpoint.
- Sensitive values (FileVault recovery key, Recovery Lock password) are kept
  out of messages, summaries, and logs.
- Requires **Jamf Pro 11.30 or later** (computer inventory uses Jamf Pro API
  v4). Jamf Cloud instances are upgraded automatically; older self-hosted
  instances will see HTTP 404 on computer-inventory actions.

## Known issues

- **Send custom MDM command is turned off in this version.** It fails straight
  away with an error saying so, without sending anything to Jamf. Send custom
  commands from the Jamf Pro console.
- **Enable Lost Mode requires a message or a phone number.** A footnote on
  its own is rejected before anything is sent, because Jamf rejects a Lost Mode
  command without one of them.
- **`wipe device` does not support `obliteration_behavior`.** The gateway's
  erase endpoints have no equivalent, so a computer wipe that sets it fails
  without sending anything. Leave it empty to erase with Jamf's default
  behavior.
- **`update extension attribute` cannot clear a value.** Jamf's API clears
  the attribute when sent an empty value, but SOAR discards empty string
  parameters before an action runs, so that value never reaches the
  connector. A future release will add an explicit set/clear option.
- **`update extension attribute` does not validate the attribute ID.** Jamf
  accepts a write to a nonexistent extension-attribute ID, ignores it, and
  returns success. Read the value back with `get extension attributes` if
  confirmation matters.
- **`enable lost mode` fails with HTTP 500** when the device isn't
  supervised, and also when it's already in Lost Mode. The error doesn't say
  which, so check the device in Jamf Pro.

## Requirements

- Splunk SOAR 7.0.0+ (Cloud or On-premises) — Python 3.13.
- A Jamf Pro instance reachable through the Jamf Platform API Gateway, and a
  Jamf Account integration (Tenant scope) with least-privilege capabilities for
  the actions you use.
