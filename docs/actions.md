# Actions

32 actions, grouped by the SOAR verb taxonomy. Every action shares a common result envelope — `action_result.status`, `action_result.message`, and an `action_result.summary`. Device actions take a Jamf **`device_id`** (contains type `jamf device id`) and, where a device can be a computer or mobile, an optional **`device_type`**. Device lookups return a normalized record including the **`management_id`** that the MDM-command actions consume — so blocks chain cleanly.

> **1 action is turned off in this version.** `send custom mdm command` stays in the app so playbooks that reference it still load, but it fails straight away with a clear message and sends nothing to Jamf.

> **Async by design.** Actions that issue an Apple MDM command return one or more **`command_uuid`** values and report the command as *queued* — the device applies it on its next check-in (it may be offline).

> **Chaining blocks.** A device lookup returns `management_id` at `action_result.data.*.management_id` — it's the same device the command actions (restart, wipe, …) act on, which each return a tracking `action_result.data.*.command_uuid`.

![Two action results side by side: get device returns the device's management_id, and restart device consumes that same value and returns a command_uuid](images/soar-03-management-id-chain.png)

*The device lookup returns the device's `management_id`; the connector threads that same value into the queued MDM command, whose result is the `command_uuid` you track.*

## Viewing Results

Each action's result appears in the **Jamf Pro** widget on the event's **Investigation** page. The left side lists every action that has run on the event, with one entry per run under it, labelled with its input and asset, for example `C02ABC123 [jamf_pro]`. The newest run opens automatically; select another run to see its result.

The five device lookups (`get device`, `get device by serial`, `get device by name`, `get device by username`, `get device by mac address`) show a device table. Empty fields show "—", and a device with no assigned user shows **Not assigned**. Select the arrow next to a name, Jamf ID, serial, user or MAC address to run another action on that value.

![The device table for get device by serial, with Name, Type, Jamf ID, Serial, User and MAC address columns; the device name, serial and MAC address are masked](images/soar-10-device-results.png)

When a search (`get device by serial`, `by name`, `by username` or `by mac address`) finds no device, the result shows the action's message instead of a table, and the action still succeeds: the lookup worked and nothing matched. A device ID that doesn't exist (`get device`), or a search that couldn't check one platform, fails instead, and the error message is shown:

![The result of get device by serial when no device matches: "No device found for serial", with the serial masked](images/soar-11-no-match.png)

`get compliance status` shows one row per compliance partner. Jamf Pro has compliance records only when a partner such as Microsoft Intune is connected, so without one the result is 0 records:

![The Jamf Pro widget listing the actions run on the event, with the get compliance status run selected and showing "Retrieved 0 compliance record(s)" and a note about compliance partners](images/soar-12-compliance-results.png)

Results are display only: playbooks read the same `action_result.data` datapaths whichever way a result is shown.

## Test (1)

| Action | Description |
|--------|-------------|
| `test connectivity` | Acquire a token from the gateway and read the Jamf Pro version to validate the asset (region, tenant, credentials, reachability). Doesn't check capabilities. No parameters. |

## Investigate (15)

| Action | Description | Key inputs |
|--------|-------------|-----------|
| `get device` | Look up a device by Jamf ID; returns a normalized record (id, type, serial, MAC, user, `management_id`). | `device_id`, opt `device_type` |
| `get device by name` | Resolve a device name / hostname to its record(s) — partial, case-insensitive. | `device_name` |
| `get device by username` | Find every device assigned to a user. | `username` |
| `get device by serial` | Look up device(s) by hardware serial. | `serial_number` |
| `get device by mac address` | Resolve a MAC address to its device record(s). | `mac_address` |
| `list devices` | Enumerate the managed fleet (computer / mobile / all). | opt `device_type`, `limit` |
| `get group membership` | List the smart + static groups a device belongs to. | `device_id`, opt `device_type` |
| `list group members` | List the devices in a group (smart or static), by id / name. | opt `group_id`, `group_name`, `device_type` |
| `get installed applications` | List the apps installed on a device (name, version, bundle id). | `device_id`, opt `device_type` |
| `get configuration profiles` | List the configuration profiles installed on a device. | `device_id`, opt `device_type` |
| `get extension attributes` | Return a device's extension attributes and values. | `device_id`, opt `device_type` |
| `get local user accounts` | List local accounts on a Mac, each with an admin flag (macOS only). | `device_id` |
| `get compliance status` | Return conditional-access compliance (COMPLIANT / NON_COMPLIANT / UNKNOWN) per vendor. | `device_id`, opt `device_type` |
| `get lost mode location` | Return a supervised device's last known Lost Mode GPS location (mobile only). | `device_id`, opt `device_type` |
| `get filevault recovery key` | Retrieve a Mac's FileVault personal recovery key (macOS only; **sensitive** — kept out of logs). | `device_id` |

> **Sensitive action output.** Some actions return secrets *in the action result*, not just keep them out of logs: `get filevault recovery key` returns the FileVault recovery key, and `lock device` returns the macOS unlock PIN. These land in the SOAR container — restrict who can view containers that run them. (`set recovery lock` never returns the password.)

## Contain (8)

| Action | Description | Key inputs |
|--------|-------------|-----------|
| `lock device` | Queue a Lock Device command. macOS needs a **6-digit PIN**, returned in the result — save it; it's the only way to unlock. Mobile uses the existing passcode + optional lock-screen message/phone. | `device_id`, opt `pin`, `message`, `phone_number`, `device_type` |
| `enable lost mode` | Lock a supervised iPhone/iPad and show a lock-screen message (mobile only; requires a message or a phone number — a footnote alone isn't enough). Lost Mode isn't re-applied after a wipe and re-enrollment. Turn it off with `disable lost mode`. | `device_id`, opt `message`, `phone_number`, `footnote`, `device_type` |
| `clear passcode` | Remove a mobile device's passcode (mobile only). Sends the device's escrowed unlock token, which Jamf Pro requires; the token is never shown in the result. | `device_id`, opt `device_type` |
| `restart device` | Queue a Restart command (mobile requires supervision). | `device_id`, opt `device_type` |
| `shut down device` | Queue a Shut Down command (mobile requires supervision). | `device_id`, opt `device_type` |
| `set recovery lock` | Set or clear the Recovery Lock password on an Apple Silicon Mac (macOS only). The password is never written to logs/results. | `device_id`, opt `operation`, `password` |
| `add to static group` | Add a device to a **static** group (smart groups rejected); membership verified after the write. | `device_id`, opt `group_id`, `group_name`, `device_type` |
| `wipe device` | **Destructive, irreversible** factory wipe (Erase All Content and Settings). Requires `confirm` to exactly equal `device_id` before it fires. `obliteration_behavior` isn't supported through the gateway: a computer wipe that sets it is rejected without sending anything. | `device_id`, **`confirm`**, opt `pin`, `preserve_data_plan`, `disallow_proximity_setup` |

## Correct (6)

| Action | Description | Key inputs |
|--------|-------------|-----------|
| `update inventory` | Queue an inventory update (recon) on a mobile device (mobile only). | `device_id`, opt `device_type` |
| `redeploy management framework` | Redeploy the Jamf management framework to a Mac whose management is degraded (macOS only). | `device_id` |
| `send blank push` | Wake a device into checking in (no-op MDM push). | `device_id`, opt `device_type` |
| `flush mdm commands` | Clear a device's pending / failed MDM command queue. | `device_id`, opt `status`, `device_type` |
| `update extension attribute` | Set an extension attribute value on a device (reports "accepted", not confirmed). | `device_id`, `ea_id`, opt `value`, `device_type` |
| `disable lost mode` | Reverse enable lost mode — unlock, drop the message, stop location (mobile only). | `device_id`, opt `device_type` |

## Generic (2)

| Action | Description | Key inputs |
|--------|-------------|-----------|
| `remove from static group` | Remove a device from a static group (smart groups rejected); verified after the write. | `device_id`, opt `group_id`, `group_name`, `device_type` |
| `send custom mdm command` | The escape hatch: queue an arbitrary Apple MDM command type. `ERASE_DEVICE` is blocked entirely; other destructive types require `confirm=true`. **Turned off in this version** — fails with a clear message and sends nothing; use the Jamf Pro console. | `device_id`, `command_type`, opt `command_data`, `confirm`, `device_type` |

See [Configuring Jamf API Access](configuring-jamf-api-access.md) for the capability each action needs.
