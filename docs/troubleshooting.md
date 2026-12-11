# Troubleshooting

## Test Connectivity fails

- **Connection refused / timed out** — the SOAR host can't reach the gateway. Check DNS, firewall/NAT and proxies for outbound HTTPS (443) to `https://{region}.api.jamfcloud.com` for your region.
- **HTTP 401 on the token request** — the gateway rejected the credentials. Check the Client ID and secret, and that **Region** matches the region the Jamf Account integration was created in (new integrations default to **US**; a region mismatch is also a 401). Also check the integration hasn't expired.
- **HTTP 403 `OWNERSHIP_FORBIDDEN`** — the **Tenant ID** on the asset isn't a tenant this integration can act on. Re-check the Tenant ID and the integration's tenant scope.
- **"Region must be one of…" / "Tenant ID must be a UUID…"** — the asset is missing a value or has a typo; every action fails with this message until it's fixed. An asset configured before the gateway migration needs **Region** and **Tenant ID** filled in.
- **TLS / certificate error** — the SOAR host doesn't trust the certificate it was shown for `*.api.jamfcloud.com`. This usually means a TLS-inspecting proxy sits in between; install that proxy's CA chain on the SOAR host. Certificate verification is always on and can't be turned off.

## An action returns HTTP 403 `BAD_PERMISSIONS`

The Jamf Account integration is missing a capability that action needs. The gateway's 403 doesn't name the missing capability (and it gives the same answer for a route it doesn't serve), so work from the [capability matrix](configuring-jamf-api-access.md) rather than the error text.

Common cases:

- `update inventory` needs **`destructive-device-actions:execute`**, not just a read or update capability.
- `enable lost mode` needs **`devices:create`** as well as `destructive-device-actions:execute`.
- Mobile `update extension attribute` needs **`users:update`** as well as `devices:update`.
- `get filevault recovery key` needs **`disk-encryption-recovery-key:read`**; it isn't implied by `devices:read`.
- `get compliance status` needs **`device-compliance-information:read`**.
- `lock device` needs **`destructive-device-actions:execute`**; `device-actions:execute` isn't enough.
- `set recovery lock` needs **`recovery-lock:execute`**.
- `flush mdm commands` needs **`device-actions:delete`**. If the integration's capability list in Jamf Account doesn't offer a **Delete** option for device actions (only Read and Execute), flushing isn't possible with that integration yet. Granting Execute instead still returns 403.

## `clear passcode` says there's no escrowed unlock token

Jamf Pro can only clear a passcode with the device's unlock token, which the device reports to Jamf Pro when it's supervised and has a passcode. The connector reads it from the device record (no extra capability beyond `devices:read`) and never shows it. If the device hasn't reported one, the action fails before anything is sent. Check the device is supervised and has checked in since its passcode was set.

## An action says it's turned off in this version

`send custom mdm command` fails straight away with this message. It's turned off in this version of the app, and no capability changes that. Nothing was sent to Jamf. Use the Jamf Pro console for custom MDM commands.

## An action returns HTTP 404 on a `/pro/v4/computers-inventory…` path

Your Jamf Pro is older than **11.30**, not missing the device. The connector reads computer inventory through Jamf Pro API **v4**, which earlier releases don't provide. This affects the device lookups, `list devices`, the inventory reads, and `wipe device` on a **computer**.

Tell the two 404s apart from Jamf's response body:

| Body | Meaning |
|---|---|
| `"errors": []` (empty) | The **path** doesn't exist — Jamf Pro is too old for v4. Upgrade. |
| `"errors": [{"code": …}]` (populated) | The path is fine; the **resource** doesn't exist — e.g. `INVALID_ID` for an unknown device, or no FileVault record for that Mac. |

Jamf Cloud instances are upgraded automatically, so this normally only affects self-hosted deployments.

## A device search says "INCONCLUSIVE"

The search matched nothing, but one platform (computers or mobile devices) couldn't be searched — so the connector refuses to report "no device found", which would be an unprovable negative a playbook might act on. Check `summary.skipped` for the underlying reason: usually a missing `devices:read` capability, or the v4 404 above.

## A mobile command is "queued" but nothing happens on the device

Supervised-only commands — **restart** and **shut down** — are accepted and queued by Jamf but rejected by an **unsupervised** device on check-in. Confirm the device is supervised. And remember all device commands are queued: an offline device applies the command when it next checks in.

## `enable lost mode` returns HTTP 500

The device isn't **supervised**, or it's **already in Lost Mode** — Jamf returns the same error for both, so check the device in Jamf Pro.

## A command action says the outcome is unknown

`restart device`, `shut down device`, `wipe device`, `lock device`, `clear passcode`, `enable lost mode`, `disable lost mode` and `set recovery lock` say this when the request timed out, lost its connection, or the gateway answered 502/503/504. The command **may have been queued**. Check the device's management history in Jamf Pro before running the action again — otherwise the command could be sent twice.

## A command action says it "can't be confirmed as queued"

Jamf answered with success, but the reply didn't name the target device and a command UUID, so the connector won't claim the command was queued. Check the device's management history in Jamf Pro before retrying.

## A command action failed with HTTP 429 or 401 and says "re-run"

The connector never sends a device command twice on its own. A rate-limited (429) or unauthorized (401) command request is reported as failed instead of being retried; run the action again.

When the 429 is the gateway's own rate limit, the request never ran, so you can simply run the action again. Any other 429 means the request may have reached Jamf Pro, so the message also says it **may have been queued**: check the device's management history in Jamf Pro first.

## A command action failed with HTTP 500

For `wipe device`, `lock device`, `clear passcode`, `disable lost mode` and `set recovery lock`, an HTTP 500 from Jamf Pro means Jamf Pro couldn't queue the command, so nothing was sent to the device. The message lists the likely causes; fix the cause and run the action again.

For `restart device`, `shut down device` and `enable lost mode`, and for any 500 that doesn't come from Jamf Pro itself, the message also says the command **may have been queued**. Check the device's management history in Jamf Pro before running the action again.

## An action reports "device not found"

The device ID didn't resolve. Confirm you passed a Jamf Pro **device ID** (a positive whole number, not a serial or name; anything else is rejected before a request is sent) and the right **device type**. Computers and mobile devices are numbered separately, so the same number can be a computer and an iPad, and the type selects which record is read. If *every* computer ID reports not-found, check the 404 section above instead — that's a Jamf Pro version problem, not a device ID problem.

## A playbook's approval prompt never appears

The playbook run finishes with status success, but no prompt shows up under **Approvals** and the wipe or
quarantine step never runs. The prompt block's approver doesn't exist on your SOAR instance. The Jamf playbook
templates ship with a placeholder role such as `<security-analyst-role>`; SOAR skips a prompt whose user or role
doesn't exist, without an error. Open the playbook, select the prompt block, set **Recipients** to a real user
or role, then save and run it again.

## Where to Find Action Logs

This connector logs via SOAR's own action/container logging (`save_progress` /
`debug_print`), not a separate app log file. To see what an action did on a
given run, open the container in SOAR, select the action's run, and view its
**Action Logs** / debug data — `save_progress` messages there include the
device ID and command type for that step.

## Where to Get Help

[Open an issue on GitHub](https://github.com/splunk-soar-connectors/jamf/issues) or ask in the [#splunk channel on MacAdmins Slack](https://macadmins.slack.com).
