# Configuring Jamf API Access

The connector talks to Jamf Pro through the **Jamf Platform API Gateway**, using a **Jamf Account integration** (OAuth client credentials). Grant the integration the **least set of capabilities** that covers the actions your playbooks call.

> Jamf Pro API Roles and Clients, and Jamf Pro usernames and passwords, are **not** supported. The gateway only accepts Jamf Account integration credentials.

## Create a Jamf Account Integration

In **Jamf Account**, go to **Integrations** and create a new integration.

1. **General details:** give the integration a name and description.

   ![Jamf Account's create-integration screen, step 1 of 3 — general details](images/api-01-create-integration-general.png)

1. **Scope:** choose **Tenant**, pick the **region** (`us`, `eu` or `apac` — new integrations default to **US**; the SOAR asset's **Region** must match it), and select the Jamf Pro tenant the connector should act on.

   ![Jamf Account's create-integration screen, step 2 of 3 — selecting the Jamf Pro tenant](images/api-01-create-integration-tenant.png)

1. **Capabilities:** add the capabilities for the actions you'll use (matrix below). Start minimal. You can edit an integration's capabilities later.

   ![Jamf Account's create-integration screen, step 3 of 3 — the capabilities picker, with a representative set of capabilities checked](images/api-01-create-api-role.png)

1. Save, then copy the **Client ID** and **Client secret** into the SOAR asset, together with the region and your **Tenant ID** (a UUID). The Tenant ID is shown on the integration's **"Level details"** tab (not the Overview tab, which only shows the Created/Expiry Date, Region, Level, Client ID/Secret and a curl command).

Integrations expire: note the expiry date and renew the integration before it lapses, or every action will fail to authenticate.

> This connector *acts* on devices, so — unlike the read-only Jamf Pro Add-on for Splunk — it needs write and command capabilities for the containment and correction actions. Grant only what your playbooks actually use.

## Capability Matrix

| If you use… | Grant on the integration |
|-------------|--------------------------|
| Any lookup / investigate action (`get device`, the `get device by …` searches, `list devices`, `get installed applications`, `get configuration profiles`, `get extension attributes`, `get group membership`, `get local user accounts`, `get lost mode location`) | `devices:read` |
| `list group members` | `device-groups:read` |
| `get compliance status` | `device-compliance-information:read` **and** `devices:read` (it checks the device exists first) |
| `get filevault recovery key` | `disk-encryption-recovery-key:read` (sensitive — grant deliberately) |
| `add to static group` / `remove from static group` | `device-groups:read` **and** `device-groups:update` |
| `update extension attribute` | `devices:update`; for **mobile devices** also `users:update` |
| `restart device` / `shut down device` | `devices:read` **and** `device-actions:execute` |
| `clear passcode` / `disable lost mode` | `devices:read` **and** `device-actions:execute` |
| `send blank push` | `devices:read` **and** `device-actions:execute` |
| `redeploy management framework` | `device-actions:execute` **and** `computer-check-in:read` |
| `flush mdm commands` | `device-actions:delete` (some Jamf Account views have been seen to offer only Read and Execute for device actions; Execute isn't enough) |
| `update inventory` (mobile only) | `destructive-device-actions:execute` — see the note below |
| `lock device` | `devices:read` **and** `destructive-device-actions:execute` |
| `enable lost mode` | `devices:read`, `destructive-device-actions:execute` **and** `devices:create` |
| `set recovery lock` | `devices:read` **and** `recovery-lock:execute` (sensitive — grant deliberately) |
| `wipe device` | `devices:read` **and** `destructive-device-actions:execute` |
| `test connectivity` | None — it checks the credentials, not the capabilities (see Notes) |

**To allow every available action**, grant these 13 capabilities: `devices:read`, `devices:update`, `devices:create`, `users:update`, `device-groups:read`, `device-groups:update`, `device-compliance-information:read`, `disk-encryption-recovery-key:read`, `computer-check-in:read`, `device-actions:execute`, `device-actions:delete`, `destructive-device-actions:execute`, `recovery-lock:execute`.

**For a read-only investigation playbook**, `devices:read`, `device-groups:read` and `device-compliance-information:read` are enough. Add `disk-encryption-recovery-key:read` only if the playbook should be able to read FileVault keys.

> **`update inventory` needs `destructive-device-actions:execute`.** The gateway sends it as a Jamf Pro Classic mobile device command, and that route requires the destructive capability. So you can't allow inventory updates without also allowing wipe-level actions on the same integration.

### Actions Turned Off in This Version

`send custom mdm command` is turned off in this version, so no capability unlocks it. It fails straight away with a clear message and sends nothing to Jamf. Use the Jamf Pro console for custom MDM commands.

> A missing capability returns **HTTP 403** with the gateway code `BAD_PERMISSIONS`. The gateway returns the same answer for a route it doesn't serve, so the message doesn't name the capability it wanted — use this matrix to work out which one is missing. For the MDM-command actions (`lock device`, `clear passcode`, `disable lost mode`, `set recovery lock`) the gateway picks the capability from the command type, and the action's error names the one that command needs.

## Jamf Pro Version Requirements

**Jamf Pro 11.30 or later** is required. Most actions — the device lookups, `list devices`, the inventory reads (extension attributes, configuration profiles, group membership, installed applications, local user accounts), `get filevault recovery key`, `get compliance status`, `update extension attribute`, and `wipe device` on a **computer** — read or act on computer inventory through Jamf Pro API **v4**. Earlier releases return HTTP 404 for those endpoints.

Jamf Cloud instances are upgraded automatically, so this normally needs no action.

## Notes

- **Supervision.** Lost Mode, restart and shut down only take effect on a **supervised** mobile device. Enable Lost Mode is refused outright for an unsupervised device (HTTP 500).
- **Test Connectivity proves the credentials, not the capabilities.** The version read it makes needs no capability, so a green result means the Client ID, secret, region and tenant are right. Run one real action to confirm the capabilities.
- **Least privilege.** A read-only investigation playbook needs only the read capabilities above — don't grant write or destructive capabilities you won't use.
