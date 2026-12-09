# Using the Playbooks

The connector gives you the building blocks; the companion **[playbook templates](https://github.com/Jamf-Concepts/jamf-splunk-soar-playbooks)** chain them into complete, ready-to-adapt incident-response flows.

## Getting the Templates

Splunk SOAR manages playbooks in git-backed repositories. Two ways to bring the templates in:

1. **Source control (recommended).** In SOAR, go to **Administration → Source Control** and add the playbooks repo. SOAR clones it and keeps the playbooks in sync as the repo updates.
1. **`.tgz` import.** Import an individual playbook from a `.tgz` export via the Playbooks UI — handy for one-off sharing or air-gapped installs.

Each template is generic — group IDs, timer durations, and analyst addresses are marked placeholders you set for your environment. The action blocks use the asset name **`jamf_pro`**: if your asset has that name, the templates run without changing the asset on each block (see [Installation](installation.md#3-configure-an-asset)).

## Getting Events into SOAR

A playbook only runs when an event arrives for it to act on. SOAR doesn't detect anything itself — detection happens in **Splunk**, and the alert is handed to SOAR, where it becomes a **container** (a case) holding **artifacts** (the facts the alert carried: device serial, username, MAC address). Your playbook reads those artifacts — this is the "whatever the alert carried" that the resolve step below starts from.

Setting this up is a one-time connection between Splunk and SOAR, then a per-alert "send to SOAR" step.

### 1. Connect Splunk to SOAR (One-Time)

The link runs through the **Splunk App for SOAR Export**, installed on the **Splunk** side (not SOAR).

1. **In Splunk SOAR — get an auth token.** Go to **Administration → User Management → Users** and create (or pick) an **automation user**. Set its **Allowed IPs** to your Splunk host, and add the **Observer** role if you want custom severity levels to sync. Edit the user and copy the blob from **Authorization Configuration for REST API** — it looks like: `{ "ph-auth-token": "…", "server": "https://your-soar-host" }`

   ![The automation user's Edit User dialog, showing Allowed IPs, the Authorization Configuration for REST API blob, and the role assignment](images/soar-04-rest-authorization.png)

   *Leave the `Show Token` toggle off while you're showing this screen to anyone else — the token is a credential.*

1. **In the Splunk App for SOAR Export — add the server.** Open the app, go to **Configurations → Create Server**, paste the token into **Authorization Configuration**, give the server a name, and **Save**.

1. **Test it.** On the new server entry choose **Manage → Test Connectivity** (and optionally **Manage → Sync Playbooks**).

### 2. Send Events to SOAR

With the connection in place, hand events to SOAR one of two ways:

- **From Splunk Enterprise Security (ES) — notable events.** On Incident Review, run **Run Adaptive Response Actions → Send to SOAR** on a notable (or automate it in the correlation search). Each notable becomes a container; the correlation-search description carries over. Most common production path — ES detects, SOAR responds.
- **From Splunk Core (no ES) — alert action.** A saved search or scheduled alert uses the **Send to SOAR** alert action. One alert → one container. Works on any Splunk deployment.

> The notable-event / Incident Review path is **ES-only**; the alert-action path works without ES. Both require the connection from step 1 and network reachability from Splunk to SOAR.

### 3. Scope the Playbook and Mind the Artifacts

- **Label.** Every container carries a **label** set by the send-to-SOAR step (e.g. `jamf_alert`). Scope each playbook to run only on its label so it fires on the right events and nothing else.
- **Artifacts.** The device identifiers the alert carried (serial, name, username, MAC) land in the container's artifacts — that's what the first action in every template resolves to a Jamf device record. Make sure the alert you send to SOAR actually includes a device identifier the resolve step can use.

![A SOAR container showing its label alongside an artifact whose CEF fields carry the device serial number](images/soar-07-container-artifacts.png)

*The container's label is top-left (`events` in this example); the artifact below carries the device identifier in a named CEF field — here `serialNumber`, which is what the templates' resolve step reads.*

> Full setup detail is on the Splunk side — see [Connect the Splunk App for SOAR Export to Splunk SOAR](https://docs.splunk.com/Documentation/SOARExport/latest/UserGuide/ConfigureSOARserver) and [Run adaptive response actions to send notable events to SOAR](https://docs.splunk.com/Documentation/SOARExport/latest/UserGuide/Adaptiveresponseactions).

## The Response Backbone

Every template follows the same shape:

> **resolve device → contain → enrich / notify → (timer) → analyst approval gate → destructive step**

- **Resolve** the device from whatever the alert carried (serial, name, username, MAC) into a Jamf device record.
- **Contain** it (lock, Lost Mode, quarantine group, restart or shut down).
- **Enrich / notify** — pull context, tell the analyst or a channel.
- **Approval gate** — a human decision before anything irreversible.
- **Destructive step** — only after approval.

## Safety Model

**Every destructive step — wipe, erase, mass group change — sits behind an analyst-in-the-loop approval prompt. Never fully automate a wipe.**

![A SOAR approval prompt mid-playbook-run asking the analyst to approve a remote wipe, after Lost Mode was enabled, with the serial masked](images/soar-08-approval-prompt.png)

*The gate names the device, states plainly that the action is irreversible, and waits. The playbook takes the destructive branch only on an explicit approval — a timeout or a decline ends the run.*

The connector enforces its own brakes to back this up: `wipe device` requires a `confirm` value that exactly matches the target device ID, and `send custom mdm command` (turned off in this version) blocks `ERASE_DEVICE` outright. But the playbook-level approval gate is the primary control — keep it.

## The templates

Eight templates, each named `Jamf - …` in SOAR:

| Template | What it does |
|----------|--------------|
| **Lost or Stolen Device** | Resolves the device by serial, enables Lost Mode (mobile) or locks it (computer), adds a containment note, and wipes only after an analyst approves. |
| **Compromised User Device Sweep** | Finds every device assigned to a username, contains each one (quarantine group, lock, blank push), then shows the analyst the full list before any wipe. |
| **IdP Breach Bulk Quarantine** | Quarantines a batch of affected devices behind one up-front approval that shows the full scope. Batch size is capped and bulk wipe is excluded. |
| **Malicious App or File Containment (macOS)** | Confirms the flagged app is installed on the Mac, isolates it in a static group, locks it, and gates any wipe behind an analyst. |
| **FileVault Recovery Access (macOS)** | Retrieves a Mac's FileVault recovery key with device context, secures the Mac (Recovery Lock and lock), and gates any erase behind an analyst. |
| **Compliance Drift and MDM Tamper Remediation** | Tries to fix first (redeploy the management framework, force a check-in), re-checks compliance, and only contains the Mac if it's still non-compliant. Wipe is gated. |
| **Device Enrichment and Triage** | Read-only: resolves the device, gathers context and writes a summary note. No destructive step. |
| **Device Enrichment (Input)** | The reusable sub-playbook the other templates call to enrich a device. |
