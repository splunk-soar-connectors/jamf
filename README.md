# Jamf SOAR Connector for Splunk

Take action on Apple devices from inside Splunk SOAR. This connector wraps the Jamf Pro API as standard SOAR actions — look up a device, lock it, add it to a group, run MDM commands, wipe it — so your playbooks can respond to a threat on a Mac, iPhone, or iPad without an analyst ever leaving Splunk.

- **App name** Jamf Pro 
- **Version** 2.0.0 
- **Publisher** Jamf
- **Requirements** Splunk SOAR (Cloud or On-prem), 7.0.0+, Jamf Pro 11.30 or later, reached through the Jamf Platform API Gateway with a Jamf Account integration

## Documentation

- **[Installation](docs/installation.md)** — install the app in SOAR and configure a Jamf asset
- **[Configuring Jamf API Access](docs/configuring-jamf-api-access.md)** — create the Jamf Account integration and grant least-privilege capabilities
- **[Actions](docs/actions.md)** — the full catalogue of 32 actions, grouped by category
- **[Using the playbooks](docs/using-the-playbooks.md)** — the companion incident-response templates and the safety model
- **[Troubleshooting](docs/troubleshooting.md)** — common errors and how to fix them

## Quick Start

1. Install the app in Splunk SOAR (**Apps → Install App**, or from Splunkbase).
1. In Jamf Account, create an integration (Tenant scope) with the capabilities for the actions you'll use — see [Configuring Jamf API access](docs/configuring-jamf-api-access.md).
1. In SOAR, configure a **Jamf Pro** asset with the integration's region, your Tenant ID and the Client ID + secret, and run **Test Connectivity**.
1. Chain the actions in a playbook — or start from the [playbook templates](https://github.com/Jamf-Concepts/jamf-splunk-soar-playbooks).

## What It Can Do at a Glance

- **Investigate (15)** — resolve a device by ID, serial, name, username, or MAC; list the fleet; read group membership and members, installed apps, configuration profiles, extension attributes, local accounts, compliance status, Lost Mode location, and the FileVault recovery key.
- **Contain (8)** — lock, enable Lost Mode, clear passcode, restart, shut down, set Recovery Lock, add to a static group, and (destructive) wipe.
- **Correct (6)** — update inventory, redeploy the management framework, send a blank push, flush MDM commands, update an extension attribute, disable Lost Mode.
- **Generic / Test (3)** — remove from a static group, send a custom MDM command, test connectivity.

> **Turned off in this version:** send custom MDM command. It fails with a clear message and sends nothing. Use the Jamf Pro console for custom commands.

> **MDM commands are queued, not instant.** Actions like restart and wipe may initially report as *queued* with a tracking UUID in the Jamf Pro console. Jamf Pro processes queued commands and sends a push notification to Apple. A device will receive the pending command notification only when it's online. The connector never reports "done" for a command Jamf has only accepted, but which has not yet been delivered to the device. 

## Connectivity

| Transport | Port | Service |
|-----------|------|---------|
| HTTPS | 443 | API calls to the Jamf Platform API Gateway (`https://{region}.api.jamfcloud.com`), which serves the Jamf Pro API, the Jamf Pro Classic API and the Platform device APIs |

## Help and Feedback

We appreciate your feedback. Please contact us via [GitHub Issues](https://github.com/splunk-soar-connectors/jamf/issues).

Please see [SECURITY.md](https://github.com/splunk-soar-connectors/jamf/blob/main/SECURITY.md) if you have a software vulnerability to report. 

You can also join a community of Apple/Splunk admins on [MacAdmins Slack's](https://macadmins.slack.com) #splunk channel.

## Dependencies

This project uses the following third-party/non-built-in library:

| Library | License | Repository | Purpose |
|---------|---------|------------|---------|
| requests | [Apache-2.0](https://github.com/psf/requests/blob/main/LICENSE) | [psf/requests](https://github.com/psf/requests) | HTTP client for calling the Jamf Platform API Gateway |

## Terms of Use

This project is licensed under the [MIT License](LICENSE).

Information about software components used in this project may be found in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Please see [Jamf's Privacy Policy](https://www.jamf.com/trust-center/privacy/privacy-policy/) for information on how we handle your data.

Copyright 2026, Jamf Software LLC
