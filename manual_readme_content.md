## Authentication

The app reaches Jamf Pro through the **Jamf Platform API Gateway**
(`https://{region}.api.jamfcloud.com`) and authenticates with a **Jamf Account
integration** (Tenant scope): an OAuth 2.0 client credentials grant
(`POST /auth/token`) with the integration's Client ID + secret. The asset's
**Region** must match the region the integration was created in, and its
**Tenant ID** is sent on every request (`X-Tenant-Id`) to pick the Jamf Pro
tenant. Jamf Pro API Clients and Jamf Pro usernames/passwords are not
supported by the gateway. TLS certificates are always verified.

Token lifetime is controlled by an asset-level **`token_handling`** setting:

- **`reuse`** (default) — one token is cached in the asset state file (encrypted
  at rest via SOAR's `encryption_helper`, with a plaintext fallback if that
  helper is unavailable) and reused across actions until it expires (gateway
  tokens last about 15 minutes). The cache is tied to the region, tenant and
  Client ID, so changing any of them fetches a new token. Recommended for
  playbooks that run many actions across many devices, to avoid hitting the
  gateway's token-endpoint rate limits.
- **`per_action`** — a fresh token is fetched for every action run and dropped
  when the action ends (the gateway has no token-revocation endpoint). More
  isolated, at the cost of more auth calls.

## Deployment Compatibility

This app makes only outbound HTTPS calls to the Jamf Platform API Gateway — it does not
implement any REST handler, webhook receiver, or other inbound listener. It
runs the same way on SOAR Cloud, on-premises SOAR, and an Automation Broker;
there are no actions that require inbound connectivity to the SOAR host.

Device-command actions (wipe, restart, shut down, enable lost mode, etc.) are
asynchronous on the Jamf side: the action reports the command as *queued* with
a tracking UUID rather than confirming the device state has changed. This is
unaffected by deployment topology — it is how Jamf's device-command APIs
behave regardless of where the SOAR asset issuing the call runs.
