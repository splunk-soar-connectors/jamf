# Installation

The Jamf SOAR connector runs inside Splunk SOAR.

## Requirements

- **Splunk SOAR** (Cloud or On-premises), **7.0.0+**.
- **Jamf Pro 11.30 or later.** Most actions read computer inventory through Jamf Pro API **v4**; earlier releases return HTTP 404. Jamf Cloud instances are upgraded automatically.
- A **Jamf Pro tenant**, reached through the **Jamf Platform API Gateway**: SOAR needs outbound HTTPS (port 443) to `https://{region}.api.jamfcloud.com` for your region (`us`, `eu` or `apac`).
- A **Jamf Account integration** with Tenant scope for that tenant (see step 2).

## 1. Install the App

- **From Splunkbase (once listed):** search for **Jamf Pro** in the SOAR app catalogue and install it.
- **From a file:** in Splunk SOAR go to **Apps → Install App**, drag the connector `.tgz` into the upload area (or click to browse), and choose **Install**. It appears in the app list as **Jamf Pro** (publisher: Jamf).

![Splunk SOAR's Install App dialog with the connector tarball staged for upload](images/soar-09-install-app.png)

## 2. Create a Jamf Account Integration

The connector authenticates through the Jamf Platform API Gateway with a **Jamf Account integration** (OAuth client credentials). Jamf Pro API Roles and Clients, and Jamf Pro usernames and passwords, aren't supported. Create the integration and grant least-privilege capabilities *before* configuring the asset — see **[Configuring Jamf API Access](configuring-jamf-api-access.md)**.

## 3. Configure an Asset

Open the Jamf Pro app and choose **Configure New Asset**. Name the asset **`jamf_pro`**: the Jamf playbook
templates use that asset name, so their action blocks don't need the asset changed. You can't rename an asset after it's added.

| Field | Config key | Required | What to enter |
|-------|------------|----------|---------------|
| **Region** | `region` | Yes | `us`, `eu` or `apac` — the region the Jamf Account integration was created in |
| **Tenant ID** | `tenant_id` | Yes | Your Jamf Pro tenant ID (a UUID). It's sent with every request to pick the tenant |
| **Client ID** | `credential_id` | Yes | The integration's Client ID |
| **Client secret** | `credential_secret` | Yes | The integration's Client secret |
| **Token handling** | `token_handling` | No | `reuse` (cache and reuse the token across actions — default) or `per_action` (fresh token per action) |

TLS certificates are always verified; there's no option to turn verification off.

![The Configure New Asset form, showing the region, tenant and credential fields](images/soar-01-asset-form.png)

## 4. Test Connectivity

From the asset page, run **Test Connectivity**. The connector requests an access token from the gateway and reads the Jamf Pro version; a green result confirms the region, tenant, credentials and reachability. It doesn't check the integration's capabilities — run one real action for that. If it fails, see [Troubleshooting](troubleshooting.md).

![A successful Test Connectivity result for the Jamf Pro asset](images/soar-02-test-connectivity.png)

## 5. Use It

The asset is now available to playbooks and the action runner. Chain the actions into a response, or bring in the companion [playbook templates](using-the-playbooks.md).
