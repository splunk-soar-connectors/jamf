# Copyright (c) 2026 Jamf Software, LLC

"""HTTP + auth layer for the Jamf Pro connector.

Keeps token handling and request plumbing out of the connector so each action
handler stays thin. All traffic goes through the Jamf Platform API Gateway
(``https://{region}.api.jamfcloud.com``): a Jamf Account integration's client
credentials are exchanged for a short-lived bearer token, every request carries the
tenant UUID in ``X-Tenant-Id``, and the token is managed per the ``token_handling``
choice (``reuse`` cache vs ``per_action``).
"""

import hashlib
import math
import re
import time
from urllib.parse import quote as url_quote, unquote as url_unquote
from xml.sax.saxutils import escape as xml_escape

import phantom.app as phantom
import requests

import jamf_consts as consts


# Splunk SOAR ships `encryption_helper` for encrypting secrets at rest in the app state
# file (available on the SOAR platform, e.g. 8.x). Import it defensively so the connector
# still imports/runs where it's absent (dev machines, unit tests without the stub); when
# absent we fall back to storing the token as-is - no worse than before, never a crash.
try:
    import encryption_helper
except ImportError:  # pragma: no cover - exercised implicitly when the platform lib is absent
    encryption_helper = None


class JamfClient:
    """Client for the Jamf Pro Platform gateway and Classic APIs used by the connector's actions."""

    def __init__(self, connector, config):
        self._connector = connector
        # Region and tenant pick the gateway host and the X-Tenant-Id header. Both are
        # validated here (raised, surfaced by the connector's initialize()) so a malformed value
        # fails with a clear reason instead of an opaque gateway 400/404 on the first request.
        region = str(config.get(consts.JAMF_CONFIG_REGION) or "").strip().lower()
        if region not in consts.JAMF_GATEWAY_REGIONS:
            raise ValueError(consts.JAMF_ERR_INVALID_REGION.format(allowed=", ".join(consts.JAMF_GATEWAY_REGIONS), region=region))
        tenant_id = str(config.get(consts.JAMF_CONFIG_TENANT_ID) or "").strip().lower()
        if not re.match(consts.JAMF_TENANT_ID_PATTERN, tenant_id):
            raise ValueError(consts.JAMF_ERR_INVALID_TENANT_ID.format(tenant_id=tenant_id))
        self._region = region
        self._tenant_id = tenant_id
        self._base_url = consts.JAMF_GATEWAY_URL_TEMPLATE.format(region=region)
        self._cred_id = config[consts.JAMF_CONFIG_CREDENTIAL_ID]
        self._cred_secret = config[consts.JAMF_CONFIG_CREDENTIAL_SECRET]
        self._token_mode = config.get(consts.JAMF_CONFIG_TOKEN_HANDLING, consts.DEFAULT_TOKEN_MODE)
        self._token = None
        self._token_expiry = 0
        # Outcome of the last make_request, for _write_failure: HTTP status / transport error,
        # plus the parsed JSON body of a non-2xx answer (None if it wasn't JSON).
        self._last_status = None
        self._last_error = None
        self._last_error_body = None
        self._last_gateway_rate_limited = False

    @property
    def _token_context(self):
        """Identifies what a cached token is valid for. Tokens are region-locked and belong to
        one integration, so a cache written for another region, tenant or Client ID must not be
        reused (e.g. after the asset is switched to new credentials). The Client ID is hashed so
        the state file doesn't carry it in clear."""
        client_hash = hashlib.sha256(str(self._cred_id).encode()).hexdigest()[:16]
        return f"{self._region}/{self._tenant_id}/{client_hash}"

    # ----- token handling -----
    def get_token(self, action_result, force=False):
        """Return (status, token). Unless forced, serve a still-valid token: the in-memory one
        (both modes - so per_action fetches once per action run, not once per request), or in
        reuse mode the one cached in the state file. Otherwise fetch a fresh token."""
        if not force:
            token = self._token
            if token is None and self._token_mode == consts.TOKEN_MODE_REUSE:
                token = self._load_token_from_state()
            if token and time.time() < (self._token_expiry - consts.TOKEN_EXPIRY_BUFFER_SECS):
                self._token = token
                return phantom.APP_SUCCESS, token

        ret_val = self._fetch_token(action_result)
        if phantom.is_fail(ret_val):
            return ret_val, None

        if self._token_mode == consts.TOKEN_MODE_REUSE:
            self._save_token_to_state()
        return phantom.APP_SUCCESS, self._token

    def _fetch_token(self, action_result):
        url = self._base_url + consts.JAMF_TOKEN_ENDPOINT

        def post():
            """One token request; returns the response, or None (status set) on a transport error."""
            try:
                return requests.post(
                    url,
                    data={
                        "grant_type": "client_credentials",
                        "client_id": self._cred_id,
                        "client_secret": self._cred_secret,
                    },
                    headers={
                        "Content-Type": "application/x-www-form-urlencoded",
                        "Accept": "application/json",
                        "User-Agent": self._user_agent(),
                    },
                    verify=True,
                    timeout=consts.DEFAULT_TIMEOUT,
                )
            except requests.exceptions.RequestException as e:
                action_result.set_status(phantom.APP_ERROR, f"Error connecting to the Jamf Platform API Gateway token endpoint: {e}")
                return None

        # Fetching a second token is harmless, so a 429 here is always retried.
        resp, retries = self._with_rate_limit_retry(post, retry=True)
        if resp is None:
            return action_result.get_status()
        if resp.status_code == 429:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_TOKEN_RATE_LIMITED.format(retries=retries))
        if resp.status_code >= 500:
            # A gateway/identity outage, not a credentials problem - don't send the operator
            # off to rotate secrets.
            return action_result.set_status(
                phantom.APP_ERROR, consts.JAMF_ERR_TOKEN_UNAVAILABLE.format(status=resp.status_code, body=self._safe_body(resp))
            )
        if resp.status_code != 200:
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_TOKEN_REQUEST.format(status=resp.status_code, body=self._safe_body(resp), region=self._region),
            )
        # Parse into locals first so a malformed body never leaves a half-set token behind.
        try:
            data = resp.json()
            token = data["access_token"]
            expires_in = float(data.get("expires_in") or consts.DEFAULT_TOKEN_TTL_SECS)
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            return action_result.set_status(phantom.APP_ERROR, f"Could not parse the gateway token response: {e}")
        if not isinstance(token, str) or not token:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_TOKEN_EMPTY)
        if not math.isfinite(expires_in) or expires_in <= 0:
            expires_in = consts.DEFAULT_TOKEN_TTL_SECS
        self._token = token
        self._token_expiry = time.time() + expires_in
        return phantom.APP_SUCCESS

    def cleanup(self):
        """Called from finalize(). In per_action mode, drop the token so it isn't reused. The
        gateway has no invalidate endpoint, so the token simply expires on its own (expires_in)."""
        if self._token_mode == consts.TOKEN_MODE_PER_ACTION:
            self._token = None

    # ----- requests -----
    def _user_agent(self):
        """Versioned User-Agent sent on every outbound request (the gateway token request and
        every Jamf Pro call) so Jamf can track Splunk SOAR connector adoption on the
        API-gateway "Add On version frequency" dashboard - mirrors the Jamf Pro Splunk add-on's
        `splunkbase_<product>/<version>` convention. Appends ` soar/<action>` when the
        connector exposes the running action."""
        ua = consts.JAMF_USER_AGENT
        getter = getattr(self._connector, "get_action_identifier", None)
        action = getter() if callable(getter) else ""
        if action:
            ua = f"{ua} soar/{action}"
        return ua

    def make_request(self, endpoint, action_result, method="get", **kwargs):
        """Authenticated request to a Jamf Pro endpoint via the gateway. Returns (status, parsed_body)."""
        if self._unsafe_endpoint(endpoint):
            self._connector.debug_print(f"refused unsafe endpoint: {endpoint[:200]!r}")
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_UNSAFE_PATH.format(endpoint=endpoint[:200])), None
        self._last_status = self._last_error = self._last_error_body = None
        self._last_gateway_rate_limited = False
        ret_val, token = self.get_token(action_result)
        if phantom.is_fail(ret_val):
            return ret_val, None

        url = self._base_url + endpoint
        headers = kwargs.pop("headers", {})
        headers.setdefault("Authorization", f"Bearer {token}")
        headers.setdefault("Accept", "application/json")
        headers.setdefault("User-Agent", self._user_agent())
        headers.setdefault(consts.JAMF_TENANT_HEADER, self._tenant_id)
        retry = method.lower() in consts.RATE_LIMIT_RETRY_METHODS

        def send():
            """One send of this request with the current headers (re-read after a 401 token refresh)."""
            return self._send(method, url, headers, kwargs, action_result)

        resp, retries = self._with_rate_limit_retry(send, retry)
        if resp is None:
            return action_result.get_status(), None

        # On 401 in reuse mode, the cached token may be stale - refresh once and retry. Only
        # requests that are safe to repeat are re-sent: a POST/PATCH (an MDM action, an erase)
        # is never sent twice, so for those the token is refreshed for the next run and the
        # action fails with "not re-sent" (same rule as 429).
        if resp.status_code == 401 and self._token_mode == consts.TOKEN_MODE_REUSE:
            ret_val, token = self.get_token(action_result, force=True)
            if phantom.is_fail(ret_val):
                return ret_val, None
            if not retry:
                self._last_status = 401
                return action_result.set_status(
                    phantom.APP_ERROR, consts.JAMF_ERR_UNAUTHORIZED_WRITE.format(method=method.upper(), endpoint=endpoint)
                ), None
            headers["Authorization"] = f"Bearer {token}"
            resp, retries = self._with_rate_limit_retry(send, retry)
            if resp is None:
                return action_result.get_status(), None

        self._last_status = resp.status_code

        if resp.status_code == 429:
            self._last_gateway_rate_limited = self._is_gateway_rate_limit(resp)
            if not retry:
                return action_result.set_status(
                    phantom.APP_ERROR, consts.JAMF_ERR_RATE_LIMITED_WRITE.format(method=method.upper(), endpoint=endpoint)
                ), None
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_RATE_LIMITED.format(endpoint=endpoint, retries=retries),
            ), None

        if not (200 <= resp.status_code < 300):
            try:
                self._last_error_body = resp.json()
            except ValueError:
                self._last_error_body = None
            return action_result.set_status(
                phantom.APP_ERROR,
                f"Jamf Pro API error on {endpoint}: HTTP {resp.status_code} - {self._safe_body(resp)}{self._gateway_hint(resp)}",
            ), None

        body = None
        if resp.text:
            try:
                body = resp.json()
            except ValueError:
                body = resp.text
        return phantom.APP_SUCCESS, body

    @staticmethod
    def _unsafe_endpoint(endpoint):
        """True unless endpoint is a plain absolute path. Endpoints never carry a query or
        fragment (query strings go in params=), so "?" / "#" / "\\" / ASCII whitespace or
        control characters, or a "." or ".." segment, can only come from a value that would
        re-target the request: requests/urllib3 resolve literal dot segments before sending,
        and send a percent-encoded one (%2e%2e) as ".." for the server to resolve."""
        if not endpoint.startswith("/") or any(c in "?#\\" or ord(c) <= 0x20 or ord(c) == 0x7F for c in endpoint):
            return True
        return any(url_unquote(segment) in (".", "..") for segment in endpoint.split("/"))

    def _send(self, method, url, headers, kwargs, action_result):
        # TLS verification is always on (here and on the token POST): the host is always a
        # Jamf-owned *.api.jamfcloud.com name, so there is no self-signed case to allow for.
        try:
            return requests.request(method, url, headers=headers, verify=True, timeout=consts.DEFAULT_TIMEOUT, **kwargs)
        except requests.exceptions.RequestException as e:
            self._last_error = e
            action_result.set_status(phantom.APP_ERROR, f"Error calling {url}: {e}")
            return None

    def _write_failure(self, action_result, rejected_template, *, spec_500_not_queued=False, **fmt):
        """Set the failure message for a destructive POST that didn't return a usable 2xx.

        Three cases, so the operator is never told a command "wasn't queued" when it may
        have been: (1) the outcome is UNKNOWN - a timeout or dropped connection, or a
        502/503/504 from the gateway - so the command may have been queued, and retrying
        could send it twice; (2) the request was not run (401 or 429: make_request's message
        already says so and that it wasn't re-sent); (3) Jamf rejected it - ``rejected_template``
        adds the likely causes. A 429 or 500 most likely wasn't queued but that's unproven, so
        those also get JAMF_WRITE_PROBABLY_NOT_QUEUED_NOTE - unless _documented_not_queued
        says the docs settle it. ``spec_500_not_queued`` is set by callers whose route's spec
        documents 500 as "Failure, unable to queue command." ``fmt`` fills the templates."""
        detail = action_result.get_message() or "the request was rejected"
        err, status = self._last_error, self._last_status
        connect_failed = isinstance(err, requests.exceptions.ConnectTimeout | requests.exceptions.SSLError)
        if (err is not None and not connect_failed) or status in consts.HTTP_OUTCOME_UNKNOWN_STATUSES:
            msg = consts.JAMF_ERR_WRITE_OUTCOME_UNKNOWN.format(detail=detail, **fmt)
        elif status in (401, 429):
            msg = detail
        else:
            msg = rejected_template.format(detail=detail, **fmt)
        if status in consts.HTTP_PROBABLY_NOT_QUEUED_STATUSES and not self._documented_not_queued(status, spec_500_not_queued):
            msg = msg.rstrip(".") + consts.JAMF_WRITE_PROBABLY_NOT_QUEUED_NOTE
        return action_result.set_status(phantom.APP_ERROR, msg)

    def _documented_not_queued(self, status, spec_500_not_queued):
        """True when the docs say this 429/500 means the command was not queued.

        A 500 counts only on a route whose spec says "unable to queue" AND only when the body is
        Jamf Pro's own ApiError ({"httpStatus": 500, ...}): that spec text describes Jamf Pro's
        answer, not an error the gateway produced itself. A 429 counts only as the gateway's
        documented rate-limit reply (see _is_gateway_rate_limit). Anything else keeps the caution."""
        if status == 500 and spec_500_not_queued:
            body = self._last_error_body
            return isinstance(body, dict) and body.get("httpStatus") == 500
        return status == 429 and self._last_gateway_rate_limited

    @staticmethod
    def _is_gateway_rate_limit(resp):
        """True for the gateway's documented rate-limit 429: x-ratelimit-remaining is 0 and the
        body is {"error": "Rate Limit Exceeded"}. Both must match; a partial match is treated as a
        service-level 429, which reached the backend."""
        if str(resp.headers.get("x-ratelimit-remaining", "")).strip() != "0":
            return False
        try:
            body = resp.json()
        except ValueError:
            return False
        return isinstance(body, dict) and body.get("error") == consts.JAMF_GATEWAY_RATE_LIMIT_ERROR

    def _with_rate_limit_retry(self, send, retry):
        """Call ``send()`` (a zero-arg request callable returning a response, or None on a
        transport error); when ``retry`` is set, re-send a gateway 429 up to
        RATE_LIMIT_MAX_RETRIES times, reporting each wait as action progress so a throttled
        action doesn't look hung. Returns (last response, retries made) - the response is still
        a 429 if the limit never cleared, for the caller to report."""
        resp = send()
        attempt = 0
        while retry and resp is not None and resp.status_code == 429 and attempt < consts.RATE_LIMIT_MAX_RETRIES:
            attempt += 1
            wait = self._rate_limit_wait(resp)
            self._progress(consts.JAMF_PROGRESS_RATE_LIMITED.format(attempt=attempt, max=consts.RATE_LIMIT_MAX_RETRIES, wait=wait))
            time.sleep(wait)
            resp = send()
        return resp, attempt

    def _progress(self, message):
        """save_progress on the connector when it has one (unit tests often pass a bare object)."""
        saver = getattr(self._connector, "save_progress", None)
        if callable(saver):
            saver(message)

    @staticmethod
    def _rate_limit_wait(resp):
        """Seconds to wait before retrying a 429: Retry-After, else x-ratelimit-reset (either
        delta-seconds or an epoch timestamp), clamped to [RATE_LIMIT_MIN_WAIT_SECS,
        RATE_LIMIT_MAX_WAIT_SECS]; a missing, unparseable or non-finite header falls back to
        RATE_LIMIT_DEFAULT_WAIT_SECS."""
        headers = getattr(resp, "headers", None) or {}
        for name in ("Retry-After", "x-ratelimit-reset"):
            try:
                secs = float(headers.get(name))
            except (TypeError, ValueError):
                continue
            if not math.isfinite(secs):
                continue
            if secs > 1_000_000_000:  # an epoch timestamp, not a delta
                secs -= time.time()
            return min(max(secs, consts.RATE_LIMIT_MIN_WAIT_SECS), consts.RATE_LIMIT_MAX_WAIT_SECS)
        return consts.RATE_LIMIT_DEFAULT_WAIT_SECS

    @staticmethod
    def _gateway_hint(resp):
        """Returns ' (<hint>)' when the gateway's error envelope carries a code listed in
        JAMF_GATEWAY_ERROR_HINTS, else ''. Never raises - a body we can't read just gets no hint."""
        try:
            errors = resp.json().get("errors")
        except (ValueError, AttributeError, TypeError):
            return ""
        if not isinstance(errors, list):
            return ""
        for err in errors:
            code = err.get("code") if isinstance(err, dict) else None
            hint = consts.JAMF_GATEWAY_ERROR_HINTS.get(code) if isinstance(code, str) else None
            if hint:
                return f" ({hint})"
        return ""

    # ----- device lookup -----
    def get_device(self, action_result, device_id, device_type=consts.DEFAULT_DEVICE_TYPE):
        """Look up one device by Jamf ID and return a normalized record.

        Branches on ``device_type`` because computers and mobile devices live on
        separate Pro endpoints with separate ID namespaces and response shapes.
        The returned record always carries ``management_id`` (the UUID MDM
        commands target, NOT the integer Jamf ID), so Phase 2 command actions can
        reuse this as their ID-to-managementId resolver. Returns (status, record);
        record is None on failure.
        """
        device_type = (device_type or consts.DEFAULT_DEVICE_TYPE).lower()
        if device_type == consts.DEVICE_TYPE_COMPUTER:
            endpoint = consts.JAMF_COMPUTER_INVENTORY_DETAIL_ENDPOINT.format(id=device_id)
        elif device_type == consts.DEVICE_TYPE_MOBILE:
            endpoint = consts.JAMF_MOBILE_DEVICE_ENDPOINT.format(id=device_id)
        else:
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_INVALID_DEVICE_TYPE.format(
                    device_type=device_type,
                    computer=consts.DEVICE_TYPE_COMPUTER,
                    mobile=consts.DEVICE_TYPE_MOBILE,
                ),
            ), None

        ret_val, resp = self.make_request(endpoint, action_result)
        if phantom.is_fail(ret_val):
            return ret_val, None
        # A real device record is a JSON object. An empty/non-JSON 2xx body (make_request
        # passes those through as None / a str) means the device wasn't found or returned -
        # fail loudly rather than normalizing junk into an all-None record (and avoid a
        # .get() crash in _normalize_device on a str body). Matches the guard the other
        # by-id reads enforce (get_device_detail / get_extension_attributes / ...); it also
        # matters because the MDM-command engine resolves managementId via this method, so a
        # bad body must read as device-not-found, not a misleading "no management ID".
        if not isinstance(resp, dict):
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type=device_type, id=device_id),
            ), None
        return phantom.APP_SUCCESS, self._normalize_device(resp, device_type)

    def get_devices_by_serial(self, action_result, serial):
        """Resolve a serial number to normalized device record(s).

        Searches computer inventory (reliable RSQL filter on hardware.serialNumber)
        and, best-effort, mobile devices (flat ``serialNumber`` filter on the detail
        search). Mobile is non-fatal: a missing 'Read Mobile Devices' privilege is
        logged and skipped rather than sinking an otherwise-good computer result -
        mirroring get device by MAC. Reuses ``_normalize_device`` so the output
        matches ``get device``. Serials are unique per device, so this is normally
        0 or 1 match, but all matches are returned defensively.

        Returns (status, devices, skipped). devices is None only if the computer
        search itself errors (fatal); otherwise a list (possibly empty). `skipped`
        is a list of "<platform>: <reason>" notes for any non-fatal mobile failure,
        which the handler surfaces in summary.skipped + the status message (so a
        denied/failed mobile read isn't mistaken for "serial not found").
        """
        devices, skipped = [], []

        # Computers (Pro v4) - reliable, fatal on error.
        ret_val, resp = self.make_request(
            consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT,
            action_result,
            method="get",
            params={
                "section": "GENERAL,HARDWARE,USER_AND_LOCATION",
                "page-size": consts.JAMF_INVENTORY_PAGE_SIZE,
                "filter": f'hardware.serialNumber=="{serial}"',
            },
        )
        if phantom.is_fail(ret_val):
            return ret_val, None, skipped
        records, readable = self.read_search_results(resp)
        if not readable:
            # This leg is the reliable one (fatal on error), so an unreadable 2xx is an
            # error too - NOT an empty fleet. Reported here rather than added to `skipped`
            # so it can't be mistaken for a best-effort platform being unavailable.
            return (
                action_result.set_status(
                    phantom.APP_ERROR,
                    consts.JAMF_ERR_SEARCH_BAD_RESPONSE.format(endpoint=consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT),
                ),
                None,
                skipped,
            )
        for rec in records:
            devices.append(self._normalize_device(rec, consts.DEVICE_TYPE_COMPUTER))

        # Mobile (Pro v2) - best-effort, non-fatal. Uses the detail SEARCH endpoint
        # (the basic /mobile-devices endpoint silently ignores the RSQL filter).
        ret_val, resp = self.make_request(
            consts.JAMF_MOBILE_DEVICES_DETAIL_ENDPOINT,
            action_result,
            method="get",
            params={
                "section": "GENERAL,HARDWARE,USER_AND_LOCATION",
                "page-size": consts.JAMF_INVENTORY_PAGE_SIZE,
                "filter": f'serialNumber=="{serial}"',
            },
        )
        if phantom.is_fail(ret_val):
            skipped.append("mobile devices: {}".format(action_result.get_message() or "query failed"))
        else:
            records, readable = self.read_search_results(resp)
            if not readable:
                # Best-effort leg, so record it as a SKIP - which feeds the fail-closed rule
                # below rather than passing as "searched, nothing matched".
                skipped.append(
                    f"mobile devices: {consts.JAMF_ERR_SEARCH_BAD_RESPONSE.format(endpoint=consts.JAMF_MOBILE_DEVICES_DETAIL_ENDPOINT)}"
                )
            for rec in records:
                devices.append(self._normalize_device(rec, consts.DEVICE_TYPE_MOBILE))

        # FAIL CLOSED on an unprovable negative - same rule as _search_devices (#112 review).
        # The computer leg above is already fatal, so this covers the inverse: a denied/
        # unreadable MOBILE leg with no computer match. Reporting "no device found for serial
        # X" there would let a containment playbook close an incident on a device Jamf
        # actually holds. A search that FOUND something still succeeds with the skip noted.
        if not devices and skipped:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_SEARCH_INCONCLUSIVE.format("; ".join(skipped))), None, skipped

        return phantom.APP_SUCCESS, devices, skipped

    def get_extension_attributes(self, action_result, device_id, device_type=consts.DEFAULT_DEVICE_TYPE):
        """Return a device's extension attributes (custom inventory fields) as a
        normalized list. Like ``get_device``, branches on ``device_type`` (separate
        ID namespaces). The computer and mobile item shapes differ
        (definitionId/values/dataType vs id/value/type) - ``_normalize_extension_attribute``
        bridges them. Returns (status, [records]); records is None on failure
        (empty list if the device simply has no EAs). Verified vs Jamf Pro API v11.28.0.

        EA *location* differs by platform. Mobile `/detail` (MobileDeviceDetailsV2)
        returns ALL EAs in one top-level ``extensionAttributes`` array regardless
        of each EA's inventoryDisplayType - that setting only controls UI placement,
        not the API response (the mobile detail body has no per-section EA nesting;
        verified vs the v11.28.0 schema). A computer's EAs, by contrast, are filed
        in the ComputerInventory body under whichever inventory section matches the
        EA's Inventory Display setting (general / hardware / userAndLocation /
        operatingSystem / purchasing) or the top-level "Extension Attributes"
        section - so only the computer branch aggregates across sections (deduped
        by definitionId, falling back to name when an EA lacks one).
        """
        device_type = (device_type or consts.DEFAULT_DEVICE_TYPE).lower()
        if device_type == consts.DEVICE_TYPE_COMPUTER:
            endpoint = consts.JAMF_COMPUTER_INVENTORY_DETAIL_ENDPOINT.format(id=device_id)
        elif device_type == consts.DEVICE_TYPE_MOBILE:
            endpoint = consts.JAMF_MOBILE_DEVICE_DETAIL_ENDPOINT.format(id=device_id)
        else:
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_INVALID_DEVICE_TYPE.format(
                    device_type=device_type,
                    computer=consts.DEVICE_TYPE_COMPUTER,
                    mobile=consts.DEVICE_TYPE_MOBILE,
                ),
            ), None

        ret_val, resp = self.make_request(endpoint, action_result)
        if phantom.is_fail(ret_val):
            return ret_val, None
        # A real device record is a JSON object. Anything else - an empty body, or a
        # non-JSON 2xx that make_request passed through as a string - means the device
        # wasn't found (or wasn't returned). Fail loudly rather than reporting it as a
        # device that simply has 0 EAs (which a playbook can't tell apart), and avoid
        # a .get() crash on a non-dict body.
        if not isinstance(resp, dict):
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type=device_type, id=device_id),
            ), None

        if device_type == consts.DEVICE_TYPE_MOBILE:
            eas = resp.get("extensionAttributes") or []
        else:
            eas = self._collect_computer_extension_attributes(resp)
        return phantom.APP_SUCCESS, [self._normalize_extension_attribute(ea) for ea in eas]

    def get_compliance_status(self, action_result, device_id, device_type=consts.DEFAULT_DEVICE_TYPE):
        """Return a device's conditional-access / compliance records, normalized.

        Reads the Jamf Pro conditional-access ``device-compliance-information``
        endpoint, keyed by Jamf device ID. Branches on ``device_type`` only to pick
        the computer vs mobile path segment - the two share an identical response
        shape: a JSON ARRAY of DeviceComplianceInformation records (one per applicable
        compliance vendor, e.g. Intune), each carrying ``deviceId``, ``applicable``,
        ``complianceState`` (UNKNOWN / NON_COMPLIANT / COMPLIANT), ``complianceVendor``,
        and per-vendor device ids. Verified vs Jamf Pro API v11.28.0.

        Existence pre-check (correctness): the conditional-access endpoint returns
        ``200 []`` BOTH for a device with no compliance vendor AND for a device ID
        that does not exist (it does NOT 404), so the two are indistinguishable from
        this endpoint alone (confirmed live). To avoid reporting an unknown device as a
        clean "0 records" success, this first resolves the device via ``get_device``
        (whose inventory-detail endpoint DOES 404 on an unknown ID). Only a true 404
        from that pre-check maps to ``JAMF_ERR_DEVICE_NOT_FOUND``; any other failure
        (403/401/5xx/network) is the real error ``get_device`` already set on
        ``action_result`` and is propagated unchanged rather than masked as not-found.
        This costs one extra API call per action.

        Returns ``(status, [records])``; records is None on failure. Once the device is
        confirmed to exist, an empty LIST is a legitimate "no compliance data / no
        vendor configured" result -> empty list (count 0), NOT device-not-found. A
        non-list/malformed 2xx body is unexpected and fails loudly with
        ``JAMF_ERR_UNEXPECTED_COMPLIANCE_RESPONSE`` (it is no longer coerced to []).
        """
        # device_type validated up front, before any API call (keeps the lowercase
        # normalization + invalid-type guard ahead of the existence pre-check).
        device_type = (device_type or consts.DEFAULT_DEVICE_TYPE).lower()
        if device_type == consts.DEVICE_TYPE_COMPUTER:
            endpoint = consts.JAMF_COMPUTER_COMPLIANCE_ENDPOINT.format(id=device_id)
        elif device_type == consts.DEVICE_TYPE_MOBILE:
            endpoint = consts.JAMF_MOBILE_COMPLIANCE_ENDPOINT.format(id=device_id)
        else:
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_INVALID_DEVICE_TYPE.format(
                    device_type=device_type,
                    computer=consts.DEVICE_TYPE_COMPUTER,
                    mobile=consts.DEVICE_TYPE_MOBILE,
                ),
            ), None

        # Existence pre-check: the conditional-access endpoint can't distinguish an
        # unknown device from one with no compliance vendor (both 200 []), so confirm
        # the device exists first via the inventory-detail lookup (which 404s on an
        # unknown ID). Fail loudly here rather than later reporting a phantom "0 records".
        ret_val, _ = self.get_device(action_result, device_id, device_type)
        if phantom.is_fail(ret_val):
            # Only a true 404 means the device doesn't exist; any other failure (403/401/5xx/
            # network) is a real error get_device already set on action_result - preserve it
            # rather than masking it as not-found.
            #
            # A 404 alone is NOT sufficient to conclude "no such device" any more. Since #112
            # the pre-check calls Pro v4 computers-inventory-detail, which 404s on a Jamf Pro
            # too old to publish v4 - for EVERY device id. Relabeling that as "device not
            # found" would send an operator hunting a device id during an incident when the
            # real cause is the Jamf Pro version. Jamf distinguishes the two in the body: a
            # populated `errors` list means the PATH resolved and the RESOURCE is missing
            # (e.g. INVALID_ID), whereas an empty `errors: []` means the path itself is absent.
            # So only relabel on the former - read from the PARSED body, so a non-JSON or
            # truncated body can't be mistaken for it - and otherwise pass the original
            # message through with the endpoint and status intact.
            #
            # The gateway adds a second populated-404: ENVIRONMENT_NOT_FOUND (wrong Tenant ID),
            # which fails EVERY request. Never relabel a gateway-level code as "device not
            # found" - the original message carries the Tenant ID / Region hint.
            message = action_result.get_message() or ""
            # Scoped to COMPUTER deliberately: only the computer pre-check moved to v4, so only
            # it can 404 for "endpoint absent". The mobile pre-check uses /pro/v2/mobile-devices
            # (untouched by #112), where a 404 still means exactly one thing - device missing.
            body = self._last_error_body
            errors = body.get("errors") if isinstance(body, dict) else None
            resource_missing = device_type != consts.DEVICE_TYPE_COMPUTER or (isinstance(errors, list) and len(errors) > 0)
            gateway_level = any(code in message for code in consts.JAMF_GATEWAY_ERROR_HINTS)
            if self._last_status == 404 and resource_missing and not gateway_level:
                return action_result.set_status(
                    phantom.APP_ERROR,
                    consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type=device_type, id=device_id),
                ), None
            return ret_val, None

        ret_val, resp = self.make_request(endpoint, action_result)
        if phantom.is_fail(ret_val):
            return ret_val, None
        # Device existence is already confirmed, so the compliance endpoint must return a
        # JSON array: an empty list is a genuine "no compliance data" success (count 0),
        # but any other body (empty/None 2xx, or a non-JSON string make_request passed
        # through) is unexpected/malformed and must fail loudly rather than masquerade as
        # a clean 0-record result.
        if not isinstance(resp, list):
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_UNEXPECTED_COMPLIANCE_RESPONSE.format(device_type=device_type, id=device_id),
            ), None
        return phantom.APP_SUCCESS, [self._normalize_compliance_record(r) for r in resp]

    @staticmethod
    def _normalize_compliance_record(raw):
        """Flatten one DeviceComplianceInformation record into a stable shape.

        Keys: device_id, applicable, compliance_state, compliance_vendor, and
        vendor_device_ids (the flattened list of vendor-side device IDs from
        complianceVendorDeviceInformation, currently provided only for Intune).
        ``device_id`` is coerced to a string for datapath consistency; each entry
        in ``vendor_device_ids`` is likewise str-coerced for the same reason.
        Tolerates a non-dict array element (returns the empty/None shape) rather
        than crashing.
        """
        raw = raw if isinstance(raw, dict) else {}
        device_id = raw.get("deviceId")
        vendor_ids = []
        for entry in raw.get("complianceVendorDeviceInformation") or []:
            if isinstance(entry, dict):
                vendor_ids.extend(entry.get("deviceIds") or [])
        return {
            "device_id": str(device_id) if device_id is not None else None,
            "applicable": raw.get("applicable"),
            "compliance_state": raw.get("complianceState"),
            "compliance_vendor": raw.get("complianceVendor"),
            "vendor_device_ids": [str(v) for v in vendor_ids],
        }

    @staticmethod
    def _collect_computer_extension_attributes(record):
        """Gather a computer's EAs from every inventory section they can be filed
        under (per the EA's Inventory Display setting) plus the top level, deduped
        by definitionId (falling back to name) so an EA set to display under
        General/Hardware/etc. isn't silently dropped (it's not in the top-level
        array). Verified vs the ComputerInventory v11.28.0 schema."""
        record = record or {}
        collected = list(record.get("extensionAttributes") or [])
        for section in consts.COMPUTER_EA_SECTIONS:
            sect = record.get(section)
            if isinstance(sect, dict):
                collected.extend(sect.get("extensionAttributes") or [])
        deduped, seen = [], set()
        for ea in collected:
            if not isinstance(ea, dict):
                continue
            # Dedupe only on a real identifier; keyless EAs are all kept rather
            # than collapsing onto a single None key. Coerce so 1 and "1" match.
            key = ea.get("definitionId") or ea.get("name")
            if key is not None:
                key = str(key)
                if key in seen:
                    continue
                seen.add(key)
            deduped.append(ea)
        return deduped

    def get_local_user_accounts(self, action_result, device_id):
        """Return a macOS computer's local user accounts as a normalized list.

        Reads the ``LOCAL_USER_ACCOUNTS`` section of computer inventory-detail, whose
        top-level ``localUserAccounts`` array carries one entry per local account.
        macOS-only - mobile devices have no local-accounts equivalent, so (unlike the
        EA/profile actions) there is no ``device_type`` branch. Returns
        ``(status, [records])``; records is None on failure, an empty list when the
        computer genuinely has no local accounts. The ``admin`` field name was
        confirmed live on a real macOS device (2026-06-17); the endpoint + section read
        follows the same top-level-array pattern as the live-verified
        ``get configuration profiles`` / ``get extension attributes`` reads.

        A non-dict 2xx body (empty body, or a non-JSON 200 passed through as a string)
        is treated as device-not-found and fails loudly - matching the other
        inventory-detail reads, so a parse miss can't masquerade as "0 accounts" on a
        compromised-user investigation.
        """
        endpoint = consts.JAMF_COMPUTER_INVENTORY_DETAIL_ENDPOINT.format(id=device_id)
        ret_val, resp = self.make_request(endpoint, action_result, params={"section": consts.LOCAL_USER_ACCOUNTS_SECTION})
        if phantom.is_fail(ret_val):
            return ret_val, None
        if not isinstance(resp, dict):
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type=consts.DEVICE_TYPE_COMPUTER, id=device_id),
            ), None
        raw = resp.get("localUserAccounts") or []
        # Skip any non-dict entry defensively (matches _collect_computer_extension_attributes)
        # so a malformed item can't raise AttributeError mid-normalize or yield a phantom row.
        accounts = [self._normalize_local_user_account(a) for a in raw if isinstance(a, dict)]
        return phantom.APP_SUCCESS, accounts

    @staticmethod
    def _normalize_local_user_account(raw):
        """Flatten one local-account record to the datapaths the action surfaces.

        ``admin`` is the Jamf field marking an administrator account - the signal that
        matters for the unexpected-admin scenario. Kept as-is (a real ``False`` is a
        meaningful "standard account", so it is NOT coalesced away); absent -> None.
        """
        raw = raw or {}
        return {
            "username": raw.get("username"),
            "admin": raw.get("admin"),
        }

    def get_filevault_recovery_key(self, action_result, device_id):
        """Return a macOS computer's FileVault info (incl. the personal recovery key).

        Single GET to the dedicated FileVault endpoint (NOT a section read), gated by the
        sensitive disk-encryption-recovery-key:read capability - so this makes exactly one
        call and never touches a devices:read-gated path (no get_device pre-check: the
        endpoint already 404s on an unknown id, which make_request surfaces). macOS-only -
        mobile has no FileVault, so there is no device_type branch. Returns
        ``(status, record)``; record is None on failure.

        SENSITIVE: the returned record carries ``recovery_key`` (the personal recovery key).
        The caller must keep it out of messages/summaries/logs - it belongs in the result
        data only. A 200 with a FileVault record but no escrowed personal key (e.g. only an
        institutional key) is a success with ``recovery_key=None``, not an error - the handler
        distinguishes that from a failure. (Note: a Mac with no FileVault record at all may
        instead return 404, which surfaces as device-not-found - confirm on the pending live
        run.) A non-dict 2xx body (empty / non-JSON string) fails loudly as device-not-found,
        matching the sibling inventory reads, so a parse miss can't masquerade as "no key
        escrowed" on a recovery operation.

        The endpoint path + ``ComputerInventoryFileVault`` schema are spec-verified vs the
        Jamf Pro API v11.29.0; the required privilege and 404-on-no-record behavior are from
        Jamf docs (Ask Jamf), NOT yet live-verified.
        """
        endpoint = consts.JAMF_FILEVAULT_ENDPOINT.format(id=device_id)
        ret_val, resp = self.make_request(endpoint, action_result)
        if phantom.is_fail(ret_val):
            # The key only ever comes back on a 200; a non-2xx body is Jamf's generic error
            # envelope (never the key), so surfacing make_request's message here can't leak it.
            return ret_val, None
        if not isinstance(resp, dict):
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type=consts.DEVICE_TYPE_COMPUTER, id=device_id),
            ), None
        return phantom.APP_SUCCESS, self._normalize_filevault(resp)

    @staticmethod
    def _normalize_filevault(raw):
        """Flatten the ComputerInventoryFileVault record to the action's datapaths.

        ``recovery_key`` is the sensitive personal recovery key (may be absent/None when
        none is escrowed). The rest are non-sensitive context an analyst needs: whether the
        key is usable (``key_validity``: VALID/INVALID/UNKNOWN/NOT_APPLICABLE) and the disk's
        encryption state/percent (nested under ``bootPartitionEncryptionDetails``).
        """
        raw = raw or {}
        boot = raw.get("bootPartitionEncryptionDetails")
        boot = boot if isinstance(boot, dict) else {}
        computer_id = raw.get("computerId")
        return {
            "computer_id": str(computer_id) if computer_id is not None else None,
            "name": raw.get("name"),
            "recovery_key": raw.get("personalRecoveryKey"),
            "key_validity": raw.get("individualRecoveryKeyValidityStatus"),
            "encryption_state": boot.get("partitionFileVault2State"),
            "encryption_percent": boot.get("partitionFileVault2Percent"),
            "institutional_key_present": raw.get("institutionalRecoveryKeyPresent"),
            "disk_encryption_config": raw.get("diskEncryptionConfigurationName"),
        }

    # ----- corrective: queued MDM commands (mobile only) -----
    def update_inventory(self, action_result, device_id, device_type=consts.DEVICE_TYPE_MOBILE):
        """Trigger an inventory update (recon) on a mobile device. Returns (status, data).

        MOBILE-ONLY. This is an MDM-queued command: Jamf accepts the request and
        delivers it to the device on its next check-in - the device may be offline -
        so a 2xx here means the command was QUEUED, not that inventory was actually
        updated. The handler/message must say "queued".

        UpdateInventory is only a valid command on the Classic API mobile-device
        commands endpoint (it accepts the Pro bearer token on Jamf Pro 10.35.0+); it is NOT a
        valid command on the Classic computer-commands endpoint, so an explicit
        ``computer`` device_type is rejected. macOS inventory collection (recon) is run
        on-device by the `jamf` binary via a policy, not as an MDM command (a future
        "run policy" item). The mobile command is DEPRECATED by Jamf (2026-03-13) but
        still accepted. It is a path-param-only POST (no request body), so no Classic
        XML body is sent.

        Endpoint + command enum are spec-verified vs Jamf Pro API v11.28.0 (Classic
        API), which documents ONLY ``201 Created`` on success and does NOT document the
        failure body. The success path is LIVE-VERIFIED through the gateway on the test
        iPad (2026-10-15); the FAILURE body shape is still unobserved: Classic command
        endpoints can return a 2xx whose body wraps an ``<errors>`` element (device
        unmanaged / command not applicable / a soft-rejected deprecated command), which
        would otherwise read as a false "queued". So we capture the body and
        best-effort-reject an error wrapper (see ``_looks_like_command_error``); a
        non-error 2xx (incl. an empty 201) is treated as queued.

        device_type is optional and defaults to ``mobile``; data is None on failure or
        on an explicit non-mobile device_type. Returns (status,
        {device_id, device_type, command}).
        """
        device_type = (device_type or consts.DEVICE_TYPE_MOBILE).lower()
        if device_type != consts.DEVICE_TYPE_MOBILE:
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_UPDATE_INVENTORY_MOBILE_ONLY.format(device_type=device_type),
            ), None
        endpoint = consts.JAMF_MOBILE_UPDATE_INVENTORY_ENDPOINT.format(id=device_id)

        ret_val, resp = self.make_request(endpoint, action_result, method="post")
        if phantom.is_fail(ret_val):
            return ret_val, None
        # A write must not report "queued" on a 2xx that actually wraps a Classic
        # error (the spec documents 201 on success but not the failure body). Fail
        # loudly if the body looks like an error wrapper; a non-error/empty body is a
        # genuine queue. Best-effort - the live failure body shape is unobserved (see above).
        if self._looks_like_command_error(resp):
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_UPDATE_INVENTORY_NOT_QUEUED.format(body=str(resp)[:500]),
            ), None
        return phantom.APP_SUCCESS, {
            "device_id": str(device_id),
            "device_type": device_type,
            "command": consts.JAMF_UPDATE_INVENTORY_COMMAND,
        }

    def redeploy_management_framework(self, action_result, device_id):
        """Redeploy the Jamf management framework to a macOS computer. Returns (status, data).

        COMPUTER-only remediation - reinstalls the management framework (the jamf binary /
        MDM channel) on a Mac whose management has degraded. Uses its OWN Pro endpoint, NOT
        the shared /pro/v2/mdm/commands engine, so there's no managementId resolution: a
        path-param-only POST with NO request body. Jamf documents a 202 returning
        ``{deviceId, commandUuid}`` (the code accepts any 2xx and reads the JSON body) - the
        redeploy is QUEUED and applied on the device's next check-in, so the caller must
        report "queued" + the command UUID, never "redeployed". A real 404 (unknown computer
        id) is surfaced by make_request with its generic HTTP message.

        Two loud-fail guards keep this remediation write from a false "queued": a non-dict
        2xx body (empty / non-JSON string) fails as device-not-found, and a dict body WITHOUT
        a commandUuid (off-spec on this single-command endpoint) also fails loudly. Returns
        (status, {command_uuid, device_id}); data is None on failure. Endpoint + 202 shape
        verified vs the Jamf Pro API v11.29.0 spec (not live-run).
        """
        endpoint = consts.JAMF_REDEPLOY_FRAMEWORK_ENDPOINT.format(id=device_id)
        ret_val, resp = self.make_request(endpoint, action_result, method="post")
        if phantom.is_fail(ret_val):
            return ret_val, None
        if not isinstance(resp, dict):
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type=consts.DEVICE_TYPE_COMPUTER, id=device_id),
            ), None
        command_uuid = resp.get("commandUuid")
        if not command_uuid:
            # The 202 spec guarantees a commandUuid on this single-command endpoint (no list
            # fan-out to justify a "queued, UUID unknown" path like the shared MDM engine), so
            # a dict body without one is off-spec - fail loudly rather than claim a queue we
            # can't confirm on a remediation write.
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_REDEPLOY_NO_UUID.format(id=device_id)), None
        returned_id = resp.get("deviceId")
        return phantom.APP_SUCCESS, {
            "command_uuid": command_uuid,
            "device_id": str(returned_id) if returned_id is not None else str(device_id),
        }

    @staticmethod
    def read_search_results(resp, wrapper_confirmed=False):
        """Interpret a Jamf search/list 2xx body. Returns ``(records, readable)``.

        ``readable`` is False when the body is NOT a result set we can trust, in which
        case ``records`` is empty and the caller must NOT treat it as "searched, found
        nothing" - that manufactures an unprovable negative (see the fail-closed rules in
        ``get_devices_by_serial`` and ``JamfConnector._query_platform``). ``make_request``
        passes an empty 2xx through as ``(SUCCESS, None)`` and a non-JSON one as
        ``(SUCCESS, "<str>")``, so a bare ``(resp or {}).get("results", [])`` both
        misreads those AND raises on a str body.

        Unreadable means: not a dict; carrying neither known key; a truthy non-list
        ``results`` (a FALSY non-list - ``""``, ``0``, ``None`` - is indistinguishable from
        an absent key and is read as empty); or a positive ``totalCount`` from which no
        records could be read (we are looking at the wrong wrapper, e.g. a renamed results
        key).

        ``wrapper_confirmed=True`` suppresses ONLY that last check, and exists for paging.
        The contradiction inference is sound on the first request but wrong on a later page:
        once a page has returned records under ``results`` the wrapper is proven, so an
        empty ``results`` alongside a positive ``totalCount`` is the NORMAL terminator any
        time the walk ends short of ``totalCount`` (a fleet changing under us, or a
        server-side subset). Applying it per-page made ``get_paged`` discard a partial
        enumeration and report "could not be searched" about an endpoint it had just read
        four pages from (#114 review, round 2).

        Readable-and-empty is a REAL empty result set and stays a success: neither
        ``results`` nor ``totalCount`` is required by the v4 search schema, so
        ``{"totalCount": 0}`` alone is valid.

        This lives in one place deliberately. The check was previously inlined per call
        site, and a #114 review found the copy in ``get_devices_by_serial``'s computer leg
        had been missed - reintroducing exactly the false "no device found" the other
        copies existed to prevent. One implementation, four callers (both serial legs,
        ``get_paged``, and ``JamfConnector._query_platform``).
        """
        if not isinstance(resp, dict) or not ("results" in resp or "totalCount" in resp):
            return [], False
        records = resp.get("results") or []
        if not isinstance(records, list):
            return [], False
        total = resp.get("totalCount")
        if not wrapper_confirmed and not records and isinstance(total, int) and total > 0:
            return [], False
        return records, True

    @staticmethod
    def _looks_like_command_error(resp):
        """Best-effort: does a 2xx Classic command body actually wrap an error?

        Classic command endpoints can return a 2xx whose body carries an ``<errors>``
        element (or an HTML error page from an intervening proxy/gateway) instead of an
        acknowledgment (device unmanaged, command not applicable, a soft-rejected
        deprecated command); we treat that as a failed queue, not a false success.
        Tolerates both content types make_request can hand back for a 2xx: an XML/text/HTML
        body (an ``<errors>`` or ``<html`` marker) and a parsed JSON body (an error-ish
        key). A None/empty body or a benign acknowledgment is NOT treated as an error. The
        exact body is unverified against a live write run. Shared by the Classic
        queued-write actions (update inventory #13, flush mdm commands #50).
        """
        if isinstance(resp, str):
            lowered = resp.lower()
            return "<errors" in lowered or "<html" in lowered
        if isinstance(resp, dict):
            return any(key in resp for key in ("errors", "error", "fault", "httpStatus"))
        return False

    def update_extension_attribute(self, action_result, device_id, ea_id, value, device_type=consts.DEFAULT_DEVICE_TYPE, ea_name=None):
        """Set/update one extension attribute's VALUE on a single device (write).

        Pairs with the read action #36, and uses the same computer-vs-mobile
        asymmetry. The EA is targeted by ``ea_id`` (its definition ID) - the stable
        identifier both APIs accept (Jamf's own guidance prefers id over name, since
        names can change). The endpoints and request-body shapes are spec-verified vs
        Jamf Pro API v11.28.0, and both paths are LIVE-VERIFIED through the gateway on the
        test Mac and iPad with read-back (2026-10-15); a FAILURE response shape is still
        unobserved (see the confirmation caveat below):

          - Computer: ``PATCH /pro/v4/computers-inventory-detail/{id}`` with
            JSON ``{"general": {"extensionAttributes": [{"definitionId": id,
            "values": [value]}]}}``. Jamf's "Creating and Populating Values" guide
            confirms this PATCH supports updating EA values (the value goes under a
            section's ``extensionAttributes`` array; ``general`` is the reliable
            container - the EA's own Inventory Display section isn't required).
            Moved v1 -> v4 for #112; the v4 ``ComputerInventoryUpdateRequest`` body
            schema is byte-identical to the v1 one this code already sent (re-verified
            2026-07-30 via the jamf-developer MCP), so the request is unchanged.
            **LIVE-VERIFIED on Jamf Pro 11.30.1 (2026-07-31)** - the computer path is no
            longer inferred: a write landed and read back correctly through #36.
            RESOLVED (was the long-standing open question here): **the PATCH MERGES by
            ``definitionId``** - it does NOT replace the array. Proven by writing EA A,
            then writing a DIFFERENT EA B, then reading both back: A retained its value.
            So sending only the one EA is safe and no read-modify-write is needed. (Had
            it replaced, this would have silently zeroed every other EA value on the
            device, and the fix would have been GET current EAs -> merge -> PATCH the
            full set, or the merge-safe Classic ``PUT /proclassic/computers/id/{id}``.)
            KNOWN GAP, live-confirmed: an **unknown ``ea_id`` is not validated** - Jamf
            accepts the PATCH, silently ignores it and returns 2xx, so a typo'd
            definition ID reports success with nothing written. There is no cheap way to
            detect it here without an extra read; callers who need certainty should
            confirm via ``get_extension_attributes``.
          - Mobile: there is NO Pro endpoint to set a per-device mobile EA value (the
            ``/pro/v1/mobile-device-extension-attributes/{id}`` PUT updates the EA
            *definition*, not a device's value). Per Jamf's "Creating and Populating
            Values" guide, use the Classic API ``PUT /proclassic/mobiledevices/id/{id}``
            with an XML body ``<mobile_device><extension_attributes><extension_attribute>
            <id>..</id><value>..</value></extension_attribute></extension_attributes>
            </mobile_device>``. the caller sets ``Content-Type: text/xml`` (make_request forwards the body and headers verbatim).

        ``value`` is sent as a string (Jamf stores EA values as text). An empty string
        clears the attribute at the API level (live-verified 2026-09-11), but that route
        is UNREACHABLE through SOAR: SOAR discards an empty-string action parameter
        before the handler runs, so the key never arrives (live-confirmed 2026-07-31 - the
        same wall #46 hit, fixed there with an explicit set/clear ``operation`` param; #12
        needs the same). Returns ``(status, info)`` where ``info`` is a small dict echoing
        the inputs that were written; ``info`` is None on failure.

        Confirmation caveat: a transport-level rejection (HTTP 4xx/5xx surfaced by
        make_request) is fatal, so we never report success on a *rejected* write. The
        mobile path additionally goes through the Classic API (/proclassic), which can
        return a 2xx whose body wraps an ``<errors>`` element (device unmanaged / EA
        not applicable / soft-reject); that body is now checked (best-effort, reusing
        ``_looks_like_command_error``) and fails loudly rather than reporting a false
        "accepted". Beyond that, the EA value write returns 204/201 with no body (no
        echo of the stored value), and (believed per Jamf docs - a live-verification
        ask) only Text Field EAs are API-settable: Jamf ACCEPTS (does not 4xx) a write
        to a Script/LDAP/Pop-up EA yet won't apply it. So a successful 2xx means "Jamf
        accepted the request", not "the value is now definitively set" - the caller's
        success message and the emitted ``requested_value`` are worded accordingly (see
        JAMF_SUCC_UPDATE_EA).
        """
        device_type = (device_type or consts.DEFAULT_DEVICE_TYPE).lower()
        value = "" if value is None else str(value)

        if device_type == consts.DEVICE_TYPE_COMPUTER:
            endpoint = consts.JAMF_COMPUTER_INVENTORY_DETAIL_ENDPOINT.format(id=device_id)
            payload = {"general": {"extensionAttributes": [{"definitionId": str(ea_id), "values": [value]}]}}
            ret_val, resp = self.make_request(
                endpoint,
                action_result,
                method="patch",
                json=payload,
                headers={"Content-Type": "application/json"},
            )
        elif device_type == consts.DEVICE_TYPE_MOBILE:
            endpoint = consts.JAMF_CLASSIC_MOBILE_DEVICE_ENDPOINT.format(id=device_id)
            body = self._mobile_ea_update_xml(ea_id, value)
            ret_val, resp = self.make_request(
                endpoint,
                action_result,
                method="put",
                data=body,
                headers={"Content-Type": consts.JAMF_XML_CONTENT_TYPE, "Accept": consts.JAMF_XML_CONTENT_TYPE},
            )
        else:
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_INVALID_DEVICE_TYPE.format(
                    device_type=device_type,
                    computer=consts.DEVICE_TYPE_COMPUTER,
                    mobile=consts.DEVICE_TYPE_MOBILE,
                ),
            ), None

        if phantom.is_fail(ret_val):  # a non-2xx is set as an error in make_request
            return ret_val, None
        # Mobile uses the Classic API (/proclassic), which can return a 2xx whose body
        # wraps an <errors> element (device unmanaged / EA not applicable / soft-reject)
        # - the same false-success risk update_inventory guards. Mobile-only: the Pro
        # computer PATCH returns 2xx/204 on a real apply. Best-effort; the success path is
        # live-verified, but no live failure body has been seen yet.
        if device_type == consts.DEVICE_TYPE_MOBILE and self._looks_like_command_error(resp):
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_UPDATE_EA_NOT_APPLIED.format(device_type=device_type, id=device_id, body=str(resp)[:500]),
            ), None
        return phantom.APP_SUCCESS, {
            "device_id": str(device_id),
            "device_type": device_type,
            "ea_id": str(ea_id),
            "ea_name": ea_name,
            "requested_value": value,
        }

    @staticmethod
    def _mobile_ea_update_xml(ea_id, value):
        """Build the Classic API XML body to set a mobile device EA value, escaping
        the value so a stray ``<`` / ``&`` can't break the document. The EA is keyed
        by ``id`` (per Jamf's guidance to prefer the stable id over the mutable name).
        """
        from xml.sax.saxutils import escape

        return (
            "<mobile_device><extension_attributes><extension_attribute>"
            f"<id>{escape(str(ea_id))}</id><value>{escape(value)}</value>"
            "</extension_attribute></extension_attributes></mobile_device>"
        )

    def get_device_detail(self, action_result, device_id, device_type=consts.DEFAULT_DEVICE_TYPE):
        """Fetch a device's full inventory-detail record by Jamf ID.

        Used by the section-read actions (group membership #38, installed apps #39):
        they call this once and pluck the section they need from the raw payload.
        Computers come from the computers-inventory-detail-by-id endpoint, which takes
        no `section` param and always returns every section (incl. groupMemberships and
        applications) - unlike the paginated computers-inventory endpoint, which
        defaults to GENERAL only. Mobile devices come from mobile-devices/{id}/detail
        (the basic mobile endpoint is flat and carries no inventory sections). Returns
        (status, raw_record); raw is None on failure or an unknown device_type.
        """
        device_type = (device_type or consts.DEFAULT_DEVICE_TYPE).lower()
        if device_type == consts.DEVICE_TYPE_COMPUTER:
            endpoint = consts.JAMF_COMPUTER_INVENTORY_DETAIL_ENDPOINT.format(id=device_id)
        elif device_type == consts.DEVICE_TYPE_MOBILE:
            endpoint = consts.JAMF_MOBILE_DEVICE_DETAIL_ENDPOINT.format(id=device_id)
        else:
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_INVALID_DEVICE_TYPE.format(
                    device_type=device_type,
                    computer=consts.DEVICE_TYPE_COMPUTER,
                    mobile=consts.DEVICE_TYPE_MOBILE,
                ),
            ), None

        ret_val, resp = self.make_request(endpoint, action_result)
        if phantom.is_fail(ret_val):
            return ret_val, None
        # A real device record is a JSON object. An empty body or a non-JSON 2xx
        # (make_request passes those through as None / a str) means the device wasn't
        # found/returned - fail loudly rather than letting the caller report a
        # misleading "0 groups" on a security-posture lookup. Matches the same guard
        # in get_extension_attributes / get_configuration_profiles (must not diverge).
        if not isinstance(resp, dict):
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type=device_type, id=device_id),
            ), None
        return phantom.APP_SUCCESS, resp

    # ----- lost mode location (mobile only) -----
    def get_lost_mode_location(self, action_result, device_id):
        """Return a mobile device's last Lost Mode GPS location, normalized.

        MOBILE-ONLY. The Lost Mode coordinates a device reports are NOT exposed by the
        Pro API - the MobileDeviceDetailsV2 (.../detail) `security` sub-object carries
        lostModeEnabled / data-protection flags but no lat/lon. The coordinates live
        only in the CLASSIC API mobile device record, under a Security sub-object (the
        "Inventory > Security" category in the Jamf Pro UI). This is the connector's
        first Classic (XML) call; Classic honors `Accept: application/json`, so we ask
        for JSON and read the wrapped record.

        NOTE: the Classic security/location field names (the `security_object`/`security`
        wrapper and the lost_location_* keys) are INFERRED from Jamf admin-guide/KB
        references and a community Go SDK - no Pro API spec documents this Classic data.
        A negative/empty result is pending live verification against a device actually in
        Lost Mode; _normalize_lost_mode_location tries both wrapper keys and a camelCase
        fallback per field, and attaches a caveat note to ANY no-location result on a real
        device (since unverified coordinate keys make every "no location" ambiguous) -
        so an inferred field-name miss can't silently read as a confident "no location".

        Returns (status, record). `record` is None only on failure. A *missing device*
        (Classic 404, or a 2xx without a usable `mobile_device` body) is a fatal error
        (JAMF_ERR_DEVICE_NOT_FOUND). A device that simply isn't in Lost Mode / has no
        reported location is NOT an error: the record comes back with `has_location`
        False and null coordinates, so a playbook can branch on it.
        """
        endpoint = consts.JAMF_CLASSIC_MOBILE_DEVICE_ENDPOINT.format(id=device_id)
        # make_request already setdefaults Accept: application/json and parses .json()
        # unconditionally, so this header is belt-and-suspenders on the one Classic
        # endpoint (Classic defaults to XML; being explicit guards against a future
        # make_request change and documents intent at the only non-Pro call site).
        ret_val, resp = self.make_request(endpoint, action_result, headers={"Accept": "application/json"})
        if phantom.is_fail(ret_val):
            return ret_val, None
        # A real Classic record is a JSON object wrapping `mobile_device`. An empty body,
        # a non-JSON 2xx (make_request passes those through as a str), or a body without
        # the wrapper means the device wasn't found/returned - fail loudly rather than
        # reporting "no Lost Mode location" (which a playbook can't tell from a real
        # not-in-Lost-Mode device). Mirrors the not-found guard in get_extension_attributes.
        record = resp.get(consts.JAMF_CLASSIC_MOBILE_DEVICE_KEY) if isinstance(resp, dict) else None
        # Require a real record AND a positive identity. The wrapper-presence check
        # alone isn't enough: Classic can answer a bad/nonexistent id with a 2xx +
        # skeleton `mobile_device` body (no general.id), which would otherwise normalize
        # to a misleading "no Lost Mode location" success on a device that doesn't exist
        # - the exact false-negative a lost/stolen-device playbook must never see. So a
        # missing general.id is treated as device-not-found, same as an empty/non-JSON body.
        general = record.get("general") if isinstance(record, dict) and isinstance(record.get("general"), dict) else {}
        if not isinstance(record, dict) or not general.get("id"):
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type=consts.DEVICE_TYPE_MOBILE, id=device_id),
            ), None

        return phantom.APP_SUCCESS, self._normalize_lost_mode_location(record, device_id)

    @staticmethod
    def _normalize_lost_mode_location(record, device_id):
        """Flatten the Classic mobile-device record's Lost Mode location into one shape.

        Reads the Lost Mode coordinates from the device's Security sub-object (the
        "Inventory > Security" category in the Jamf Pro UI): lost_location_latitude/
        longitude/altitude/speed/course/accuracy, the report timestamp, and the
        lost_mode_enabled flag.

        IMPORTANT - these Classic field names are INFERRED, not spec-confirmed. The
        Classic security/location element names are taken from Jamf admin-guide/KB
        references and a community Go SDK; no Pro API spec documents this Classic data,
        and a negative/empty result is pending live verification against a device
        actually in Lost Mode. To cover the anticipated spellings the wrapper is resolved
        under either `security_object` or `security`, and each field tries the snake_case
        spelling then a camelCase fallback; the `note` below is the backstop for any
        spelling these guesses still miss, so a no-location result on a real device always
        carries the unverified-coordinates caveat rather than a confident "no location".

        Classic returns numeric fields (lat/lon/altitude/speed/course/accuracy) as
        STRINGS - and an absent coordinate as an empty string "" - so each numeric field
        is run through `_to_float`: "" / unparseable -> None, otherwise float(). This both
        satisfies the manifest's `numeric` datapaths (SOAR would render bare strings, which
        breaks tables/geofencing) and makes the empty-string-coordinate case read correctly
        as "no location". Jamf's -1 "no speed/no course" sentinel is mapped to None.

        An absent location is simply the coordinate field not being present (or empty),
        so `has_location` is driven by whether latitude AND longitude resolved to a value
        - not by truthiness (a real 0.0 latitude on the equator, which float("0")==0.0
        keeps `is not None`, must not read as "no location").

        The wrapper key, `lost_mode_enabled`, and the lat/lon keys are THREE independent
        inferred guesses; none may vouch for another. While the coordinate field names
        are unverified, a `has_location == False` is ALWAYS ambiguous (truly no location,
        OR coordinates under an unrecognized key), so the `note` (the caveat signal) is
        set whenever the device is real (`general.id`) AND no location resolved -
        regardless of whether the wrapper was present or `lost_mode_enabled` resolved. A
        recognized `lost_mode_enabled` does NOT license the separately-inferred coordinate
        keys to go unrecognized silently. `security_section_present` stays the honest
        wrapper-presence flag (used only to pick a message, never to suppress the note).
        """
        record = record if isinstance(record, dict) else {}
        general = record.get("general") if isinstance(record.get("general"), dict) else {}

        # The wrapper key itself is one of the inferred spellings - try both. Track
        # whether ANY recognized wrapper was present (the honest presence flag); the
        # mismatch warning below is driven by interpretability, not presence alone.
        raw_security = record.get(consts.JAMF_CLASSIC_SECURITY_OBJECT_KEY)
        if raw_security is None:
            raw_security = record.get(consts.JAMF_CLASSIC_SECURITY_OBJECT_KEY_ALT)
        security_section_present = isinstance(raw_security, dict)
        security = raw_security if security_section_present else {}

        def pick(*keys):
            """Return the value of the first candidate key present in the security section."""
            # Return the value for the first candidate key actually PRESENT (not just
            # truthy) - a real 0.0/False must win over a later candidate or the default.
            for key in keys:
                if key in security:
                    return security.get(key)
            return None

        def _to_float(v):
            """Coerce a Classic numeric string to float; empty or unparseable values become None."""
            # Classic returns numeric fields as STRINGS (e.g. "37.33182"), but the
            # manifest declares them numeric - coerce so SOAR renders/tables/geofences
            # them as numbers. An empty string ("" = "no value reported" in Classic) or
            # an unparseable value collapses to None (which also makes has_location below
            # correctly False rather than reading "" as a coordinate).
            if v is None or v == "":
                return None
            try:
                return float(v)
            except (TypeError, ValueError):
                return None

        latitude = _to_float(pick("lost_location_latitude", "lostLocationLatitude"))
        longitude = _to_float(pick("lost_location_longitude", "lostLocationLongitude"))
        # Present-but-zero is a legitimate coordinate; only a truly absent lat AND lon
        # mean "no location reported". `None` is the only "absent" sentinel here, and
        # `_to_float` maps Classic's "" / unparseable -> None, so an empty-string coord
        # (Classic's "no location") no longer reads as a real location.
        has_location = latitude is not None and longitude is not None
        speed = _to_float(pick("lost_location_speed", "lostLocationSpeed"))
        course = _to_float(pick("lost_location_course", "lostLocationCourse"))
        # Jamf uses -1 as a "no speed/no course" sentinel - normalize it to None so a
        # playbook doesn't mistake the sentinel for a real reading.
        if speed == -1:
            speed = None
        if course == -1:
            course = None
        normalized = {
            "device_id": str(device_id),
            "type": consts.DEVICE_TYPE_MOBILE,
            "name": general.get("name"),
            "lost_mode_enabled": pick("lost_mode_enabled", "lostModeEnabled"),
            "has_location": has_location,
            "latitude": latitude,
            "longitude": longitude,
            "altitude": _to_float(pick("lost_location_altitude", "lostLocationAltitude")),
            "speed": speed,
            "course": course,
            "horizontal_accuracy": _to_float(pick("lost_location_horizontal_accuracy", "lostLocationHorizontalAccuracy")),
            "vertical_accuracy": _to_float(pick("lost_location_vertical_accuracy", "lostLocationVerticalAccuracy")),
            # Report timestamp: lost_location_utc is the documented field; some versions
            # also surface lost_location_time - fall back through both spellings of each
            # so the timestamp isn't lost.
            "timestamp": pick("lost_location_utc", "lostLocationUtc", "lost_location_time", "lostLocationTime"),
            "security_section_present": security_section_present,
        }
        # The wrapper key, lost_mode_enabled, and the lat/lon keys are THREE independent
        # inferred guesses; one must NEVER vouch for another. While the coordinate field
        # names are unverified, any has_location == False is inherently ambiguous - it
        # could be a device that truly has no location, OR coordinates filed under a key
        # we don't recognize. So the caveat note is gated purely on (real device) AND (no
        # location resolved), regardless of whether a wrapper was present or
        # lost_mode_enabled happened to resolve. A recognized lost_mode_enabled does NOT
        # license the (separately-inferred) coordinate keys to go unrecognized silently.
        # security_section_present stays the honest wrapper-presence flag, used only to
        # pick a message downstream - never to suppress this note.
        if general.get("id") and not has_location:
            normalized["note"] = consts.JAMF_NOTE_LOST_MODE_NO_SECURITY_SECTION.format(device_type=consts.DEVICE_TYPE_MOBILE, id=device_id)
        return normalized

    @staticmethod
    def _normalize_device(raw, device_type):
        """Flatten a Jamf computer/mobile record into one shape playbooks can chain on.

        Surfaces the same keys for both device types - always including
        ``management_id`` (the UUID MDM commands target) - and keeps the host name
        under ``general.name`` to match the documented datapath contract. `id` is
        coerced to a string so the manifest's ``string`` datapath holds for both.
        Verified against Jamf Pro API v11.28.0.

        Mobile has two response shapes, read defensively here:
          - basic endpoint ``GET .../mobile-devices/{id}`` -> flat top-level
            (id, name, serialNumber, wifiMacAddress, managementId, username; no email)
          - detail search ``.../mobile-devices/detail`` -> nested: id is
            ``mobileDeviceId``; name ``general.displayName``; udid ``general.udid``;
            managementId ``general.managementId``; serial/mac under ``hardware``;
            user under ``userAndLocation`` (incl. ``emailAddress``).
        """
        raw = raw or {}
        if device_type == consts.DEVICE_TYPE_MOBILE:
            general = raw.get("general") or {}
            hardware = raw.get("hardware") or {}
            user = raw.get("userAndLocation") or raw.get("location") or {}
            device_id = raw.get("id") or raw.get("mobileDeviceId")
            return {
                "id": str(device_id) if device_id is not None else None,
                "type": consts.DEVICE_TYPE_MOBILE,
                "udid": raw.get("udid") or general.get("udid"),
                "management_id": raw.get("managementId") or general.get("managementId"),
                "serial_number": raw.get("serialNumber") or hardware.get("serialNumber"),
                "mac_address": raw.get("wifiMacAddress") or hardware.get("wifiMacAddress"),
                "username": raw.get("username") or user.get("username"),
                "email": user.get("emailAddress") or user.get("email"),
                "general": {"name": raw.get("name") or general.get("displayName") or general.get("name")},
            }
        general = raw.get("general") or {}
        hardware = raw.get("hardware") or {}
        user = raw.get("userAndLocation") or {}
        device_id = raw.get("id")
        return {
            "id": str(device_id) if device_id is not None else None,
            "type": consts.DEVICE_TYPE_COMPUTER,
            "udid": raw.get("udid"),
            "management_id": general.get("managementId"),
            "serial_number": hardware.get("serialNumber"),
            "mac_address": hardware.get("macAddress"),
            "username": user.get("username"),
            "email": user.get("email"),
            "general": {"name": general.get("name")},
        }

    # ----- configuration profiles -----
    def get_configuration_profiles(self, action_result, device_id, device_type=consts.DEFAULT_DEVICE_TYPE):
        """Return the configuration profiles installed on one device, normalized.

        Computer: the CONFIGURATION_PROFILES section of inventory-detail returns a
        top-level ``configurationProfiles`` array. Mobile: the /{id}/detail endpoint
        nests ``configurationProfiles`` under the platform sub-object (ios/tvos/
        watchos/visionos), keyed by the record's ``type``.

        Returns ``(status, profiles, note)``: ``profiles`` is the normalized list (None
        on failure); ``note`` is a non-fatal warning string the caller should surface
        (e.g. an unrecognized mobile structure where we genuinely couldn't tell "0
        profiles" from "couldn't parse it") or None. Verified vs Jamf Pro API v11.28.0.

        A non-dict 2xx body (empty body, or a non-JSON 200 ``make_request`` passed
        through as a string) is treated as device-not-found and fails loudly with
        ``JAMF_ERR_DEVICE_NOT_FOUND`` - matching ``get_extension_attributes`` (same
        endpoints). On a security-posture lookup a playbook can't tell a parse miss
        from a genuine "0 profiles", so the two sibling actions must not diverge here.
        """
        device_type = (device_type or consts.DEFAULT_DEVICE_TYPE).lower()
        if device_type == consts.DEVICE_TYPE_COMPUTER:
            endpoint = consts.JAMF_COMPUTER_INVENTORY_DETAIL_ENDPOINT.format(id=device_id)
            ret_val, resp = self.make_request(endpoint, action_result, params={"section": consts.CONFIGURATION_PROFILES_SECTION})
            if phantom.is_fail(ret_val):
                return ret_val, None, None
            if not isinstance(resp, dict):
                return (
                    action_result.set_status(
                        phantom.APP_ERROR,
                        consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type=device_type, id=device_id),
                    ),
                    None,
                    None,
                )
            raw = resp.get("configurationProfiles") or []
            return phantom.APP_SUCCESS, [self._normalize_profile(p, consts.DEVICE_TYPE_COMPUTER) for p in raw], None

        if device_type == consts.DEVICE_TYPE_MOBILE:
            endpoint = consts.JAMF_MOBILE_DEVICE_DETAIL_ENDPOINT.format(id=device_id)
            ret_val, resp = self.make_request(endpoint, action_result)
            if phantom.is_fail(ret_val):
                return ret_val, None, None
            if not isinstance(resp, dict):
                return (
                    action_result.set_status(
                        phantom.APP_ERROR,
                        consts.JAMF_ERR_DEVICE_NOT_FOUND.format(device_type=device_type, id=device_id),
                    ),
                    None,
                    None,
                )
            raw, recognized = self._mobile_profiles(resp)
            note = None
            if not recognized:
                # No known platform sub-object carried a configurationProfiles key — an
                # unexpected/unsupported shape. Surface it instead of reporting a false "0".
                note = consts.JAMF_WARN_MOBILE_PROFILE_SHAPE.format(device_type=resp.get("type") or "unknown")
            return phantom.APP_SUCCESS, [self._normalize_profile(p, consts.DEVICE_TYPE_MOBILE) for p in raw], note

        return (
            action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_INVALID_DEVICE_TYPE.format(
                    device_type=device_type,
                    computer=consts.DEVICE_TYPE_COMPUTER,
                    mobile=consts.DEVICE_TYPE_MOBILE,
                ),
            ),
            None,
            None,
        )

    @staticmethod
    def _mobile_profiles(raw):
        """Return ``(profiles, recognized)`` for a mobile /{id}/detail record.

        configurationProfiles nests under the platform key named by ``type`` (ios/tvos/
        watchos/visionos). Gate on key-**presence**, not truthiness: a device with zero
        profiles legitimately has ``configurationProfiles: []`` — that's empty-but-
        recognized, NOT a reason to fall through to the sibling scan (which would wrongly
        return another platform's profiles). ``recognized`` is False only when no known
        platform sub-object carries the key at all (an unexpected shape the caller surfaces)."""
        platform = (raw.get("type") or "").lower()
        section = raw.get(platform) or {}
        if "configurationProfiles" in section:
            return (section["configurationProfiles"] or []), True
        # type unset/unexpected: scan known platform sub-objects for the key
        for key in consts.MOBILE_PLATFORM_TYPES:
            sub = raw.get(key) or {}
            if "configurationProfiles" in sub:
                return (sub["configurationProfiles"] or []), True
        return [], False  # unrecognized structure

    @staticmethod
    def _normalize_profile(raw, device_type):
        """Flatten a computer/mobile configuration-profile record into one shape.

        Computer profiles carry an integer ``id`` + ``profileIdentifier`` (plus
        removable/username/lastInstalled); mobile profiles carry no numeric id, so
        ``uuid`` stands in, with ``identifier`` + ``version``. ``name`` (displayName)
        is common to both.
        """
        raw = raw or {}
        if device_type == consts.DEVICE_TYPE_MOBILE:
            return {
                "id": raw.get("uuid"),
                "type": consts.DEVICE_TYPE_MOBILE,
                "name": raw.get("displayName"),
                "identifier": raw.get("identifier"),
                "version": raw.get("version"),
            }
        profile_id = raw.get("id")
        return {
            "id": str(profile_id) if profile_id is not None else None,
            "type": consts.DEVICE_TYPE_COMPUTER,
            "name": raw.get("displayName"),
            "identifier": raw.get("profileIdentifier"),
            "removable": raw.get("removable"),
            "username": raw.get("username"),
            "last_installed": raw.get("lastInstalled"),
        }

    def get_installed_applications(self, action_result, device_id, device_type=consts.DEFAULT_DEVICE_TYPE):
        """List the applications installed on one device, normalized to one shape.

        Reuses get_device_detail (so the device-not-found guard lives in one place):
        computer apps are the top-level `applications` array of the inventory-detail
        record; mobile apps nest under the platform sub-object (ios/tvos/watchos/
        visionos) keyed by `type` - the same nesting as configuration profiles (#35),
        NOT the basic/search mobile shape. Returns (status, apps, note): `note` is a
        non-fatal warning when the applications data isn't where we expect (so we don't
        report a false "0 apps" on a security lookup), else None. Verified vs Jamf Pro
        API v11.28.0.
        """
        device_type = (device_type or consts.DEFAULT_DEVICE_TYPE).lower()
        ret_val, raw = self.get_device_detail(action_result, device_id, device_type)
        if phantom.is_fail(ret_val):  # covers invalid device_type + device-not-found + API error
            return ret_val, None, None

        if device_type == consts.DEVICE_TYPE_MOBILE:
            apps, recognized = self._mobile_applications(raw)
            note = None
            if not recognized:
                note = consts.JAMF_WARN_MOBILE_APP_SHAPE.format(device_type=raw.get("type") or "unknown")
            return phantom.APP_SUCCESS, [self._normalize_application(a, consts.DEVICE_TYPE_MOBILE) for a in apps], note

        # Computer: gate on key-presence (not truthiness), symmetric with the mobile path.
        # `applications: []` is a genuine zero; an ABSENT section means the computer hasn't
        # reported inventory - surface that as a note rather than a bare "0 apps".
        if "applications" not in raw:
            return phantom.APP_SUCCESS, [], consts.JAMF_WARN_COMPUTER_APP_SHAPE
        apps = raw.get("applications") or []
        return phantom.APP_SUCCESS, [self._normalize_application(a, consts.DEVICE_TYPE_COMPUTER) for a in apps], None

    @staticmethod
    def _mobile_applications(raw):
        """Return ``(applications, recognized)`` for a mobile /{id}/detail record.

        applications nests under the platform key named by ``type`` (ios/tvos/watchos/
        visionos). Gate on key-**presence**, not truthiness: a device with zero apps
        legitimately has ``applications: []`` (empty-but-recognized), NOT a reason to
        fall through and scan another platform. ``recognized`` is False only when no
        known platform sub-object carries the key (an unexpected shape the caller
        surfaces as a note). Mirrors ``_mobile_profiles``."""
        platform = (raw.get("type") or "").lower()
        section = raw.get(platform) or {}
        if "applications" in section:
            return (section["applications"] or []), True
        for key in consts.MOBILE_PLATFORM_TYPES:
            sub = raw.get(key) or {}
            if "applications" in sub:
                return (sub["applications"] or []), True
        return [], False

    @staticmethod
    def _normalize_application(raw, device_type):
        """Flatten a computer/mobile application record into one shape.

        Common to both: name, version, bundle_id, type. Computers add path /
        mac_app_store / size_mb / update_available and carry the bundle id as
        ``bundleId``; mobile uses ``identifier`` for the bundle id and adds
        ``short_version`` (its marketing version)."""
        raw = raw or {}
        if device_type == consts.DEVICE_TYPE_MOBILE:
            return {
                "type": consts.DEVICE_TYPE_MOBILE,
                "name": raw.get("name"),
                "version": raw.get("version"),
                "short_version": raw.get("shortVersion"),
                "bundle_id": raw.get("identifier"),
            }
        return {
            "type": consts.DEVICE_TYPE_COMPUTER,
            "name": raw.get("name"),
            "version": raw.get("version"),
            "bundle_id": raw.get("bundleId"),
            "path": raw.get("path"),
            "mac_app_store": raw.get("macAppStore"),
            "size_mb": raw.get("sizeMegabytes"),
            "update_available": raw.get("updateAvailable"),
        }

    @staticmethod
    def _normalize_extension_attribute(raw):
        """Flatten one EA into {id, name, type, value} across the computer/mobile shapes.

        Computer EAs carry ``definitionId``/``values``/``dataType``; mobile EAs carry
        ``id``/``value``/``type``. The raw value usually arrives as a list, but a
        scalar (e.g. a single-value mobile EA) is coerced to a one-element list;
        multi-value EAs are rare. Join the list into a single string for the
        ``value`` datapath, keeping the raw components under ``values``.
        """
        raw = raw or {}
        values = raw.get("values")
        if values is None:
            values = raw.get("value")
        if values is None:
            values = []
        elif not isinstance(values, list):
            # Wrap a scalar (incl. a legitimate 0/False) before joining.
            values = [values]
        return {
            "id": raw.get("definitionId") or raw.get("id"),
            "name": raw.get("name"),
            "type": raw.get("dataType") or raw.get("type"),
            "value": ", ".join(str(v) for v in values),
            "values": [str(v) for v in values],
        }

    # ----- MDM commands (async: queued, not synchronous) -----
    def _resolve_management_id(self, action_result, device_id, device_type):
        """Resolve a device's managementId (the UUID MDM commands target) from its Jamf
        ID, reusing get_device (computer ``general.managementId`` / mobile top-level
        ``managementId``). Returns (status, management_id); management_id is None on
        failure - including a device that exists but carries no managementId (i.e. not
        MDM-enrolled), which we reject rather than POST a command at a null target."""
        ret_val, device = self.get_device(action_result, device_id, device_type)
        if phantom.is_fail(ret_val):
            return ret_val, None
        management_id = (device or {}).get("management_id")
        if not management_id:
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_NO_MANAGEMENT_ID.format(id=device_id, device_type=device_type),
            ), None
        return phantom.APP_SUCCESS, management_id

    def send_mdm_command(self, action_result, device_id, device_type, command_type, command_data=None):
        """Queue an MDM command (e.g. DEVICE_LOCK) against one device.

        Resolves the managementId, then POSTs to /pro/v2/mdm/commands with the
        commandType + clientType (COMPUTER / MOBILE_DEVICE). The command is QUEUED, not
        executed - the device applies it on next check-in, so a caller must report the
        queued command UUID(s), never "done". Used by lock, clear passcode, disable lost mode
        and set recovery lock (and the custom command, which handle_action() keeps turned
        off). ``command_data`` carries any extra commandData
        fields a specific command needs beyond ``commandType`` (e.g. set recovery lock's
        ``newPassword``); the keys are merged into the commandData object and
        ``commandType`` always wins. Returns (status, command_uuids, management_id): command_uuids is None on
        failure, else a (possibly empty) list of queued-command UUIDs. management_id is
        returned even on a post-resolution failure so the caller can record which device was
        targeted."""
        device_type = (device_type or consts.DEFAULT_DEVICE_TYPE).lower()
        client_type = consts.MDM_CLIENT_TYPE.get(device_type)
        if client_type is None:
            return self._invalid_device_type(action_result, device_type), None, None

        ret_val, management_id = self._resolve_management_id(action_result, device_id, device_type)
        if phantom.is_fail(ret_val):
            return ret_val, None, None

        command = dict(command_data or {})
        command["commandType"] = command_type  # commandType always wins over any extra fields
        ret_val, resp = self.make_request(
            consts.JAMF_MDM_COMMANDS_ENDPOINT,
            action_result,
            method="post",
            json={
                "commandData": command,
                "clientData": [{"managementId": management_id, "clientType": client_type}],
            },
        )
        if phantom.is_fail(ret_val):
            # A timeout/502-504 may still have queued the command, so _write_failure says
            # "outcome unknown" there; a Jamf rejection gets the command/device context and the
            # capability this command type needs. The original detail (incl. HTTP status) is kept.
            fmt = {
                "action": consts.JAMF_MDM_COMMAND_LABELS.get(command_type, command_type),
                "command": command_type,
                "device_type": device_type,
                "id": device_id,
                "capability": consts.JAMF_MDM_COMMAND_CAPABILITIES.get(command_type, consts.JAMF_MDM_COMMAND_DEFAULT_CAPABILITY),
            }
            return (
                self._write_failure(action_result, consts.JAMF_ERR_MDM_COMMAND_FAILED, spec_500_not_queued=True, **fmt),
                None,
                management_id,
            )
        # The 201 success body is an ARRAY of queued-command records, one per clientData entry
        # ([{"id": <command uuid>, "href": ...}], live-verified 2026-10-22). make_request
        # returns APP_SUCCESS for any 2xx with the body as-is, so the reply only counts as
        # "queued" if it is a non-empty list whose every item carries a UUID command id.
        # Anything else (no body, [], [{}], a non-UUID id) fails as "can't be confirmed as
        # queued": these are contain actions, and a false "queued" is worse than a loud failure.
        uuids = self._extract_command_uuids(resp)
        if (
            not isinstance(resp, list)
            or not resp
            or len(uuids) != len(resp)
            or not all(re.fullmatch(consts.JAMF_UUID_PATTERN, u) for u in uuids)
        ):
            return (
                action_result.set_status(
                    phantom.APP_ERROR,
                    consts.JAMF_ERR_MDM_COMMAND_BAD_RESPONSE.format(command=command_type, device_type=device_type, id=device_id),
                ),
                None,
                management_id,
            )
        return phantom.APP_SUCCESS, uuids, management_id

    def send_device_action(self, action_result, device_id, device_type, action):
        """Request a restart or shut down through the Device Management Actions API.

        Restart and shut down use POST /device-actions/v1/devices/{uuid}/{action} (moved there
        while the gateway didn't serve /pro/v2/mdm/commands; live-verified, so they stay).
        That API addresses the PLATFORM device id (a UUID), so the Jamf Pro id is resolved first: get_device ->
        serial -> Device Inventory API, which must return exactly one device for that serial
        (fail closed on zero, several, or an unreadable answer - this is a contain action and
        must never hit the wrong device). Like an MDM command, the action is QUEUED, so the
        caller reports command id(s), never "done".

        Returns (status, command_uuids, management_id, platform_id). command_uuids is None on
        failure; management_id / platform_id are returned once resolved, so the caller can
        record which device was targeted."""
        device_type = (device_type or consts.DEFAULT_DEVICE_TYPE).lower()
        if device_type not in consts.MDM_CLIENT_TYPE:
            return self._invalid_device_type(action_result, device_type), None, None, None
        label = {consts.DEVICE_ACTION_RESTART: "restart", consts.DEVICE_ACTION_SHUT_DOWN: "shut down"}[action]

        ret_val, device = self.get_device(action_result, device_id, device_type)
        if phantom.is_fail(ret_val):
            return ret_val, None, None, None
        management_id = (device or {}).get("management_id")
        if not management_id:  # not MDM-enrolled: nothing should be acting on it (same rule as wipe / lost mode)
            return (
                action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_MANAGEMENT_ID.format(id=device_id, device_type=device_type)),
                None,
                None,
                None,
            )
        serial = str((device or {}).get("serial_number") or "")
        if not re.fullmatch(consts.JAMF_SERIAL_PATTERN, serial):
            return (
                action_result.set_status(
                    phantom.APP_ERROR, consts.JAMF_ERR_DEVICE_ACTION_NO_SERIAL.format(action=label, device_type=device_type, id=device_id)
                ),
                None,
                management_id,
                None,
            )

        def lookup_failed(template, **extra):
            """Fail the lookup step with ``template`` (no command has been sent yet)."""
            msg = template.format(action=label, device_type=device_type, id=device_id, serial=serial, **extra)
            return action_result.set_status(phantom.APP_ERROR, msg), None, management_id, None

        # page-size 2 is enough to tell "exactly one" from "more than one".
        ret_val, resp = self.make_request(
            consts.JAMF_PLATFORM_DEVICES_ENDPOINT,
            action_result,
            params={"filter": f'serialNumber=="{serial}"', "page-size": 2},
        )
        if phantom.is_fail(ret_val):
            return lookup_failed(consts.JAMF_ERR_PLATFORM_DEVICE_LOOKUP_FAILED, detail=action_result.get_message() or "request failed")
        results = resp.get("results") if isinstance(resp, dict) else None
        if not isinstance(results, list):
            return lookup_failed(consts.JAMF_ERR_PLATFORM_DEVICE_BAD_RESPONSE)
        total = resp.get("totalCount", len(results))
        total_ok = isinstance(total, int) and not isinstance(total, bool)
        if len(results) != 1 or not total_ok or total != 1:
            return lookup_failed(consts.JAMF_ERR_PLATFORM_DEVICE_MATCH, count=total if total_ok else len(results))
        match = results[0] if isinstance(results[0], dict) else {}
        platform_id = str(match.get("id") or "")
        # The id goes into a URL path, and the serial must really be the one we asked for.
        if not re.fullmatch(consts.JAMF_UUID_PATTERN, platform_id) or str(match.get("serialNumber") or "") != serial:
            return lookup_failed(consts.JAMF_ERR_PLATFORM_DEVICE_BAD_RESPONSE)
        if match.get("managed") is False:  # the platform says this record isn't managed
            return lookup_failed(consts.JAMF_ERR_PLATFORM_DEVICE_UNMANAGED)

        ret_val, resp = self.make_request(
            consts.JAMF_DEVICE_ACTION_ENDPOINT.format(uuid=platform_id, action=action),
            action_result,
            method="post",
        )
        if phantom.is_fail(ret_val):
            fmt = {"action": label, "device_type": device_type, "id": device_id}
            return self._write_failure(action_result, consts.JAMF_ERR_DEVICE_ACTION_FAILED, **fmt), None, management_id, platform_id
        # 201 body is a non-empty array of {deviceId, commandId}. Every item must name THIS
        # device and carry a command UUID; anything else (an empty array, a missing field, a
        # command for another device) can't be confirmed as queued, so don't over-claim.
        if not (isinstance(resp, list) and resp and all(self._is_command_for(item, "deviceId", platform_id, "commandId") for item in resp)):
            msg = consts.JAMF_ERR_DEVICE_ACTION_BAD_RESPONSE.format(action=label, device_type=device_type, id=device_id)
            return action_result.set_status(phantom.APP_ERROR, msg), None, management_id, platform_id
        return phantom.APP_SUCCESS, [item["commandId"] for item in resp], management_id, platform_id

    @staticmethod
    def _is_command_for(item, id_key, expected_id, uuid_key):
        """True if ``item`` is a dict whose ``id_key`` is present and equals ``expected_id``
        (case-insensitive) and whose ``uuid_key`` is a UUID string - the minimum proof that a
        command was queued for the device we targeted."""
        if not isinstance(item, dict) or id_key not in item:
            return False
        uuid = item.get(uuid_key)
        return (
            str(item[id_key]).lower() == str(expected_id).lower()
            and isinstance(uuid, str)
            and bool(re.fullmatch(consts.JAMF_UUID_PATTERN, uuid))
        )

    @staticmethod
    def _extract_command_uuids(resp):
        """Pull the queued-command UUID(s) out of the /mdm/commands 201 response array.

        Reads the UUID across the keys Jamf has used (id / uuid / commandUuid) and accepts a
        bare-string item. Only non-blank strings count; an item without one is skipped, so
        send_mdm_command can fail the reply when fewer UUIDs than items come back."""
        uuids = []
        for item in resp if isinstance(resp, list) else []:
            if isinstance(item, dict):
                item = item.get("id") or item.get("uuid") or item.get("commandUuid")
            if isinstance(item, str) and item.strip():
                uuids.append(item)
        return uuids

    def lock_device(self, action_result, device_id, device_type, pin=None, message=None, phone_number=None):
        """Queue a Lock Device (DEVICE_LOCK) MDM command against one device (#6, contain).

        Rides the shared send_mdm_command engine, passing the DeviceLockCommand commandData
        fields the caller supplied. The commandData FIELD NAMES are spec-verified vs the
        Jamf Pro API v11.29.0 MDM Commands spec (DeviceLockCommand: pin / message / phoneNumber,
        all camelCase strings, all optional - only commandType is required; these mirror Apple's
        DeviceLock keys PIN/Message/PhoneNumber). Computer path LIVE-VERIFIED through the
        gateway 2026-10-22 (first on direct Jamf Pro 2026-06-22): a Mac locked via this action
        and the surfaced PIN unlocked it; the mobile path is not yet live-run.
          - COMPUTER (macOS): ``pin`` is the 6-digit code that is the ONLY way to UNLOCK the
            Mac afterward - an Apple/macOS DeviceLock behavior (the Jamf spec types ``pin`` as a
            free, optional string with no length/required constraint, so the 6-digit rule is
            enforced by THIS connector's handler, not the API). The caller validates/requires
            it; this method just forwards it. The PIN is NOT echoed in Jamf's command response,
            so the caller surfaces it (it can also be re-read later via
            GET /pro/v4/computers-inventory/{id}/view-device-lock-pin).
          - MOBILE (iOS/iPadOS): no pin (the device unlocks with its existing passcode);
            ``message``/``phone_number`` are optional lock-screen text.
        Only non-empty fields are included so we never send empty strings. The command is
        QUEUED, not executed - the device applies it on next check-in (it may be offline) - so
        the caller must report "lock command queued" + the command UUID(s), never "locked".
        Returns (status, command_uuids, management_id) - exactly send_mdm_command's tuple
        (command_uuids is None on failure, else a possibly-empty list of queued UUIDs;
        management_id is returned even on a post-resolution failure so the caller can record
        which device was targeted). The PIN is never written to the action result here.
        """
        command_data = {}
        if pin:
            command_data[consts.JAMF_LOCK_PIN_COMMAND_KEY] = pin
        if message:
            command_data[consts.JAMF_LOCK_MESSAGE_COMMAND_KEY] = message
        if phone_number:
            command_data[consts.JAMF_LOCK_PHONE_COMMAND_KEY] = phone_number
        return self.send_mdm_command(
            action_result,
            device_id,
            device_type,
            consts.JAMF_COMMAND_DEVICE_LOCK,
            command_data=command_data or None,
        )

    def clear_passcode(self, action_result, device_id, device_type=consts.DEVICE_TYPE_MOBILE):
        """Queue a CLEAR_PASSCODE MDM command on a mobile device (mobile-only).

        Apple's ClearPasscode removes the passcode/PIN on an iOS/iPadOS device; macOS has
        no equivalent clearable passcode via this MDM command, so an explicit non-mobile
        device_type is rejected up front (mirrors update inventory #13 / enable lost mode
        #45 / get lost mode location #41). Reuses the shared send_mdm_command engine,
        passing the device's escrowed ``unlockToken`` (read from the mobile detail record) -
        Jamf Pro rejects the command without it. This is an
        MDM-QUEUED command - Jamf delivers it on the device's next check-in (the device may
        be offline) - so a 2xx means the command was QUEUED, not that the passcode was
        cleared; the handler/message must say "queued".

        The gateway spec marks ``unlockToken`` required for CLEAR_PASSCODE, and Jamf Pro
        enforces it (HTTP 400 "UnlockToken required" without it, live 2026-10-22). The token
        is read from GET /pro/v2/mobile-devices/{id}/detail (devices:read) and is a device
        secret: it goes only into the request body, never into the result, a message or a
        log line. A device with no escrowed token fails before anything is sent. The
        mobile-only rule is grounded in Apple MDM behavior + this connector's design, NOT a
        quoted Jamf doc, so it is enforced HERE.

        device_type is optional and defaults to 'mobile'. Returns (status, command_uuids,
        management_id) - the same 3-tuple as send_mdm_command; command_uuids is None on
        failure or on an explicit non-mobile device_type.
        """
        device_type = (device_type or consts.DEVICE_TYPE_MOBILE).lower()
        if device_type != consts.DEVICE_TYPE_MOBILE:
            return (
                action_result.set_status(
                    phantom.APP_ERROR,
                    consts.JAMF_ERR_CLEAR_PASSCODE_MOBILE_ONLY.format(device_type=device_type),
                ),
                None,
                None,
            )
        # Jamf Pro rejects CLEAR_PASSCODE without the device's escrowed unlock token (HTTP 400
        # "UnlockToken required", live 2026-10-22). It is in the mobile detail record as
        # ios.unlockToken. It's a device secret: it is only put in the request body, never in
        # the action result, a message or a log line.
        ret_val, detail = self.make_request(consts.JAMF_MOBILE_DEVICE_DETAIL_ENDPOINT.format(id=device_id), action_result)
        if phantom.is_fail(ret_val):
            return ret_val, None, None
        if not isinstance(detail, dict):
            return (
                action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_CLEAR_PASSCODE_UNREADABLE_DETAIL.format(id=device_id)),
                None,
                None,
            )
        ios = detail.get("ios")
        token = ios.get("unlockToken") if isinstance(ios, dict) else None
        if not isinstance(token, str) or not token.strip():
            return (
                action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_CLEAR_PASSCODE_NO_UNLOCK_TOKEN.format(id=device_id)),
                None,
                None,
            )
        ret_val, uuids, management_id = self.send_mdm_command(
            action_result,
            device_id,
            device_type,
            consts.JAMF_COMMAND_CLEAR_PASSCODE,
            command_data={consts.JAMF_CLEAR_PASSCODE_UNLOCK_TOKEN_KEY: token},
        )
        message = action_result.get_message() or ""
        if phantom.is_fail(ret_val) and token in message:
            # A failure message quotes Jamf's reply; never let it echo the token back.
            action_result.set_status(phantom.APP_ERROR, message.replace(token, consts.REDACTED))
        return ret_val, uuids, management_id

    def send_custom_mdm_command(self, action_result, device_id, device_type, command_type, command_data=None, confirm=False):
        """Queue ANY Apple MDM command type against one device - the generic escape hatch (#53).

        Rides the shared ``send_mdm_command`` engine (resolve managementId -> POST
        commandType + clientType to /pro/v2/mdm/commands); this method only adds the
        guardrails the generic action needs before delegating:
          1. ``command_type`` is validated against ``JAMF_MDM_COMMAND_TYPES`` (the full
             MdmCommandType enum from the Jamf Pro API v11.29.0 spec) - an unknown/typo'd
             type is rejected up front, before any API call. We do NOT silently forward an
             arbitrary string to Jamf. (Membership only; this does not promise a given
             command applies to a given device type, nor that the connector knows the
             command's commandData fields - the caller supplies those via ``command_data``.)
          2. A BLOCKED ``command_type`` (``JAMF_BLOCKED_COMMAND_TYPES`` - ERASE_DEVICE) is
             rejected outright, BEFORE the confirm-gate, so even ``confirm=true`` cannot send
             it through this generic action; the irreversible full wipe belongs in the
             dedicated wipe action (#7), which has wipe-specific safeguards.
          3. A confirm-gated ``command_type`` (``JAMF_DESTRUCTIVE_COMMAND_TYPES`` - the
             passcode/restrictions clears, account deletion/logout, the auto-admin password
             reset, and the forced shutdown/restart) requires a truthy ``confirm`` or it is
             rejected. This gate is THIS connector's safety policy, NOT a Jamf API constraint.
             BLOCKED and gated are disjoint sets; non-destructive commands ignore ``confirm``.
          4. ``command_data`` (already parsed to a dict by the caller, or None) is passed to
             ``send_mdm_command`` as the extra commandData fields; the engine merges them with
             ``commandType`` always winning, so a caller can't override the commandType via
             command_data.

        The command is QUEUED, not executed - the device applies it on next check-in (it may
        be offline) - so the caller must report "<command_type> command queued" + the UUID(s),
        never a past-tense "done". Endpoint + the MdmCommandType enum are verified vs Jamf Pro
        API v11.29.0; the block/confirm-gating policy is our design, not spec. NOT yet live-run.

        Returns (status, command_uuids, management_id) - exactly send_mdm_command's tuple
        (command_uuids is None on a validation/pre-resolution failure; management_id is None
        until resolved, then carried even on a post-resolution failure).
        """
        # Validate the command type against the known enum BEFORE any API call - reject a
        # typo/unsupported value loudly rather than POST junk to Jamf.
        if command_type not in consts.JAMF_MDM_COMMAND_TYPES:
            return (
                action_result.set_status(
                    phantom.APP_ERROR,
                    consts.JAMF_ERR_CUSTOM_COMMAND_UNKNOWN.format(command=command_type, allowed=", ".join(consts.JAMF_MDM_COMMAND_TYPES)),
                ),
                None,
                None,
            )
        # Block the irreversible wipe outright - BEFORE the confirm-gate, so even confirm=true
        # cannot send ERASE_DEVICE through this generic action (use the dedicated wipe action,
        # #7). No API call. See JAMF_BLOCKED_COMMAND_TYPES.
        if command_type in consts.JAMF_BLOCKED_COMMAND_TYPES:
            return (
                action_result.set_status(
                    phantom.APP_ERROR,
                    consts.JAMF_ERR_CUSTOM_COMMAND_BLOCKED.format(command=command_type),
                ),
                None,
                None,
            )
        # Gate a confirm-gated destructive command behind an explicit confirm (this connector's
        # safety policy, see the docstring/consts). Done before resolution so a missing confirm
        # costs no API call.
        if command_type in consts.JAMF_DESTRUCTIVE_COMMAND_TYPES and not confirm:
            return (
                action_result.set_status(
                    phantom.APP_ERROR,
                    consts.JAMF_ERR_CUSTOM_COMMAND_NEEDS_CONFIRM.format(command=command_type),
                ),
                None,
                None,
            )
        return self.send_mdm_command(
            action_result,
            device_id,
            device_type,
            command_type,
            command_data=command_data or None,
        )

    def wipe_device(self, action_result, device_id, device_type, pin=None, preserve_data_plan=None, disallow_proximity_setup=None):
        """Queue an erase - a DESTRUCTIVE, IRREVERSIBLE factory wipe (#7, correct).

        POSTs to the per-platform Pro erase endpoint (moved there while the gateway didn't
        serve /pro/v2/mdm/commands; both addressed by the Jamf Pro numeric id):
          - COMPUTER: /pro/v4/computers-inventory/{id}/erase with an optional ``pin`` (the
            6-digit code legacy, non-Apple-Silicon/T2 Macs need; modern Macs ignore it).
          - MOBILE: /pro/v2/mobile-devices/{id}/erase with optional ``preserveDataPlan`` /
            ``disallowProximitySetup``.
        Only supplied fields are sent (an explicit False is sent, None is omitted). The
        device is resolved first (get_device), so a missing device fails before any erase is
        posted and the row can still carry its managementId. The caller owns the
        confirmation gate and rejects obliteration_behavior (no gateway equivalent).

        The command is QUEUED - the device erases on next check-in - so the caller reports the
        command UUID, never "wiped". A 200 must be a {deviceId, commandUuid} object naming THIS
        device with a UUID; anything else is a failure: an irreversible action must not be
        over-claimed as queued.
        Returns (status, command_uuids, management_id)."""
        device_type = (device_type or consts.DEFAULT_DEVICE_TYPE).lower()
        if device_type == consts.DEVICE_TYPE_COMPUTER:
            endpoint = consts.JAMF_COMPUTER_ERASE_ENDPOINT.format(id=device_id)
            body = {consts.JAMF_ERASE_PIN_COMMAND_KEY: pin} if pin else {}
        elif device_type == consts.DEVICE_TYPE_MOBILE:
            endpoint = consts.JAMF_MOBILE_ERASE_ENDPOINT.format(id=device_id)
            body = {}
            if preserve_data_plan is not None:
                body[consts.JAMF_ERASE_PRESERVE_DATA_PLAN_COMMAND_KEY] = preserve_data_plan
            if disallow_proximity_setup is not None:
                body[consts.JAMF_ERASE_DISALLOW_PROXIMITY_COMMAND_KEY] = disallow_proximity_setup
        else:
            return self._invalid_device_type(action_result, device_type), None, None

        ret_val, management_id = self._resolve_management_id(action_result, device_id, device_type)
        if phantom.is_fail(ret_val):
            return ret_val, None, None

        ret_val, resp = self.make_request(endpoint, action_result, method="post", json=body)
        if phantom.is_fail(ret_val):
            fmt = {"action": "erase", "device_type": device_type, "id": device_id}
            return self._write_failure(action_result, consts.JAMF_ERR_WIPE_FAILED, spec_500_not_queued=True, **fmt), None, management_id
        if not self._is_command_for(resp, "deviceId", device_id, "commandUuid"):
            msg = consts.JAMF_ERR_WIPE_BAD_RESPONSE.format(device_type=device_type, id=device_id)
            return action_result.set_status(phantom.APP_ERROR, msg), None, management_id
        return phantom.APP_SUCCESS, [resp["commandUuid"]], management_id

    def enable_lost_mode(self, action_result, device_id, message=None, phone=None, footnote=None):
        """Queue Enable Lost Mode on a supervised mobile device through the Classic API.

        POSTs a Classic XML <mobile_device_command> (EnableLostMode) to
        /proclassic/mobiledevicecommands/command (moved there while the gateway didn't serve
        /pro/v2/mdm/commands).
        Values are XML-escaped; blanks are omitted. always_enforce_lost_mode is sent as false
        (Classic defaults it to true, which would re-apply Lost Mode after a wipe +
        re-enroll). The device is resolved first so
        a bad id fails before the command is sent, and the row keeps its managementId.

        Success needs a 2xx Classic <mobile_device_command> record with the command's <uuid>
        and this device listed as a <mobile_device>; anything else can't be confirmed as
        queued. Returns (status, command_uuids, management_id)."""
        ret_val, management_id = self._resolve_management_id(action_result, device_id, consts.DEVICE_TYPE_MOBILE)
        if phantom.is_fail(ret_val):
            return ret_val, None, None

        fields = [("command", consts.JAMF_CLASSIC_ENABLE_LOST_MODE_COMMAND)]
        fields += [
            (tag, value)
            for tag, value in (("lost_mode_message", message), ("lost_mode_phone", phone), ("lost_mode_footnote", footnote))
            if value
        ]
        fields.append(("always_enforce_lost_mode", "false"))
        general = "".join(f"<{tag}>{xml_escape(str(value))}</{tag}>" for tag, value in fields)
        body = (
            "<?xml version='1.0' encoding='UTF-8'?>"
            f"<mobile_device_command><general>{general}</general>"
            f"<mobile_devices><mobile_device><id>{xml_escape(str(device_id))}</id></mobile_device></mobile_devices>"
            "</mobile_device_command>"
        )
        ret_val, resp = self.make_request(
            consts.JAMF_CLASSIC_MOBILE_COMMAND_ENDPOINT,
            action_result,
            method="post",
            data=body.encode("utf-8"),
            headers={"Content-Type": consts.JAMF_XML_CONTENT_TYPE, "Accept": consts.JAMF_XML_CONTENT_TYPE},
        )
        mobile = consts.DEVICE_TYPE_MOBILE
        if phantom.is_fail(ret_val):
            fmt = {"action": "Enable Lost Mode", "device_type": mobile, "id": device_id}
            return self._write_failure(action_result, consts.JAMF_ERR_ENABLE_LOST_MODE_FAILED, **fmt), None, management_id
        # Live reply (2026-10-16): <mobile_device_command><uuid>..</uuid><command>EnableLostMode</command>
        # <mobile_devices><mobile_device><id>1</id><management_id>..</management_id>... The command's
        # own <uuid> comes before <mobile_devices>; THIS device must be listed as a <mobile_device>.
        head, sep, devices = resp.partition("<mobile_devices>") if isinstance(resp, str) else ("", "", "")
        uuid = re.search(r"<uuid>\s*([^<\s]+)\s*</uuid>", head)
        listed = re.search(rf"<mobile_device>\s*<id>\s*{re.escape(str(device_id))}\s*</id>", devices)
        if not ("<mobile_device_command" in head and sep and listed and uuid and re.fullmatch(consts.JAMF_UUID_PATTERN, uuid.group(1))):
            msg = consts.JAMF_ERR_ENABLE_LOST_MODE_BAD_RESPONSE.format(device_type=mobile, id=device_id)
            return action_result.set_status(phantom.APP_ERROR, msg), None, management_id
        return phantom.APP_SUCCESS, [uuid.group(1)], management_id

    def send_blank_push(self, action_result, device_id, device_type):
        """Send a blank push (wakes the device to check in with Jamf) via the dedicated
        /pro/v2/mdm/blank-push endpoint - NOT a commandType on /mdm/commands (see the
        endpoint const for why there's no Classic fallback). Resolves the managementId and
        POSTs it in ``clientManagementIds``. The 200 body's ``errorUuids`` lists only the
        IDs that ERRORED, so success = our managementId is absent from it. Returns
        (status, errored, management_id): errored is None on any failure, else a bool (True
        when Jamf reported this device's push errored). ``management_id`` is None for an
        invalid device_type or a failed resolve, but carries the resolved value on a
        post-resolution failure (POST error or bad body) so the caller can record which
        device was targeted (matches send_mdm_command)."""
        device_type = (device_type or consts.DEFAULT_DEVICE_TYPE).lower()
        if device_type not in consts.MDM_CLIENT_TYPE:
            return self._invalid_device_type(action_result, device_type), None, None

        ret_val, management_id = self._resolve_management_id(action_result, device_id, device_type)
        if phantom.is_fail(ret_val):
            return ret_val, None, None

        ret_val, resp = self.make_request(
            consts.JAMF_MDM_BLANK_PUSH_ENDPOINT,
            action_result,
            method="post",
            json={"clientManagementIds": [management_id]},
        )
        if phantom.is_fail(ret_val):
            return ret_val, None, management_id
        # The 200 body must be the BlankPushResponse object, whose `errorUuids` LIST is a
        # required field (Jamf Pro API v11.29.0). Success is inferred from absence of our id
        # in that list - which is only sound if the list is actually present. Validate the
        # exact shape we depend on (a dict carrying an errorUuids LIST) and fail loudly on
        # anything else: an empty 200, a non-JSON string, an HTML gateway page, OR a dict
        # that lacks errorUuids (an error envelope / future key rename) would otherwise let
        # `mid in []` collapse to "not errored" and report a false "push sent". This mirrors
        # the restart engine's `isinstance(resp, list)` guard - reject the unexpected
        # container shape rather than trust it.
        error_uuids = resp.get("errorUuids") if isinstance(resp, dict) else None
        if not isinstance(error_uuids, list):
            return (
                action_result.set_status(
                    phantom.APP_ERROR,
                    consts.JAMF_ERR_BLANK_PUSH_BAD_RESPONSE.format(device_type=device_type, id=device_id),
                ),
                None,
                management_id,
            )
        errored = management_id in error_uuids
        return phantom.APP_SUCCESS, errored, management_id

    def flush_command_queue(self, action_result, device_id, device_type, status=consts.FLUSH_STATUS_DEFAULT):
        """Flush a device's pending/failed MDM command queue.

        Classic API ONLY - the Jamf Pro API has no equivalent (confirmed via Jamf
        support), so this is the one deliberate exception to the connector's
        Pro-first rule. DELETEs /proclassic/commandflush/{computers|mobiledevices}/id/
        {id}/status/{status}; the Classic path uses the Jamf integer ID (NOT the
        managementId), so no managementId resolution is needed. ``status`` selects which
        commands to clear (Pending / Failed / Pending+Failed). Returns (status, ok); ``ok``
        carries no signal beyond ``status`` (None on failure, True on success) and the caller
        should branch on ``status`` - it exists only to keep a uniform (status, value) tuple
        shape across the client methods."""
        device_type = (device_type or consts.DEFAULT_DEVICE_TYPE).lower()
        id_type = consts.CLASSIC_DEVICE_PATH.get(device_type)
        if id_type is None:
            return self._invalid_device_type(action_result, device_type), None

        endpoint = consts.JAMF_COMMAND_FLUSH_ENDPOINT.format(id_type=id_type, id=device_id, status=status)
        ret_val, resp = self.make_request(endpoint, action_result, method="delete")
        if phantom.is_fail(ret_val):
            return ret_val, None
        # Classic commandflush returns 2xx on success with a small XML/JSON body (or empty),
        # so we deliberately do NOT require a dict (that would false-fail the XML success
        # body). But a Classic command endpoint can also return a 2xx that actually WRAPS an
        # error - an `<errors>` XML element, a JSON error-ish key, or an HTML error page from
        # an intervening proxy/gateway. Reuse the shared `_looks_like_command_error` detector
        # (same as update inventory #13) so a flush that didn't happen fails loudly instead of
        # being reported as accepted; a None/empty/benign XML/JSON body still succeeds.
        if self._looks_like_command_error(resp):
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_FLUSH_BAD_RESPONSE.format(device_type=device_type, id=device_id),
            ), None
        return phantom.APP_SUCCESS, True

    @staticmethod
    def _invalid_device_type(action_result, device_type):
        """Shared invalid-device_type failure for the command actions (computer/mobile only)."""
        return action_result.set_status(
            phantom.APP_ERROR,
            consts.JAMF_ERR_INVALID_DEVICE_TYPE.format(
                device_type=device_type,
                computer=consts.DEVICE_TYPE_COMPUTER,
                mobile=consts.DEVICE_TYPE_MOBILE,
            ),
        )

    # ----- paged list -----
    def get_paged(self, endpoint, action_result, limit=None, params=None, page_size=None):
        """Walk a paged Jamf Pro list endpoint ({"totalCount", "results": [...]}) and
        return the accumulated results. Stops at ``limit`` (if given), when a page comes
        back empty, when ``totalCount`` is reached, or at a safety page cap. Returns
        (status, records); records is None on failure. Lives here so paging is implemented
        once and every list-style action reuses it.

        Fails loudly on a 2xx whose body is not a readable result set - an enumeration that
        reports a partial or empty fleet as complete is worse than one that errors. But the
        wrong-wrapper check is applied only until the FIRST page proves the wrapper: after
        that an empty ``results`` is the normal terminator, even alongside a positive
        ``totalCount``, because the walk can legitimately end short of the advertised total
        (a fleet changing mid-walk, or a server-side subset). A shortfall is reported as
        ``summary``-friendly context via the returned note rather than discarding the
        records we did read.
        """
        page_size = page_size or consts.JAMF_INVENTORY_PAGE_SIZE
        page = 0
        collected = []
        advertised_total = None
        while True:
            query = dict(params or {})
            query.update({"page": page, "page-size": page_size})
            ret_val, resp = self.make_request(endpoint, action_result, params=query)
            if phantom.is_fail(ret_val):
                return ret_val, None
            # Once a page has yielded records the wrapper is proven, so stop treating an
            # empty page as a wrong-wrapper contradiction - it is the normal terminator.
            batch, readable = self.read_search_results(resp, wrapper_confirmed=bool(collected))
            if not readable:
                # 2xx with an unreadable body (empty / non-JSON / gateway page / renamed
                # wrapper). Treating it as "no more results" would report a partial or empty
                # fleet as a complete enumeration, so fail loudly instead (#112 review).
                return action_result.set_status(
                    phantom.APP_ERROR,
                    consts.JAMF_ERR_SEARCH_BAD_RESPONSE.format(endpoint=endpoint),
                ), None
            collected.extend(batch)
            total = (resp or {}).get("totalCount")
            if isinstance(total, int):
                advertised_total = total
            page += 1
            if limit is not None and len(collected) >= limit:
                return phantom.APP_SUCCESS, collected[:limit]
            if not batch:
                break
            if total is not None and len(collected) >= total:
                break
            if page > consts.JAMF_MAX_PAGES:  # safety valve against runaway loops
                break
        if limit is None and advertised_total is not None and len(collected) < advertised_total:
            # Not an error - Jamf's totalCount can legitimately exceed what it serves - but
            # an enumeration that quietly returns fewer records than advertised should say
            # so, so a playbook is not reasoning about a fleet it only partly saw.
            try:
                self._connector.debug_print(
                    consts.JAMF_WARN_PAGED_SHORTFALL.format(endpoint=endpoint, collected=len(collected), total=advertised_total)
                )
            except Exception:  # logging must never sink a successful enumeration
                pass
        return phantom.APP_SUCCESS, collected

    # ----- group membership (investigate read) -----
    def list_group_members(self, action_result, group_id=None, group_name=None, device_type=consts.DEFAULT_DEVICE_TYPE):
        """List the members of a group (list group members, #42) - the inverse of get group
        membership (#38: "what groups is this device in"). Reads the Classic group record
        (computergroups/mobiledevicegroups by id or name - the same read #9 add-to-static-group
        does) and returns its members + whether it's a smart group.

        Classic is the only uniform path: it returns ``is_smart`` + the member list
        (``computers[]`` / ``mobile_devices[]``, each with id + name) in one shape for BOTH
        smart and static groups. The Pro API is fragmented and incomplete here - the Pro
        computer static-group-membership endpoint does not exist (404, live), and Pro
        computer-smart-membership returns bare IDs with no names. Branches on ``device_type``
        for the computer vs mobile group endpoint/namespace; the group is addressed by
        ``group_id`` (preferred) or ``group_name``. Returns (status, {is_smart, group_id,
        group_name, members, dropped}); the dict is None on failure, members a (possibly empty)
        list of normalized member rows, dropped the count of malformed/id-less rows skipped.
        The endpoints + the is_smart/computers[]/mobile_devices[]
        shape are live-verified vs Jamf Classic API (v11.x); the static (is_smart
        =false) member shape is unverified live (no static group on the test instance), but
        Classic returns the same shape with is_smart=false."""
        device_type = (device_type or consts.DEFAULT_DEVICE_TYPE).lower()
        if device_type == consts.DEVICE_TYPE_COMPUTER:
            by_id = consts.JAMF_CLASSIC_COMPUTER_GROUP_BY_ID_ENDPOINT
            by_name = consts.JAMF_CLASSIC_COMPUTER_GROUP_BY_NAME_ENDPOINT
            wrapper, members_key, member = "computer_group", "computers", "computer"
        elif device_type == consts.DEVICE_TYPE_MOBILE:
            by_id = consts.JAMF_CLASSIC_MOBILE_GROUP_BY_ID_ENDPOINT
            by_name = consts.JAMF_CLASSIC_MOBILE_GROUP_BY_NAME_ENDPOINT
            wrapper, members_key, member = "mobile_device_group", "mobile_devices", "mobile_device"
        else:
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_INVALID_DEVICE_TYPE.format(
                    device_type=device_type,
                    computer=consts.DEVICE_TYPE_COMPUTER,
                    mobile=consts.DEVICE_TYPE_MOBILE,
                ),
            ), None

        # Prefer the id endpoint (unambiguous); fall back to name. Caller guarantees at least
        # one is set, but guard defensively so a bad call fails cleanly, not on a malformed URL.
        if group_id not in (None, ""):
            endpoint = by_id.format(id=group_id)
        elif group_name not in (None, ""):
            endpoint = by_name.format(name=url_quote(str(group_name), safe=""))
        else:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_GROUP), None

        ret_val, group = self.make_request(endpoint, action_result)
        if phantom.is_fail(ret_val):
            return ret_val, None
        # A real group is a JSON object under the wrapper; a bad id/name 404s above, but an
        # empty/non-JSON 2xx body (passed through as None/str) would otherwise read as a false
        # "0 members" - fail loudly as group-not-found instead (matches the sibling reads).
        grp = (group or {}).get(wrapper) if isinstance(group, dict) else None
        if not isinstance(grp, dict):
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_GROUP_NOT_FOUND.format(group=group_id or group_name)), None

        raw_members = grp.get(members_key)
        # Classic JSON serializes a single-element collection as a bare object, not a
        # 1-element array - wrap it so a one-member group isn't undercounted to 0. An
        # absent/empty members key is a genuine empty group. Any other shape (e.g. a bare
        # string) is unexpected on a membership read: fail loudly rather than silently 0.
        if isinstance(raw_members, dict):
            raw_members = [raw_members]
        elif raw_members is None:
            raw_members = []
        elif not isinstance(raw_members, list):
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_GROUP_MEMBERS_BAD_SHAPE.format(
                    group=group_id or group_name, members_key=members_key, shape=type(raw_members).__name__
                ),
            ), None

        # Normalize each member, passing the singular member tag so the WRAPPED Classic shape
        # ([{"computer": {"id": 1}}]) is unwrapped - the sibling _group_contains_member (#9)
        # reads the identical structure both ways, so we must too. A member that is non-dict,
        # or normalizes to no device_id (an empty/id-less/unrecognized row), is DROPPED and
        # counted - never emitted as a silent all-None row (which would pass the count check
        # yet corrupt the audit, worse than an undercount). The handler surfaces the count.
        members, dropped = [], 0
        for m in raw_members:
            norm = self._normalize_group_member(m, member) if isinstance(m, dict) else None
            if norm is None or norm["device_id"] is None:
                dropped += 1
                continue
            members.append(norm)
        if grp.get("id") is not None:
            resolved_group_id = str(grp.get("id"))
        elif group_id not in (None, ""):
            resolved_group_id = str(group_id)
        else:
            resolved_group_id = None
        return phantom.APP_SUCCESS, {
            "is_smart": self._truthy(grp.get("is_smart")),
            "group_id": resolved_group_id,
            "group_name": grp.get("name") or group_name,
            "members": members,
            "dropped": dropped,
        }

    @staticmethod
    def _normalize_group_member(raw, member=None):
        """Flatten one Classic group member into {device_id, device_name, serial_number}.

        Both computers[] and mobile_devices[] carry id/name/serial_number (computers also have
        mac_address, not surfaced here). id str-coerced for a stable string datapath.

        Classic JSON returns each member in one of two shapes - flat ({"id": 1, "name": ...})
        or wrapped under the singular member tag ({"computer": {"id": 1, ...}}). When ``member``
        is given we unwrap the latter (mirrors _group_contains_member, which reads the same
        structure for #9) so the wrapped shape doesn't normalize to an all-None row."""
        raw = raw or {}
        if member and isinstance(raw.get(member), dict):
            raw = raw[member]
        did = raw.get("id")
        return {
            "device_id": str(did) if did is not None else None,
            "device_name": raw.get("name"),
            "serial_number": raw.get("serial_number"),
        }

    # ----- static group membership (contain write) -----
    def add_to_static_group(self, action_result, device_id, group_id=None, group_name=None, device_type=consts.DEFAULT_DEVICE_TYPE):
        """Add one device to a STATIC group (add device to static group, #9).

        Uses the Classic API for both device types deliberately - see the endpoint block in
        jamf_consts for why (the Pro computer PUT is a destructive full-membership replace
        with no Pro way to read the existing members to union, so it can't safely 'add').
        Classic's <computer_additions>/<mobile_device_additions> body is *additive*: it adds
        the listed member without disturbing existing membership, and is idempotent if the
        device is already a member (Jamf returns success, no duplicate). The group is
        addressed by ``group_id`` when given, otherwise by ``group_name`` (the /name/{name}
        Classic variant). Branches on ``device_type`` because computers and mobile devices
        use separate group endpoints + ID namespaces.

        Membership change is VERIFIED, because a contain action must never report a false
        "added": the Classic additive PUT returns 201 even for a device id that doesn't
        exist or a SMART group (whose membership is computed, so the additions are ignored)
        - so a 2xx alone is NOT proof of containment. We therefore (1) read the group first
        and reject a smart group up front, then (2) PUT the addition, then (3) re-read and
        confirm the device id is actually in the member list before reporting success.
        Returns (status, data); data carries the resolved group id/name. The endpoints and
        the ``is_smart`` field are spec-verified vs Jamf Classic API v11.28.0; the
        ``<*_additions>`` PUT body shape (the spec documents only that the PUT exists and
        201s - no body schema), its additive/idempotent behavior, and the flat-list member
        shape are Classic-API convention / defensive, NOT in the published spec and NOT yet
        live-verified - the post-write re-read (step 3) is the real backstop. Smart-group
        detection keys on ``is_smart`` and is best-effort (fail-open if the field is
        absent), but the re-read still catches a no-op add to a smart group.
        """
        device_type = (device_type or consts.DEFAULT_DEVICE_TYPE).lower()
        if device_type == consts.DEVICE_TYPE_COMPUTER:
            by_id = consts.JAMF_CLASSIC_COMPUTER_GROUP_BY_ID_ENDPOINT
            by_name = consts.JAMF_CLASSIC_COMPUTER_GROUP_BY_NAME_ENDPOINT
            wrapper, additions, member = "computer_group", "computer_additions", "computer"
            members_key = "computers"
        elif device_type == consts.DEVICE_TYPE_MOBILE:
            by_id = consts.JAMF_CLASSIC_MOBILE_GROUP_BY_ID_ENDPOINT
            by_name = consts.JAMF_CLASSIC_MOBILE_GROUP_BY_NAME_ENDPOINT
            wrapper, additions, member = "mobile_device_group", "mobile_device_additions", "mobile_device"
            members_key = "mobile_devices"
        else:
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_INVALID_DEVICE_TYPE.format(
                    device_type=device_type,
                    computer=consts.DEVICE_TYPE_COMPUTER,
                    mobile=consts.DEVICE_TYPE_MOBILE,
                ),
            ), None

        # Prefer the id endpoint (unambiguous); fall back to name. Caller guarantees at
        # least one is set, but guard defensively so a bad call fails cleanly, not on a
        # malformed URL.
        if group_id not in (None, ""):
            endpoint = by_id.format(id=group_id)
        elif group_name not in (None, ""):
            endpoint = by_name.format(name=url_quote(str(group_name), safe=""))
        else:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_GROUP), None

        # (1) Read the group first (JSON - Classic serves both). Confirms it exists (a bad
        # id/name 404s here, before any write) and lets us reject a smart group, whose
        # membership is criteria-computed: the additive PUT would 201 but change nothing.
        ret_val, group = self.make_request(endpoint, action_result)
        if phantom.is_fail(ret_val):
            return ret_val, None
        grp = (group or {}).get(wrapper) if isinstance(group, dict) else None
        if not isinstance(grp, dict):
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_GROUP_NOT_FOUND.format(group=group_id or group_name)), None
        if self._truthy(grp.get("is_smart")):
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_SMART_GROUP.format(group=grp.get("name") or group_id or group_name),
            ), None
        resolved = {"group_id": str(grp.get("id")) if grp.get("id") is not None else group_id, "group_name": grp.get("name") or group_name}

        # (2) Additive PUT (XML body). A non-2xx (e.g. group became unwritable) fails loudly.
        put_body = self._build_group_addition_xml(wrapper, additions, member, device_id)
        ret_val, put_resp = self.make_request(
            endpoint,
            action_result,
            method="put",
            data=put_body,
            headers={"Content-Type": consts.JAMF_XML_CONTENT_TYPE, "Accept": consts.JAMF_XML_CONTENT_TYPE},
        )
        if phantom.is_fail(ret_val):
            return ret_val, None
        # The Classic API (/proclassic) family can 2xx a body that actually wraps an <errors>
        # element (a site/permission/validation issue). The re-read below would still catch
        # the resulting no-op, but reporting the real cause here beats a misleading "not a
        # member afterward" (mirrors the sibling Classic writes #13/#50). Best-effort.
        if self._looks_like_command_error(put_resp):
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_ADD_TO_GROUP_REJECTED.format(
                    device_id=device_id,
                    group=resolved["group_name"] or resolved["group_id"],
                    body=str(put_resp)[:500],
                ),
            ), None

        # (3) Re-read and confirm the device is now a member - the only proof the additive
        # PUT actually took (it 201s even for a nonexistent/wrong-namespace device id). On a
        # clustered Jamf Cloud the membership read can briefly lag the write, so re-check a
        # few times with a short backoff before giving up: a false ADD_NOT_CONFIRMED on a
        # device that IS quarantined could trigger a needless containment escalation. A
        # transport-failed re-read returns immediately (a real error, not lag).
        for attempt in range(consts.STATIC_GROUP_CONFIRM_ATTEMPTS):
            ret_val, group = self.make_request(endpoint, action_result)
            if phantom.is_fail(ret_val):
                return ret_val, None
            grp = (group or {}).get(wrapper) if isinstance(group, dict) else {}
            if self._group_contains_member(grp, members_key, member, device_id):
                return phantom.APP_SUCCESS, resolved
            if attempt + 1 < consts.STATIC_GROUP_CONFIRM_ATTEMPTS:
                time.sleep(consts.STATIC_GROUP_CONFIRM_BACKOFF_SECS)
        return action_result.set_status(
            phantom.APP_ERROR,
            consts.JAMF_ERR_ADD_NOT_CONFIRMED.format(device_id=device_id, group=resolved["group_name"] or resolved["group_id"]),
        ), None

    def remove_from_static_group(self, action_result, device_id, group_id=None, group_name=None, device_type=consts.DEFAULT_DEVICE_TYPE):
        """Remove one device from a STATIC group (remove from static group, #10) - the inverse
        of add_to_static_group (#9), sharing its flow with two changes: the PUT body is the
        Classic <*_deletions> element, and step 3 confirms the device is ABSENT afterward.

        Uses the Classic API for both device types (same rationale as #9 - the Pro computer PUT
        is a destructive full-membership replace with no Pro read to union against). Classic's
        <computer_deletions>/<mobile_device_deletions> body is *targeted*: it removes only the
        listed member, and is idempotent if the device isn't currently a member (Jamf returns
        success). The group is addressed by ``group_id`` when given, else ``group_name``.

        A removal must never report a false "removed": the deletive PUT returns 201 even for a
        device id that doesn't exist or a SMART group (computed membership - the deletion is
        ignored), so a 2xx alone is NOT proof. We therefore (1) read the group first and reject
        a smart group up front, then (2) PUT the deletion, then (3) re-read and confirm the
        device id is no longer in the member list before reporting success. The re-read retries
        with a short backoff (membership can lag the write on clustered Jamf Cloud). Returns
        (status, data); data carries the resolved group id/name. Endpoints + ``is_smart`` are
        spec-verified vs Jamf Classic API v11.28.0; the ``<*_deletions>`` PUT body shape and its
        idempotency are Classic-API convention / defensive (no published body schema) and not
        yet live-verified - the post-write re-read (step 3) is the real backstop.
        """
        device_type = (device_type or consts.DEFAULT_DEVICE_TYPE).lower()
        if device_type == consts.DEVICE_TYPE_COMPUTER:
            by_id = consts.JAMF_CLASSIC_COMPUTER_GROUP_BY_ID_ENDPOINT
            by_name = consts.JAMF_CLASSIC_COMPUTER_GROUP_BY_NAME_ENDPOINT
            wrapper, deletions, member = "computer_group", "computer_deletions", "computer"
            members_key = "computers"
        elif device_type == consts.DEVICE_TYPE_MOBILE:
            by_id = consts.JAMF_CLASSIC_MOBILE_GROUP_BY_ID_ENDPOINT
            by_name = consts.JAMF_CLASSIC_MOBILE_GROUP_BY_NAME_ENDPOINT
            wrapper, deletions, member = "mobile_device_group", "mobile_device_deletions", "mobile_device"
            members_key = "mobile_devices"
        else:
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_INVALID_DEVICE_TYPE.format(
                    device_type=device_type,
                    computer=consts.DEVICE_TYPE_COMPUTER,
                    mobile=consts.DEVICE_TYPE_MOBILE,
                ),
            ), None

        # Prefer the id endpoint (unambiguous); fall back to name. Caller guarantees at least
        # one is set, but guard defensively so a bad call fails cleanly, not on a malformed URL.
        if group_id not in (None, ""):
            endpoint = by_id.format(id=group_id)
        elif group_name not in (None, ""):
            endpoint = by_name.format(name=url_quote(str(group_name), safe=""))
        else:
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_NO_GROUP), None

        # (1) Read the group first: confirms it exists (a bad id/name 404s here, before any
        # write) and lets us reject a smart group, whose membership is criteria-computed (the
        # deletive PUT would 201 but change nothing).
        ret_val, group = self.make_request(endpoint, action_result)
        if phantom.is_fail(ret_val):
            return ret_val, None
        grp = (group or {}).get(wrapper) if isinstance(group, dict) else None
        if not isinstance(grp, dict):
            return action_result.set_status(phantom.APP_ERROR, consts.JAMF_ERR_GROUP_NOT_FOUND.format(group=group_id or group_name)), None
        if self._truthy(grp.get("is_smart")):
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_SMART_GROUP.format(group=grp.get("name") or group_id or group_name),
            ), None
        resolved = {"group_id": str(grp.get("id")) if grp.get("id") is not None else group_id, "group_name": grp.get("name") or group_name}

        # (2) Deletive PUT (XML body). A non-2xx (e.g. group became unwritable) fails loudly.
        put_body = self._build_group_deletion_xml(wrapper, deletions, member, device_id)
        ret_val, put_resp = self.make_request(
            endpoint,
            action_result,
            method="put",
            data=put_body,
            headers={"Content-Type": consts.JAMF_XML_CONTENT_TYPE, "Accept": consts.JAMF_XML_CONTENT_TYPE},
        )
        if phantom.is_fail(ret_val):
            return ret_val, None
        # The Classic API (/proclassic) family can 2xx a body that actually wraps an <errors>
        # element (a site/permission/validation issue). The re-read below would still catch the
        # resulting no-op, but reporting the real cause here beats a misleading "still a member
        # afterward" (mirrors #9 / the sibling Classic writes #13/#50). Best-effort.
        if self._looks_like_command_error(put_resp):
            return action_result.set_status(
                phantom.APP_ERROR,
                consts.JAMF_ERR_REMOVE_FROM_GROUP_REJECTED.format(
                    device_id=device_id,
                    group=resolved["group_name"] or resolved["group_id"],
                    body=str(put_resp)[:500],
                ),
            ), None

        # (3) Re-read and confirm the device is NO LONGER a member - the only proof the
        # deletive PUT took (it 201s even for a nonexistent/wrong-namespace device id, and a
        # removal that targeted a device already absent is a clean no-op success). Retry a few
        # times with a short backoff for clustered-read lag; a transport-failed re-read returns
        # immediately (a real error, not lag).
        # Conclude "removed" ONLY from a POSITIVELY-READ group body. This is the inverse of
        # add and the subtlety that bites: add confirms PRESENCE, so an empty/non-JSON/
        # wrapper-less re-read (which make_request passes through as SUCCESS) makes
        # _group_contains_member return False and add safely fails closed (ADD_NOT_CONFIRMED).
        # Remove confirms ABSENCE by NEGATING the same predicate - so an unreadable re-read
        # would read as "device gone" and report a FALSE "removed" (fail-open). Guard it: only
        # trust an "absent" verdict when the re-read is a well-formed group dict whose member
        # collection we can interpret. Classic may collapse a single-member collection to a
        # bare object ({members_key: {member: {...}}}) - the COMMON end-state of a small
        # quarantine group after a removal - so wrap it to a 1-list (mirrors #42
        # list_group_members) rather than refusing it, else a successful removal would read as
        # NOT_CONFIRMED. None/list/single-dict are all interpretable; anything else (a truthy
        # non-list/non-dict shape, or an unreadable body) is treated as read-lag: retry, then
        # REMOVE_NOT_CONFIRMED. Never report removed without proof.
        for attempt in range(consts.STATIC_GROUP_CONFIRM_ATTEMPTS):
            ret_val, group = self.make_request(endpoint, action_result)
            if phantom.is_fail(ret_val):
                return ret_val, None
            grp = (group or {}).get(wrapper) if isinstance(group, dict) else None
            if isinstance(grp, dict):
                members = grp.get(members_key)
                if isinstance(members, dict):  # single-member collapse -> wrap, like #42
                    grp = dict(grp)
                    grp[members_key] = [members]
                    members = grp[members_key]
                if (members is None or isinstance(members, list)) and not self._group_contains_member(grp, members_key, member, device_id):
                    return phantom.APP_SUCCESS, resolved
            if attempt + 1 < consts.STATIC_GROUP_CONFIRM_ATTEMPTS:
                time.sleep(consts.STATIC_GROUP_CONFIRM_BACKOFF_SECS)
        return action_result.set_status(
            phantom.APP_ERROR,
            consts.JAMF_ERR_REMOVE_NOT_CONFIRMED.format(device_id=device_id, group=resolved["group_name"] or resolved["group_id"]),
        ), None

    @staticmethod
    def _build_group_addition_xml(wrapper, additions, member, device_id):
        """Build the Classic-API additive membership XML, e.g. for a computer:
        <computer_group><computer_additions><computer><id>42</id></computer>
        </computer_additions></computer_group>. xml_escape keeps a device id with an
        XML metacharacter (defensive - Jamf ids are numeric) from breaking the body."""
        did = xml_escape(str(device_id))
        return f"<{wrapper}><{additions}><{member}><id>{did}</id></{member}></{additions}></{wrapper}>"

    @staticmethod
    def _build_group_deletion_xml(wrapper, deletions, member, device_id):
        """Build the Classic-API deletive membership XML, e.g. for a computer:
        <computer_group><computer_deletions><computer><id>42</id></computer>
        </computer_deletions></computer_group>. The inverse of _build_group_addition_xml
        (kept separate, not folded into a shared builder, to leave #9's merged helper
        untouched). xml_escape keeps a device id with an XML metacharacter (defensive -
        Jamf ids are numeric) from breaking the body."""
        did = xml_escape(str(device_id))
        return f"<{wrapper}><{deletions}><{member}><id>{did}</id></{member}></{deletions}></{wrapper}>"

    @staticmethod
    def _group_contains_member(group, members_key, member, device_id):
        """True if ``device_id`` is in the Classic group's member list. The members live
        under ``members_key`` ('computers'/'mobile_devices'); the Classic JSON shape can be
        either a flat list of member dicts ([{"id": 1, ...}]) or each wrapped under the
        member tag ([{"computer": {"id": 1}}]) - handle both. Ids compared as strings so a
        numeric JSON id matches the string device_id."""
        if not isinstance(group, dict):
            return False
        target = str(device_id)
        for entry in group.get(members_key) or []:
            if not isinstance(entry, dict):
                continue
            inner = entry.get(member) if isinstance(entry.get(member), dict) else entry
            if str(inner.get("id")) == target:
                return True
        return False

    @staticmethod
    def _truthy(value):
        """Coerce a Classic API boolean (real bool, or the string 'true'/'false') to bool."""
        if isinstance(value, str):
            return value.strip().lower() == "true"
        return bool(value)

    # ----- state helpers (reuse mode) -----
    def _state(self):
        """The state dict to read and write the token in: the connector's own ``_state`` (loaded
        in initialize() and saved again by finalize()) when it has one, so the token written
        here is the one finalize() persists. A copy from load_state() would be overwritten by
        finalize()'s save of the older dict. Falls back to load_state() for a bare connector."""
        state = getattr(self._connector, "_state", None)
        if isinstance(state, dict):
            return state
        return self._connector.load_state() or {}

    def _load_token_from_state(self):
        state = self._state()
        # A token cached for another region/tenant (asset reconfigured), or by a pre-gateway
        # build (no context recorded), is useless here - ignore it and fetch fresh.
        if state.get(consts.STATE_TOKEN_CONTEXT) != self._token_context:
            return None
        try:
            expiry = float(state.get(consts.STATE_TOKEN_EXPIRY) or 0)
        except (TypeError, ValueError):
            return None  # a corrupt expiry can't be trusted - fetch fresh rather than crash
        if not math.isfinite(expiry):
            return None
        self._token_expiry = expiry
        return self._decrypt_token(state.get(consts.STATE_TOKEN), state.get(consts.STATE_TOKEN_ENCRYPTED, False))

    def _save_token_to_state(self):
        state = self._state()
        token_value, encrypted = self._encrypt_token(self._token)
        state[consts.STATE_TOKEN] = token_value
        state[consts.STATE_TOKEN_ENCRYPTED] = encrypted
        state[consts.STATE_TOKEN_EXPIRY] = self._token_expiry
        state[consts.STATE_TOKEN_CONTEXT] = self._token_context
        self._connector.save_state(state)

    def _encrypt_token(self, token):
        """Encrypt the bearer token for at-rest storage in the state file. Returns
        (value, encrypted_flag). Uses SOAR's encryption_helper with the asset id as salt.
        If the helper is unavailable or errors, falls back to storing the token as-is
        (flag False) - never let an encryption problem break token caching / auth."""
        if not token:
            return token, False
        if encryption_helper is None:
            self._connector.debug_print("token cached without at-rest encryption (encryption_helper unavailable)")
            return token, False
        try:
            return encryption_helper.encrypt(token, self._connector.get_asset_id()), True
        except Exception as e:
            self._connector.debug_print(f"token cached without at-rest encryption (encrypt failed: {type(e).__name__})")
            return token, False

    def _decrypt_token(self, value, encrypted):
        """Inverse of _encrypt_token. A plaintext/legacy value (encrypted=False) is returned
        as-is; an encrypted value is decrypted with the asset id. If decryption fails (helper
        gone, asset/salt changed, corrupt value) return None so get_token fetches a fresh
        token rather than using a bad one - a safe degradation, not a break."""
        if not value or not encrypted:
            return value
        if encryption_helper is None:
            return None
        try:
            return encryption_helper.decrypt(value, self._connector.get_asset_id())
        except Exception as e:
            self._connector.debug_print(f"cached token could not be decrypted ({type(e).__name__}); fetching a fresh one")
            return None

    @staticmethod
    def _safe_body(resp):
        try:
            return str(resp.json())[:500]
        except ValueError:
            return (resp.text or "")[:500]
