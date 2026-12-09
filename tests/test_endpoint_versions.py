# Copyright (c) 2026 Jamf Software, LLC

"""Drift guards for the computer-inventory API version (#112).

The Jamf Pro API publishes the computer-inventory paths at **v4 only** — v1/v2/v3 are
absent from the spec entirely (verified 2026-07-30 against the live spec via the
jamf-developer MCP: ``GET /v1/computers-inventory-detail/{id}`` returns "Method GET not
found for path", and a ``search-endpoints`` sweep for ``computers-inventory`` returns 15
paths, every one of them v4).

v4 is **live-verified on Jamf Pro 11.30.1** (2026-07-31): 13 of the 14 directly-affected
actions ran green through SOAR against a real tenant, including the RSQL search filters and
the MDM management-id resolution path.

MINIMUM-VERSION CAVEAT, recorded here so nobody rediscovers it the hard way: v4 does **not**
exist on older Jamf Pro. It 404s (Jamf's own error envelope, with an empty ``errors`` list)
on two older instances, where v1 still serves fine (Jamf does not document which release
introduced v4, so no exact floor is claimed) — and 11.30.1 answers on
v1/v2/v3/v4 alike, so Jamf keeps old versions serving long after dropping them from the
docs. v4 is a deliberate choice on the basis that Jamf Cloud auto-upgrades customers. If
these constants ever need to move *back*, that is a compatibility decision, not a cleanup —
which is why the assertions below pin the version explicitly.

Useful diagnostic tell when triaging a 404 on these paths: an **empty** ``errors: []`` means
the *path* does not exist (wrong version / too-old instance), whereas a **populated**
``errors: [{"code": ...}]`` means the path exists and the *resource* does not (e.g.
``INVALID_ID`` — no such device, or no FileVault record for it).

These endpoints are load-bearing: 21 of the connector's 32 actions reach them, either
directly (the device lookups, the section reads, the FileVault read, and the EA-update
PATCH) or indirectly — every MDM-command action resolves a ``managementId`` through
``get_device()`` before it can send anything, which lands here whenever the target is a
computer.

A regression to an older version would NOT be caught by the per-action suites: those mock
``make_request`` and assert whatever endpoint the constant happens to hold, so a bad edit
to ``jamf_consts.py`` would keep them green while breaking every affected action against a
real tenant. Hence these guards.

No Jamf API is contacted here — this is a static check of the shipped source.
"""

import json
import pathlib
import re

import jamf_consts as consts


ROOT = pathlib.Path(__file__).resolve().parent.parent

# Files that ship inside the .tgz (scripts/build_dev_tgz.sh's allowlist), i.e. the ones
# whose contents actually reach a customer's SOAR instance.
SHIPPED = ["jamf_consts.py", "jamf_client.py", "jamf_connector.py", "jamf.json"]

# Customer-facing docs are scanned too: a stale version in the privilege/troubleshooting
# guidance sends an operator to a path that 404s, which is the same failure as stale code.
DOCS = ["docs/configuring-jamf-api-access.md", "docs/troubleshooting.md", "README.md"]

# The ComputerSectionV4 enum, transcribed from the verified v4 spec. Sections we ask for
# must be members, or Jamf rejects the query.
COMPUTER_SECTION_V4 = {
    "GENERAL",
    "DISK_ENCRYPTION",
    "PURCHASING",
    "APPLICATIONS",
    "STORAGE",
    "USER_AND_LOCATION",
    "CONFIGURATION_PROFILES",
    "PRINTERS",
    "SERVICES",
    "HARDWARE",
    "LOCAL_USER_ACCOUNTS",
    "CERTIFICATES",
    "ATTACHMENTS",
    "PACKAGE_RECEIPTS",
    "SECURITY",
    "OPERATING_SYSTEM",
    "LICENSED_SOFTWARE",
    "IBEACONS",
    "SOFTWARE_UPDATES",
    "EXTENSION_ATTRIBUTES",
    "CONTENT_CACHING",
    "GROUP_MEMBERSHIPS",
}


def test_computer_inventory_constants_are_v4():
    """The three endpoints #112 moved. Pinned literally so a silent revert fails here."""
    assert consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT == "/pro/v4/computers-inventory"
    assert consts.JAMF_COMPUTER_INVENTORY_DETAIL_ENDPOINT == "/pro/v4/computers-inventory-detail/{id}"
    assert consts.JAMF_FILEVAULT_ENDPOINT == "/pro/v4/computers-inventory/{id}/filevault"


def test_every_endpoint_uses_a_gateway_prefix():
    """Gateway migration: every endpoint constant must route through the Platform API Gateway.

    The Jamf Pro API lives under /pro and the Classic API under /proclassic; restart and shut
    down use two Platform APIs (/devices, /device-actions), adopted while the gateway didn't
    serve /pro/v2/mdm/commands. A constant left on a Jamf Pro host path (/api/..., /JSSResource/...)
    gets the gateway's 403 BAD_PERMISSIONS - the same answer as a missing capability - so it
    would look like a permissions problem rather than the routing bug it is.
    """
    endpoints = {name: value for name, value in vars(consts).items() if name.endswith("_ENDPOINT") and isinstance(value, str)}
    endpoints.pop("JAMF_TOKEN_ENDPOINT")
    assert consts.JAMF_TOKEN_ENDPOINT == "/auth/token"
    assert len(endpoints) == 25, f"expected 25 Jamf endpoint constants, found {len(endpoints)} - update this guard deliberately"
    platform = {name: endpoints.pop(name) for name in PLATFORM_ENDPOINTS}
    off_platform = {name: value for name, value in platform.items() if not re.match(r"^/(devices|device-actions)/v\d+/", value)}
    assert not off_platform, f"Platform API endpoints must be under /devices/v<n>/ or /device-actions/v<n>/: {off_platform}"
    # Pro paths carry a version segment; Classic paths have none. A Classic path under /pro (or
    # vice versa) is as unroutable as one left on /api.
    off_gateway = {name: value for name, value in endpoints.items() if not re.match(r"^(/pro/v\d+/|/proclassic/)", value)}
    assert not off_gateway, f"endpoints not routed via /pro/v<n>/ or /proclassic/: {off_gateway}"
    assert CLASSIC_ENDPOINTS <= set(endpoints), "a Classic endpoint constant was renamed - update CLASSIC_ENDPOINTS"
    wrong_family = {name: value for name, value in endpoints.items() if (name in CLASSIC_ENDPOINTS) != value.startswith("/proclassic/")}
    assert not wrong_family, f"Classic endpoints must be under /proclassic, and only they may be: {wrong_family}"


# Platform API endpoints (not Jamf Pro): the only constants allowed outside /pro and /proclassic.
PLATFORM_ENDPOINTS = {"JAMF_PLATFORM_DEVICES_ENDPOINT", "JAMF_DEVICE_ACTION_ENDPOINT"}

# Every Classic (JSSResource-family) endpoint constant. Two don't carry CLASSIC in their name, so
# the set is listed explicitly rather than inferred.
CLASSIC_ENDPOINTS = {
    "JAMF_CLASSIC_MOBILE_COMMAND_ENDPOINT",
    "JAMF_MOBILE_UPDATE_INVENTORY_ENDPOINT",
    "JAMF_CLASSIC_MOBILE_DEVICE_ENDPOINT",
    "JAMF_COMMAND_FLUSH_ENDPOINT",
    "JAMF_CLASSIC_COMPUTER_GROUP_BY_ID_ENDPOINT",
    "JAMF_CLASSIC_COMPUTER_GROUP_BY_NAME_ENDPOINT",
    "JAMF_CLASSIC_MOBILE_GROUP_BY_ID_ENDPOINT",
    "JAMF_CLASSIC_MOBILE_GROUP_BY_NAME_ENDPOINT",
}


def test_no_superseded_computer_inventory_version_anywhere_in_shipped_files():
    """Catches a NEW call site (or a doc/verbose reference) added on an old version.

    Scans prose as well as code on purpose: the manifest ``verbose`` text tells operators
    which endpoint to hit by hand — lock device's PIN-recovery note pointed at v2 until
    #112 — and a stale instruction sends someone to a path that no longer exists.
    """
    # Two patterns, both needed:
    #  - path form, as an EXCLUSION so a forward typo (v5) or a fat-finger (v0) is caught
    #    too, not just the three superseded versions;
    #  - prose form ("Pro v1 computers-inventory"), which the path pattern misses - a real
    #    gap: _search_devices' docstring said exactly that after the migration.
    stale_path = re.compile(r"/(?:api|pro)/v(?!4/)\d+/computers-inventory")
    # Prose form. The first version required the literal "computers-inventory" and so missed
    # "Pro v1 inventory" in two manifest verbose strings. The fix must stay anchored to
    # COMPUTER inventory, though: an unanchored "v<n> ... inventory" also matches legitimate
    # mobile prose like "Pro v2 mobile device inventory" and would fail CI wrongly (both
    # found in the #114 review, rounds 1 and 2).
    stale_prose = re.compile(
        r"\bv(?!4\b)\d+ computers-inventory"
        r"|\bv(?!4\b)\d+\s+(?:comput\w*\s+)?inventory\b",
        re.IGNORECASE,
    )
    offenders = []
    for name in SHIPPED + DOCS:
        for lineno, line in enumerate((ROOT / name).read_text().splitlines(), 1):
            if stale_path.search(line) or stale_prose.search(line):
                offenders.append(f"{name}:{lineno}: {line.strip()[:120]}")
    assert not offenders, (
        "computer-inventory references must be v4 (#112); Jamf publishes only v4 for these "
        "paths, and a stale reference sends code or an operator somewhere that 404s:\n  " + "\n  ".join(offenders)
    )


def test_requested_sections_are_valid_v4_sections():
    """Every ``section`` value we send must exist in the v4 ComputerSectionV4 enum.

    Guards the camelCase/typo class of bug — an unrecognized section is rejected by Jamf,
    so the whole lookup fails rather than one field going missing.

    The section values are read out of the SOURCE, not re-typed here. An earlier version of
    this test hardcoded its own copy of the comma-joined literal, which meant it validated
    itself: a typo at either real call site stayed green.
    """
    requested = set(consts.COMPUTER_INVENTORY_SECTIONS)
    requested.add(consts.CONFIGURATION_PROFILES_SECTION)
    requested.add(consts.LOCAL_USER_ACCOUNTS_SECTION)

    # Every literal `"section": "..."` string actually sent by the shipped code. Mobile
    # sections come from a different enum (MobileSectionV2), so only computer-endpoint
    # call sites are collected.
    section_literal = re.compile(r'"section"\s*:\s*"([A-Za-z_,]+)"')
    found_literals = False
    for name in ("jamf_client.py", "jamf_connector.py"):
        text = (ROOT / name).read_text()
        for lineno, line in enumerate(text.splitlines(), 1):
            m = section_literal.search(line)
            if not m:
                continue
            # Skip the mobile-devices call sites - different enum.
            window = "\n".join(text.splitlines()[max(0, lineno - 6) : lineno + 2])
            if "MOBILE" in window.upper() and "COMPUTER" not in window.upper():
                continue
            found_literals = True
            requested.update(p.strip() for p in m.group(1).split(","))

    assert found_literals, "found no inline section literals - did the call sites change shape?"

    unknown = requested - COMPUTER_SECTION_V4
    assert not unknown, f"not valid v4 computer inventory sections: {sorted(unknown)}"


def test_filevault_endpoint_is_not_the_read_computers_inventory_path():
    """#37's privilege isolation, re-pinned after the version move.

    The FileVault read needs the elevated *View Disk Encryption Recovery Key* privilege and
    must stay on its own ``/filevault`` sub-path — it must never be reachable by widening a
    plain inventory read.
    """
    assert consts.JAMF_FILEVAULT_ENDPOINT.endswith("/filevault")
    assert consts.JAMF_FILEVAULT_ENDPOINT != consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT


def test_manifest_and_consts_agree_on_inventory_version():
    """The manifest's operator-facing prose must not contradict the code's real version."""
    manifest_text = (ROOT / "jamf.json").read_text()
    versions_in_prose = set(re.findall(r"/(?:api|pro)/(v\d+)/computers-inventory", manifest_text))
    # Nothing in the manifest should name a version other than the one we actually call.
    code_version = re.match(r"/pro/(v\d+)/", consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT).group(1)
    assert versions_in_prose <= {code_version}, f"manifest prose references {sorted(versions_in_prose)} but the connector calls {code_version}"


def test_all_affected_actions_still_declared_in_manifest():
    """Sanity net: the 21 actions that reach these endpoints must all still exist.

    If one is renamed or dropped while this migration is in flight, the live-test checklist
    silently loses coverage of a path that only a real tenant can validate.
    """
    manifest = json.loads((ROOT / "jamf.json").read_text())
    declared = {a["action"] for a in manifest["actions"]}

    direct = {
        "get device",
        "get device by name",
        "get device by serial",
        "get device by username",
        "get device by mac address",
        "list devices",
        "get extension attributes",
        "get configuration profiles",
        "get group membership",
        "get installed applications",
        "get local user accounts",
        "get filevault recovery key",
        "get compliance status",
        "update extension attribute",
    }
    # Reach the same endpoint transitively, via _resolve_management_id -> get_device, on
    # their COMPUTER path.
    via_management_id = {
        "restart device",
        "shut down device",
        "send blank push",
        "lock device",
        "wipe device",
        "send custom mdm command",
        "set recovery lock",
    }

    missing = (direct | via_management_id) - declared
    assert not missing, f"affected actions missing from the manifest: {sorted(missing)}"
    assert len(direct | via_management_id) == 21


# Actions whose privilege is NOT the obvious `Read Computers` / `Read Mobile Devices`, mapped
# to the privilege their manifest `verbose` must name. SOAR renders `verbose` in the action UI,
# and Jamf's 403 body is a bare "Forbidden" that names no privilege — so if the verbose is
# silent or wrong, an operator has nothing to work from. All three of these were wrong or
# missing until the #114 review: blank push said Send (it needs View), and compliance-status
# and the EA write named no privilege at all.
# Jamf Account integration capabilities (gateway spec x-required-privileges) that a customer
# can't infer from the action's name or from the bare 403 BAD_PERMISSIONS.
NON_OBVIOUS_PRIVILEGES = {
    "send blank push": "device-actions:execute",
    "get compliance status": "device-compliance-information:read",
    "update extension attribute": "users:update",
    "get filevault recovery key": "disk-encryption-recovery-key:read",
    "flush mdm commands": "device-actions:delete",
    "redeploy management framework": "computer-check-in:read",
    "enable lost mode": "devices:create",
    "wipe device": "destructive-device-actions:execute",
    "update inventory": "destructive-device-actions:execute",
}


def test_manifest_verbose_names_the_non_obvious_privileges():
    actions = {a["action"]: a for a in json.loads((ROOT / "jamf.json").read_text())["actions"]}
    missing = []
    for action, privilege in NON_OBVIOUS_PRIVILEGES.items():
        verbose = actions[action].get("verbose", "")
        if privilege not in verbose:
            missing.append(f"{action!r} verbose does not name {privilege!r}")
    assert not missing, (
        "these privileges are not discoverable from Jamf's 403 (a bare 'Forbidden'), so the "
        "action's verbose must name them:\n  " + "\n  ".join(missing)
    )


def test_wipe_device_verbose_does_not_revive_the_send_erase_device_hedge():
    """The verbose must name the one capability that gates the erase, without hedging. (It once
    said a second privilege "may also be required" while the docs said the opposite -
    contradicting guidance is worse than either.) Through the gateway, the erase endpoints
    need destructive-device-actions:execute."""
    actions = {a["action"]: a for a in json.loads((ROOT / "jamf.json").read_text())["actions"]}
    verbose = actions["wipe device"]["verbose"]
    assert "destructive-device-actions:execute" in verbose
    assert "may also be required" not in verbose


def test_stale_prose_pattern_does_not_flag_legitimate_mobile_prose():
    """The prose pattern must stay anchored to COMPUTER inventory.

    An unanchored "v<n> ... inventory" also matches correct mobile wording (the mobile
    endpoints really are v2), which would fail CI on a legitimate edit. Pinned here because
    the pattern is easy to loosen while chasing a miss — which is how it happened once.
    """
    stale_prose = re.compile(
        r"\bv(?!4\b)\d+ computers-inventory"
        r"|\bv(?!4\b)\d+\s+(?:comput\w*\s+)?inventory\b",
        re.IGNORECASE,
    )
    must_flag = ["Pro v1 inventory", "Pro v1 computers-inventory", "v3 computer inventory"]
    must_not_flag = [
        "Pro v2 mobile device inventory",  # mobile IS v2 - correct prose
        "Pro v2 mobile-devices/detail",
        "Pro v4 inventory",
        "Pro v4 computers-inventory",
    ]
    for text in must_flag:
        assert stale_prose.search(text), f"should have flagged {text!r}"
    for text in must_not_flag:
        assert not stale_prose.search(text), f"false positive on {text!r}"
