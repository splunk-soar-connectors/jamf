# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for JamfClient.get_paged — the shared pagination helper.

Written for the #114 review, which found the real ``get_paged`` was never executed by the
suite: ``test_list_devices.py`` replaces it wholesale with a fake, so its unreadable-body
guard could be deleted with all tests still green. These drive the REAL function, stubbing
only ``make_request`` (the HTTP seam).

The guard matters because ``list devices`` is an enumeration action: a 2xx whose body we
can't read must not be reported as a complete-but-empty fleet, and a page that stops early
must not silently truncate the result set.
"""

import phantom.app as phantom
from phantom.action_result import ActionResult
from phantom.base_connector import BaseConnector

import jamf_consts as consts
from jamf_client import JamfClient


ENDPOINT = consts.JAMF_COMPUTERS_INVENTORY_ENDPOINT


def _client():
    return JamfClient(
        connector=BaseConnector(),
        config={
            consts.JAMF_CONFIG_REGION: "eu",
            consts.JAMF_CONFIG_TENANT_ID: "e77c1408-10c8-4007-b177-abc9157fbcaa",
            consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
            consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
        },
    )


def _pages(*bodies):
    """make_request stub serving `bodies` in order, recording the params sent.

    Pages beyond `bodies` echo the LAST body's totalCount with an empty results list —
    which is what a real endpoint does. An earlier version of this stub defaulted to
    ``{"totalCount": 0}``, silently resetting the advertised total; no Jamf endpoint
    behaves that way, and it is exactly why the partial-enumeration regression below
    slipped past this file (#114 review, round 2).
    """
    calls = []
    trailing_total = next(
        (b.get("totalCount") for b in reversed(bodies) if isinstance(b, dict) and isinstance(b.get("totalCount"), int)),
        0,
    )

    def fake(endpoint, action_result, method="get", **kwargs):
        calls.append(kwargs.get("params") or {})
        idx = len(calls) - 1
        body = bodies[idx] if idx < len(bodies) else {"results": [], "totalCount": trailing_total}
        return phantom.APP_SUCCESS, body

    fake.calls = calls
    return fake


def _rec(i):
    return {"id": str(i), "general": {"name": f"host-{i}"}}


# ---- the guard the review found untested ----


def test_unreadable_body_fails_rather_than_reporting_an_empty_fleet():
    for label, body in [
        ("empty body", None),
        ("non-JSON string", "<html>502 Bad Gateway</html>"),
        ("neither known key", {"unexpected": True}),
        ("non-list results", {"results": "nope"}),
        ("renamed wrapper", {"totalCount": 5, "computers": [_rec(1)]}),
    ]:
        client = _client()
        client.make_request = _pages(body)
        ar = ActionResult()
        ret_val, records = client.get_paged(ENDPOINT, ar)

        assert phantom.is_fail(ret_val), f"{label}: must not pass as a complete enumeration"
        assert records is None, label
        assert ENDPOINT in (ar.get_message() or ""), label


def test_unreadable_body_on_a_LATER_page_still_fails():
    """The dangerous variant: page 1 succeeds, page 2 is unreadable. Returning page 1 alone
    would report a TRUNCATED fleet as complete — worse than an empty one, because the count
    looks plausible."""
    client = _client()
    client.make_request = _pages({"results": [_rec(1)], "totalCount": 2}, None)
    ar = ActionResult()
    ret_val, records = client.get_paged(ENDPOINT, ar)

    assert phantom.is_fail(ret_val)
    assert records is None


# ---- normal paging behaviour (also previously unexercised) ----


def test_walks_pages_until_total_count_is_reached():
    client = _client()
    client.make_request = _pages(
        {"results": [_rec(1), _rec(2)], "totalCount": 3},
        {"results": [_rec(3)], "totalCount": 3},
    )
    ret_val, records = client.get_paged(ENDPOINT, ActionResult(), page_size=2)

    assert ret_val == phantom.APP_SUCCESS
    assert [r["id"] for r in records] == ["1", "2", "3"]
    assert [c.get("page") for c in client.make_request.calls] == [0, 1]


def test_empty_first_page_is_a_clean_empty_result():
    """A genuinely empty fleet, readably reported, is a success with zero records."""
    client = _client()
    client.make_request = _pages({"results": [], "totalCount": 0})
    ret_val, records = client.get_paged(ENDPOINT, ActionResult())

    assert ret_val == phantom.APP_SUCCESS
    assert records == []


def test_total_count_zero_without_results_key_is_readable_and_empty():
    client = _client()
    client.make_request = _pages({"totalCount": 0})
    ret_val, records = client.get_paged(ENDPOINT, ActionResult())

    assert ret_val == phantom.APP_SUCCESS
    assert records == []


def test_limit_stops_the_walk_and_truncates():
    client = _client()
    client.make_request = _pages(
        {"results": [_rec(1), _rec(2)], "totalCount": 10},
        {"results": [_rec(3), _rec(4)], "totalCount": 10},
    )
    ret_val, records = client.get_paged(ENDPOINT, ActionResult(), limit=3, page_size=2)

    assert ret_val == phantom.APP_SUCCESS
    assert len(records) == 3, "limit must cap the accumulated records"


def test_transport_failure_propagates():
    client = _client()

    def fail(endpoint, action_result, method="get", **kwargs):
        return action_result.set_status(phantom.APP_ERROR, "HTTP 403 - Forbidden"), None

    client.make_request = fail
    ar = ActionResult()
    ret_val, records = client.get_paged(ENDPOINT, ar)

    assert phantom.is_fail(ret_val)
    assert records is None
    assert "403" in ar.get_message()


# ---- #114 review round 2: a partial enumeration must not be discarded ----
#
# Sharing read_search_results applied its wrong-wrapper check ("positive totalCount, zero
# records") to EVERY page. That inference is sound on the first request but wrong later: once
# a page has yielded records the wrapper is proven, so an empty page is the normal terminator
# whenever the walk ends short of totalCount. The regression threw away everything collected
# and reported "the platform could not be searched" about an endpoint it had just read from —
# and in `list devices` all-mode the computer leg is fatal, so it killed the whole action.


def test_walk_ending_short_of_total_count_keeps_what_it_read():
    client = _client()
    client.make_request = _pages(
        {"results": [_rec(i) for i in range(50)], "totalCount": 200},
        {"results": [_rec(i) for i in range(50, 100)], "totalCount": 200},
        {"results": [], "totalCount": 200},  # normal terminator, 100 short of the total
    )
    ar = ActionResult()
    ret_val, records = client.get_paged(ENDPOINT, ar, page_size=50)

    assert ret_val == phantom.APP_SUCCESS, "an empty later page is a terminator, not a contradiction"
    assert len(records) == 100, "records already read must not be discarded"
    assert "could not be searched" not in (ar.get_message() or "")


def test_wrong_wrapper_on_the_FIRST_page_is_still_caught():
    """The contradiction check must survive for the case it was written for: page 0 claims a
    positive total but yields nothing we can read, i.e. we are reading the wrong key."""
    client = _client()
    client.make_request = _pages({"totalCount": 200, "computers": [_rec(1)]})
    ar = ActionResult()
    ret_val, records = client.get_paged(ENDPOINT, ar)

    assert phantom.is_fail(ret_val)
    assert records is None


def test_unreadable_later_page_still_fails_even_though_the_wrapper_is_proven():
    """wrapper_confirmed relaxes ONLY the totalCount contradiction. A body that is genuinely
    unreadable (non-dict, neither key) must still fail on a later page — returning page 1
    alone would report a TRUNCATED fleet as complete, which looks plausible."""
    for body in (None, "<html>502</html>", {"unexpected": True}):
        client = _client()
        client.make_request = _pages({"results": [_rec(1)], "totalCount": 200}, body)
        ret_val, records = client.get_paged(ENDPOINT, ActionResult())
        assert phantom.is_fail(ret_val), f"{body!r} must not pass as a terminator"
        assert records is None
