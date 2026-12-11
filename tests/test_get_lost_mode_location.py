# Copyright (c) 2026 Jamf Software, LLC

"""Unit tests for the `get lost mode location` action (issue #41), MOBILE-ONLY.

The Jamf API is mocked - these never hit a live tenant. We exercise the client's
Lost Mode location fetch (the connector's one Classic API call): the Classic
endpoint + `Accept: application/json` header, normalization of the Classic
`security_object` lost_location_* fields, the no-location-vs-not-found distinction
(present-but-zero coordinates are a real location; a real device with no readable
location is a clean success carrying a caveat note, while a missing/unidentifiable
device is not-found), and the mobile-only connector handler (computer rejected,
missing id rejected).
"""

import phantom.app as phantom
from phantom.action_result import ActionResult

import jamf_consts as consts
from jamf_client import JamfClient
from jamf_connector import JamfConnector


def _client():
    config = {
        consts.JAMF_CONFIG_REGION: "eu",
        consts.JAMF_CONFIG_TENANT_ID: "e77c1408-10c8-4007-b177-abc9157fbcaa",
        consts.JAMF_CONFIG_CREDENTIAL_ID: "id",
        consts.JAMF_CONFIG_CREDENTIAL_SECRET: "secret",  # pragma: allowlist secret
    }
    return JamfClient(connector=object(), config=config)


# Trimmed Classic mobile-device record — inferred shape; field names not spec-confirmed (see action docstring).
# Lost Mode coordinates live under security_object (the "Inventory > Security" category).
_LOST_RECORD = {
    "mobile_device": {
        "general": {"id": 42, "name": "Field iPad"},
        "security_object": {
            "lost_mode_enabled": True,
            "lost_location_latitude": 37.33182,
            "lost_location_longitude": -122.03118,
            "lost_location_altitude": 12.5,
            "lost_location_speed": 0.0,
            "lost_location_course": 180.0,
            "lost_location_horizontal_accuracy": 10.0,
            "lost_location_vertical_accuracy": 4.0,
            "lost_location_utc": "2026-06-17T18:00:00.000+0000",
        },
    }
}

# A device not in Lost Mode / with no reported location: the lost_location_* fields
# are simply absent.
_NO_LOCATION_RECORD = {
    "mobile_device": {
        "general": {"id": 43, "name": "Spare iPad"},
        "security_object": {"lost_mode_enabled": False},
    }
}

# Lost Mode IS enabled but the device hasn't phoned home a location yet.
_LOST_NO_LOCATION_YET_RECORD = {
    "mobile_device": {
        "general": {"id": 44, "name": "Stolen iPad"},
        "security_object": {"lost_mode_enabled": True},
    }
}


# ----- client: get_lost_mode_location -----


def test_uses_classic_endpoint_and_requests_json():
    client = _client()
    calls = {}

    def fake(endpoint, action_result, method="get", **kwargs):
        calls["endpoint"] = endpoint
        calls["headers"] = kwargs.get("headers")
        return phantom.APP_SUCCESS, _LOST_RECORD

    client.make_request = fake
    ret_val, _loc = client.get_lost_mode_location(ActionResult(), "42")
    assert ret_val == phantom.APP_SUCCESS
    assert calls["endpoint"] == "/proclassic/mobiledevices/id/42"
    # Classic defaults to XML; the action must explicitly ask for JSON.
    assert calls["headers"] == {"Accept": "application/json"}


def test_happy_path_normalizes_coordinates():
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (phantom.APP_SUCCESS, _LOST_RECORD)
    ret_val, loc = client.get_lost_mode_location(ActionResult(), "42")
    assert ret_val == phantom.APP_SUCCESS
    assert loc == {
        "device_id": "42",
        "type": "mobile",
        "name": "Field iPad",
        "lost_mode_enabled": True,
        "has_location": True,
        "latitude": 37.33182,
        "longitude": -122.03118,
        "altitude": 12.5,
        "speed": 0.0,
        "course": 180.0,
        "horizontal_accuracy": 10.0,
        "vertical_accuracy": 4.0,
        "timestamp": "2026-06-17T18:00:00.000+0000",
        "security_section_present": True,
    }


def test_no_location_is_clean_success_not_error():
    # A device not in Lost Mode / no reported location -> success, has_location False,
    # null coordinates - NOT an error (a playbook branches on has_location). Because the
    # coordinate keys are inferred, a no-location result on a real device now carries the
    # caveat note (it could be coords under an unrecognized key), not a confident "none".
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (phantom.APP_SUCCESS, _NO_LOCATION_RECORD)
    ret_val, loc = client.get_lost_mode_location(ActionResult(), "43")
    assert ret_val == phantom.APP_SUCCESS
    assert loc["has_location"] is False
    assert loc["latitude"] is None and loc["longitude"] is None
    assert loc["lost_mode_enabled"] is False
    assert loc.get("note")  # caveat attached: unverified coordinate keys make this ambiguous


def test_lost_mode_enabled_but_no_coordinates_is_clean_success():
    # Lost Mode on, no coordinates yet -> success, has_location False, lost_mode_enabled
    # True (the handler keys its more-urgent message off this).
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (phantom.APP_SUCCESS, _LOST_NO_LOCATION_YET_RECORD)
    ret_val, loc = client.get_lost_mode_location(ActionResult(), "44")
    assert ret_val == phantom.APP_SUCCESS
    assert loc["has_location"] is False
    assert loc["lost_mode_enabled"] is True


def test_zero_coordinates_count_as_a_location():
    # A device on the equator/prime meridian reports lat/lon 0.0 - a real coordinate.
    # has_location must key off presence, not truthiness, or 0.0 would read as "none".
    record = {"mobile_device": {"general": {"id": 1}, "security_object": {"lost_location_latitude": 0.0, "lost_location_longitude": 0.0}}}
    loc = JamfClient._normalize_lost_mode_location(record["mobile_device"], "1")
    assert loc["has_location"] is True
    assert loc["latitude"] == 0.0 and loc["longitude"] == 0.0


def test_one_coordinate_missing_is_not_a_location():
    # A partial coordinate (lat but no lon) can't be plotted - treat as no location.
    record = {"general": {"id": 1}, "security_object": {"lost_location_latitude": 37.0}}
    loc = JamfClient._normalize_lost_mode_location(record, "1")
    assert loc["has_location"] is False


def test_timestamp_falls_back_to_lost_location_time():
    # Some versions surface lost_location_time instead of lost_location_utc.
    record = {
        "general": {},
        "security_object": {"lost_location_latitude": 1.0, "lost_location_longitude": 2.0, "lost_location_time": "2026-06-17T18:00:00.000+0000"},
    }
    loc = JamfClient._normalize_lost_mode_location(record, "9")
    assert loc["timestamp"] == "2026-06-17T18:00:00.000+0000"


def test_alternate_security_wrapper_and_camelcase_keys_still_yield_location():
    # MUST-FIX 1: the Classic field names are INFERRED. A device whose record uses the
    # alternate `security` wrapper with camelCase coordinate keys must still resolve to
    # a real location - not a false "no location" from a key-spelling mismatch.
    record = {
        "general": {"id": 77, "name": "Alt iPad"},
        "security": {
            "lostModeEnabled": True,
            "lostLocationLatitude": 51.5074,
            "lostLocationLongitude": -0.1278,
            "lostLocationUtc": "2026-06-18T09:00:00.000+0000",
        },
    }
    loc = JamfClient._normalize_lost_mode_location(record, "77")
    assert loc["has_location"] is True
    assert loc["latitude"] == 51.5074 and loc["longitude"] == -0.1278
    assert loc["lost_mode_enabled"] is True
    assert loc["timestamp"] == "2026-06-18T09:00:00.000+0000"
    # A recognized wrapper WAS present, so no mismatch signal.
    assert loc["security_section_present"] is True
    assert "note" not in loc


def test_real_device_with_no_security_section_flags_possible_mismatch():
    # MUST-FIX 1: a real device (general.id present) with NO recognized Security
    # wrapper at all must carry the mismatch signal - the inferred field names may
    # differ on this Jamf version, so this is NOT a confident "no location".
    record = {"general": {"id": 88, "name": "No-Security iPad"}}
    loc = JamfClient._normalize_lost_mode_location(record, "88")
    assert loc["has_location"] is False
    assert loc["security_section_present"] is False
    assert loc.get("note")  # a clear note is attached


def test_missing_device_is_device_not_found():
    # Classic 404 surfaces as an API failure from make_request -> propagated.
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (ar.set_status(phantom.APP_ERROR, "HTTP 404"), None)
    ar = ActionResult()
    ret_val, loc = client.get_lost_mode_location(ar, "999999")
    assert phantom.is_fail(ret_val)
    assert loc is None


def test_empty_body_is_device_not_found():
    # A 2xx with no usable body must fail loudly, not look like "no Lost Mode location".
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (phantom.APP_SUCCESS, None)
    ar = ActionResult()
    ret_val, loc = client.get_lost_mode_location(ar, "999999")
    assert phantom.is_fail(ret_val)
    assert loc is None
    assert "999999" in ar.get_message()


def test_body_without_wrapper_is_device_not_found():
    # A dict body lacking the `mobile_device` wrapper (e.g. a Classic error JSON) is
    # not a usable record - fail loudly rather than normalize an empty record to "no location".
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (phantom.APP_SUCCESS, {"httpStatus": 404})
    ar = ActionResult()
    ret_val, loc = client.get_lost_mode_location(ar, "999999")
    assert phantom.is_fail(ret_val)
    assert loc is None


def test_skeleton_wrapper_without_id_is_device_not_found():
    # Classic can answer a bad id with a 2xx + skeleton `mobile_device` body (no
    # general.id). That must be device-not-found, NOT a false "no location" success on
    # a nonexistent device - the false negative a lost/stolen playbook must never see.
    client = _client()
    skeleton = {"mobile_device": {"general": {"id": 0}, "security_object": {}}}
    client.make_request = lambda endpoint, ar, method="get", **kw: (phantom.APP_SUCCESS, skeleton)
    ar = ActionResult()
    ret_val, loc = client.get_lost_mode_location(ar, "999999")
    assert phantom.is_fail(ret_val)
    assert loc is None
    assert "999999" in ar.get_message()


def test_non_json_body_is_device_not_found():
    # make_request returns (SUCCESS, <str>) for a non-JSON 2xx; the guard must treat
    # that as not-found, not crash on .get().
    client = _client()
    client.make_request = lambda endpoint, ar, method="get", **kw: (phantom.APP_SUCCESS, "Not Found")
    ar = ActionResult()
    ret_val, loc = client.get_lost_mode_location(ar, "42")
    assert phantom.is_fail(ret_val)
    assert loc is None


def test_normalize_tolerates_non_dict_sections():
    # A malformed (non-dict) general/security_object must be skipped, not crash.
    record = {"general": "junk", "security_object": []}
    loc = JamfClient._normalize_lost_mode_location(record, "5")
    assert loc["device_id"] == "5"
    assert loc["has_location"] is False
    assert loc["name"] is None


# ----- MUST-FIX 1/2: Classic string-coordinate coercion + empty-string handling -----
# The Classic API (mobiledevices/id/{id} JSON) returns numeric fields as STRINGS, and an
# unreported coordinate as "". The manifest declares latitude/longitude numeric, so the
# normalizer must float-coerce them (else SOAR renders strings, breaking tables/geofencing)
# - and "" must NOT read as a location (`"" is not None` would otherwise be a false fix).


def test_string_coordinates_are_coerced_to_float():
    # MUST-FIX 1: Classic returns lat/lon (and altitude/speed/course/accuracy) as STRINGS.
    # The normalizer must coerce them to float so the numeric datapaths hold.
    record = {
        "general": {"id": 7, "name": "String iPad"},
        "security_object": {
            "lost_mode_enabled": True,
            "lost_location_latitude": "37.33182",
            "lost_location_longitude": "-122.03",
            "lost_location_altitude": "12.5",
            "lost_location_horizontal_accuracy": "10.0",
            "lost_location_vertical_accuracy": "4.0",
        },
    }
    loc = JamfClient._normalize_lost_mode_location(record, "7")
    assert loc["latitude"] == 37.33182 and isinstance(loc["latitude"], float)
    assert loc["longitude"] == -122.03 and isinstance(loc["longitude"], float)
    assert loc["altitude"] == 12.5 and isinstance(loc["altitude"], float)
    assert loc["horizontal_accuracy"] == 10.0 and loc["vertical_accuracy"] == 4.0
    assert loc["has_location"] is True


def test_empty_string_coordinates_are_not_a_location():
    # MUST-FIX 2: Classic returns lat="" for a device with no location. `"" is not None`
    # would be a false has_location=True; _to_float maps "" -> None so has_location is
    # correctly False, and the caveat note is set on the (real) device.
    record = {
        "general": {"id": 8, "name": "No-Loc iPad"},
        "security_object": {
            "lost_mode_enabled": True,
            "lost_location_latitude": "",
            "lost_location_longitude": "",
        },
    }
    loc = JamfClient._normalize_lost_mode_location(record, "8")
    assert loc["latitude"] is None and loc["longitude"] is None
    assert loc["has_location"] is False
    assert loc.get("note")  # no false location -> ambiguous -> caveat attached


def test_negative_one_speed_and_course_are_normalized_to_none():
    # Jamf uses -1 to mean "no speed/no course". After float-coercion, the sentinel must
    # map to None so a playbook doesn't read it as a real reading. (Coords are present
    # here, so this is a genuine location.)
    record = {
        "general": {"id": 9},
        "security_object": {
            "lost_location_latitude": "1.0",
            "lost_location_longitude": "2.0",
            "lost_location_speed": "-1",
            "lost_location_course": "-1",
        },
    }
    loc = JamfClient._normalize_lost_mode_location(record, "9")
    assert loc["has_location"] is True
    assert loc["speed"] is None and loc["course"] is None


def test_unparseable_coordinate_string_is_none_not_crash():
    # A non-numeric string (corrupt/unexpected) must coerce to None, never raise.
    record = {"general": {"id": 10}, "security_object": {"lost_location_latitude": "not-a-number", "lost_location_longitude": "2.0"}}
    loc = JamfClient._normalize_lost_mode_location(record, "10")
    assert loc["latitude"] is None
    assert loc["has_location"] is False  # lat unparseable -> not a full coordinate


# ----- handler: _handle_get_lost_mode_location -----


class _FakeClient:
    """Stand-in for JamfClient returning a canned (status, location)."""

    def __init__(self, result):
        self._result = result
        self.called_with = None

    def get_lost_mode_location(self, action_result, device_id):
        self.called_with = device_id
        status, _ = self._result
        if phantom.is_fail(status):  # mimic the real client setting the error status
            action_result.set_status(status, "client error")
        return self._result


def _run_handler(result, param):
    conn = JamfConnector()
    conn._client = _FakeClient(result)
    captured = {}

    def capture(ar):
        captured["ar"] = ar
        return ar

    conn.add_action_result = capture
    conn._handle_get_lost_mode_location(dict(param))
    return captured["ar"], conn._client


_LOC = {
    "device_id": "42",
    "type": "mobile",
    "name": "Field iPad",
    "lost_mode_enabled": True,
    "has_location": True,
    "latitude": 37.33182,
    "longitude": -122.03118,
    "altitude": None,
    "speed": None,
    "course": None,
    "horizontal_accuracy": None,
    "vertical_accuracy": None,
    "timestamp": "t",
}


def test_handler_success_sets_summary_and_message():
    ar, client = _run_handler((phantom.APP_SUCCESS, _LOC), {"device_id": "42"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert ar.get_summary()["has_location"] is True
    assert len(ar.get_data()) == 1
    assert "42" in ar.get_message()
    assert client.called_with == "42"


def test_handler_no_location_caveated_not_confident_negative():
    # No coords + lost_mode_enabled False. The hand-built _LOC omits
    # security_section_present, so the handler's safe-direction default (False) routes to
    # the absent-Security-section message. Either way it must NOT be a bare confident
    # "is not in Lost Mode" - the caveat (inferred/unverified field names) is always present.
    no_loc = dict(_LOC, has_location=False, latitude=None, longitude=None, lost_mode_enabled=False)
    ar, _ = _run_handler((phantom.APP_SUCCESS, no_loc), {"device_id": "43"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert ar.get_summary()["has_location"] is False
    msg = ar.get_message()
    assert "not in Lost Mode" not in msg  # no bare confident negative
    assert "inferred" in msg or "unverified" in msg


def test_handler_lost_mode_enabled_but_no_coordinates_message():
    # Lost Mode IS on but no coordinates resolved -> distinct, caveated message. It must
    # NOT claim "hasn't reported a location yet" (the coordinate keys are inferred, so a
    # location may simply be under a key we don't recognize), and must carry the caveat.
    no_loc = dict(_LOC, has_location=False, latitude=None, longitude=None, lost_mode_enabled=True)
    ar, _ = _run_handler((phantom.APP_SUCCESS, no_loc), {"device_id": "44"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert ar.get_summary()["has_location"] is False
    msg = ar.get_message()
    assert "in Lost Mode" in msg and "no coordinates could be read" in msg
    assert "not reported a location" not in msg  # no false "hasn't phoned home yet"
    assert "inferred" in msg or "unverified" in msg


def test_handler_rejects_blank_device_id():
    for param in ({"device_id": "  "}, {}):  # whitespace-only and missing-key both rejected
        ar, client = _run_handler((phantom.APP_SUCCESS, _LOC), param)
        assert phantom.is_fail(ar.get_status())
        assert client.called_with is None  # never reaches the client


def test_handler_rejects_computer_device_type():
    # Mobile-only: an explicit 'computer' is a user error, rejected before any API call.
    ar, client = _run_handler((phantom.APP_SUCCESS, _LOC), {"device_id": "42", "device_type": "computer"})
    assert phantom.is_fail(ar.get_status())
    assert "mobile-only" in ar.get_message()
    assert client.called_with is None


def test_handler_defaults_and_allows_mobile_device_type():
    # Omitted device_type defaults to mobile; explicit 'Mobile' (mixed case) also routes.
    for param in ({"device_id": "42"}, {"device_id": "42", "device_type": "Mobile"}):
        ar, client = _run_handler((phantom.APP_SUCCESS, _LOC), param)
        assert ar.get_status() == phantom.APP_SUCCESS
        assert client.called_with == "42"


def test_handler_missing_security_section_message_is_distinct():
    # MUST-FIX 1: a real device with NO Security section must NOT read as a confident
    # "not in Lost Mode" - the handler emits the distinct possible-mismatch message and
    # surfaces security_section_present=False in the summary.
    no_section = dict(
        _LOC,
        has_location=False,
        latitude=None,
        longitude=None,
        lost_mode_enabled=False,
        security_section_present=False,
        note="No Security section found ...",
    )
    ar, _ = _run_handler((phantom.APP_SUCCESS, no_section), {"device_id": "88"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert ar.get_summary()["has_location"] is False
    assert ar.get_summary()["security_section_present"] is False
    assert ar.get_data()[0]["note"]  # the mismatch note reaches the action data, not just the summary
    msg = ar.get_message()
    # Distinct from the plain "not in Lost Mode" path.
    assert "not in Lost Mode" not in msg
    assert "Security section" in msg


def test_handler_propagates_client_failure():
    # Client error (e.g. 404/device-not-found) -> handler returns failed, no crash.
    ar, _ = _run_handler((phantom.APP_ERROR, None), {"device_id": "999"})
    assert phantom.is_fail(ar.get_status())


# ----- MUST-FIX (Critical): symmetric inferred-field safety net -----
# The Security WRAPPER key and the INNER field names are independent inferred guesses.
# A recognized wrapper with unrecognized inner keys resolves neither a location nor
# lost_mode_enabled - that's just as uninterpretable as a missing wrapper and must route
# to the warning, never to the confident "not in Lost Mode" negative.

# A real mobile_device with a RECOGNIZED `security_object` wrapper but UNRECOGNIZED inner
# keys (none of the inferred lat/lon/lost_mode spellings).
_UNRECOGNIZED_INNER_RECORD = {
    "mobile_device": {
        "general": {"id": 99, "name": "Mystery iPad"},
        "security_object": {"gpsLat": 51.5, "gpsLon": -0.1, "lostMode": True},
    }
}


def test_recognized_wrapper_unrecognized_inner_keys_flags_mismatch():
    # MUST-FIX (Critical): wrapper present but inner keys unrecognized -> no lat/lon AND
    # no lost_mode_enabled resolved -> uninterpretable. has_location False,
    # security_section_present True (honest wrapper-presence flag), note SET.
    loc = JamfClient._normalize_lost_mode_location(_UNRECOGNIZED_INNER_RECORD["mobile_device"], "99")
    assert loc["has_location"] is False
    assert loc["security_section_present"] is True
    assert loc["lost_mode_enabled"] is None  # the inferred key didn't resolve
    assert loc.get("note")  # the mismatch signal fires even though the wrapper was present


def test_handler_unrecognized_inner_keys_warns_not_confident_negative():
    # MUST-FIX (Critical): feed the REAL normalizer output (carrying note +
    # security_section_present True) through the handler. lost_mode_enabled didn't resolve
    # (None) and the wrapper WAS present, so it routes to the caveated no-location message -
    # NOT the confident "is not in Lost Mode".
    loc = JamfClient._normalize_lost_mode_location(_UNRECOGNIZED_INNER_RECORD["mobile_device"], "99")
    assert loc.get("note")  # caveat set despite the wrapper being present
    ar, _ = _run_handler((phantom.APP_SUCCESS, loc), {"device_id": "99"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert ar.get_summary()["has_location"] is False
    # Wrapper WAS present, so the honest presence flag is True (not conflated with the note).
    assert ar.get_summary()["security_section_present"] is True
    msg = ar.get_message()
    assert "not in Lost Mode" not in msg  # NOT the confident negative
    assert "inferred" in msg or "unverified" in msg  # carries the unverified-coords caveat


# ----- Important: handler fed REAL normalizer output (not the hand-built _LOC) -----
# The _FakeClient/_LOC path omits security_section_present and never sets a note, which
# masked the Critical bug. These run the handler's message-routing against exactly what
# _normalize_lost_mode_location emits, for each no-location branch.


def test_handler_normalizer_fed_genuinely_not_in_lost_mode():
    # Wrapper present, recognized lost_mode_enabled=False, no coords. Even here the note is
    # SET (the lat/lon keys are separately inferred, so "no location" stays ambiguous) and
    # the message is caveated - NOT a bare confident "is not in Lost Mode".
    loc = JamfClient._normalize_lost_mode_location(_NO_LOCATION_RECORD["mobile_device"], "43")
    assert loc["security_section_present"] is True
    assert loc["lost_mode_enabled"] is False
    assert loc.get("note")  # caveat set on every no-location result for a real device
    ar, _ = _run_handler((phantom.APP_SUCCESS, loc), {"device_id": "43"})
    assert ar.get_status() == phantom.APP_SUCCESS
    msg = ar.get_message()
    # Wrapper present -> "does not appear to be in Lost Mode", but caveated, not bare-confident.
    assert "not in Lost Mode" not in msg
    assert "inferred" in msg or "unverified" in msg


def test_handler_normalizer_fed_in_lost_mode_no_coords():
    # Recognized lost_mode_enabled=True, no coords -> the caveated "in Lost Mode but no
    # coordinates could be read" message, driven by the real normalizer output. The note
    # is SET (lat/lon keys are separately inferred), and it must NOT claim "not reported yet".
    loc = JamfClient._normalize_lost_mode_location(_LOST_NO_LOCATION_YET_RECORD["mobile_device"], "44")
    assert loc["lost_mode_enabled"] is True
    assert loc["has_location"] is False
    assert loc.get("note")
    ar, _ = _run_handler((phantom.APP_SUCCESS, loc), {"device_id": "44"})
    assert ar.get_status() == phantom.APP_SUCCESS
    msg = ar.get_message()
    assert "in Lost Mode" in msg and "no coordinates could be read" in msg
    assert "not reported a location" not in msg


def test_handler_normalizer_fed_absent_wrapper_warns():
    # Real device, wrapper entirely absent -> uninterpretable -> note set -> warning.
    loc = JamfClient._normalize_lost_mode_location({"general": {"id": 88}}, "88")
    assert loc["security_section_present"] is False
    assert loc.get("note")
    ar, _ = _run_handler((phantom.APP_SUCCESS, loc), {"device_id": "88"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert ar.get_summary()["security_section_present"] is False
    msg = ar.get_message()
    assert "not in Lost Mode" not in msg
    assert "Security section" in msg


# ----- MUST-FIX (Critical): coordinate interpretability decoupled from lost_mode_enabled -----
# The wrapper key, lost_mode_enabled, and the lat/lon keys are THREE independent inferred
# guesses; one must NEVER vouch for another. A RECOGNIZED lost_mode_enabled must NOT let
# the separately-inferred coordinate keys go unrecognized with no caveat. Both quadrants
# below have recognized lost_mode_enabled but UNRECOGNIZED coordinate keys.

# Recognized security_object wrapper, recognized lost_mode_enabled=True, but the lat/lon
# keys are spellings we don't recognize.
_LM_TRUE_UNRECOGNIZED_COORDS = {
    "mobile_device": {
        "general": {"id": 101, "name": "Lost-Flagged iPad"},
        "security_object": {"lost_mode_enabled": True, "gpsLatitude": 51.5, "gpsLongitude": -0.1},
    }
}
# Same, but lost_mode_enabled resolves False and the coordinate keys are unrecognized.
_LM_FALSE_UNRECOGNIZED_COORDS = {
    "mobile_device": {
        "general": {"id": 102, "name": "Spare-Flagged iPad"},
        "security_object": {"lost_mode_enabled": False, "gpsLatitude": 51.5, "gpsLongitude": -0.1},
    }
}


def test_recognized_lost_mode_true_but_unrecognized_coords_sets_note():
    # lost_mode_enabled resolves True (recognized), but the coordinate keys don't match the
    # inferred spellings -> has_location False, note SET (a recognized lost_mode_enabled does
    # NOT vouch for the separately-inferred coordinate keys).
    loc = JamfClient._normalize_lost_mode_location(_LM_TRUE_UNRECOGNIZED_COORDS["mobile_device"], "101")
    assert loc["has_location"] is False
    assert loc["lost_mode_enabled"] is True
    assert loc["security_section_present"] is True
    assert loc.get("note")


def test_handler_lost_mode_true_unrecognized_coords_warns_not_no_location_yet():
    # Feed the REAL normalizer output through the handler: lost_mode_enabled True -> the
    # caveated "in Lost Mode but no coordinates could be read / unverified" message, NOT a
    # confident "not in Lost Mode" and NOT the false "hasn't reported a location yet".
    loc = JamfClient._normalize_lost_mode_location(_LM_TRUE_UNRECOGNIZED_COORDS["mobile_device"], "101")
    ar, _ = _run_handler((phantom.APP_SUCCESS, loc), {"device_id": "101"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert ar.get_summary()["has_location"] is False
    assert ar.get_data()[0].get("note")  # caveat reaches the action data
    msg = ar.get_message()
    assert "in Lost Mode" in msg and "no coordinates could be read" in msg
    assert "not in Lost Mode" not in msg
    assert "not reported a location" not in msg
    assert "inferred" in msg or "unverified" in msg


def test_recognized_lost_mode_false_but_unrecognized_coords_sets_note():
    # lost_mode_enabled resolves False (recognized) with unrecognized coordinate keys ->
    # has_location False, note SET. A False flag must not vouch for the coordinate keys
    # either, so "no location" stays ambiguous.
    loc = JamfClient._normalize_lost_mode_location(_LM_FALSE_UNRECOGNIZED_COORDS["mobile_device"], "102")
    assert loc["has_location"] is False
    assert loc["lost_mode_enabled"] is False
    assert loc["security_section_present"] is True
    assert loc.get("note")


def test_handler_lost_mode_false_unrecognized_coords_not_confident_negative():
    # Feed the REAL normalizer output: lost_mode_enabled False, wrapper present, no coords ->
    # caveated message, NEVER a bare confident "is NOT in Lost Mode". Must carry the
    # unverified/inferred caveat and the note.
    loc = JamfClient._normalize_lost_mode_location(_LM_FALSE_UNRECOGNIZED_COORDS["mobile_device"], "102")
    ar, _ = _run_handler((phantom.APP_SUCCESS, loc), {"device_id": "102"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert ar.get_summary()["has_location"] is False
    assert ar.get_data()[0].get("note")
    msg = ar.get_message()
    assert "not in Lost Mode" not in msg  # no bare confident negative
    assert "inferred" in msg or "unverified" in msg


# ----- Important: real make_request seam (Classic integration) -----


def test_make_request_sends_accept_json_header_to_transport():
    # Drive the ACTUAL make_request (not a stub) so the Accept: application/json header
    # is verified to reach the request after make_request's header merge. Only the
    # transport (_send) and token fetch are stubbed - this closes the one un-exercised
    # Classic-API integration seam (every other test stubs make_request itself).
    client = _client()
    client.get_token = lambda action_result, force=False: (phantom.APP_SUCCESS, "tok")
    sent = {}

    class _FakeResp:
        status_code = 200
        text = '{"mobile_device": {"general": {"id": 42, "name": "Field iPad"}, "security_object": {}}}'

        def json(self):
            import json as _json

            return _json.loads(self.text)

    def fake_send(method, url, headers, kwargs, action_result):
        sent["headers"] = headers
        sent["url"] = url
        return _FakeResp()

    client._send = fake_send
    ret_val, loc = client.get_lost_mode_location(ActionResult(), "42")
    assert ret_val == phantom.APP_SUCCESS
    # The action passed Accept: application/json; it must survive make_request's merge and
    # reach the transport.
    assert sent["headers"]["Accept"] == "application/json"
    assert sent["headers"]["Authorization"] == "Bearer tok"
    assert sent["url"].endswith("/proclassic/mobiledevices/id/42")
    assert loc["device_id"] == "42"


# ----- Extra: the caveat note is surfaced in the status message, not only a datapath -----


def test_handler_appends_note_to_status_message():
    # The handler must append the normalizer's `note` to the action message (mirroring the
    # profiles/apps handlers' summary.note routing), so the caveat is visible in the message,
    # not only in action_result.data.*.note.
    loc = JamfClient._normalize_lost_mode_location(_NO_LOCATION_RECORD["mobile_device"], "43")
    assert loc.get("note")
    ar, _ = _run_handler((phantom.APP_SUCCESS, loc), {"device_id": "43"})
    assert ar.get_status() == phantom.APP_SUCCESS
    assert loc["note"] in ar.get_message()  # the exact note text is in the message
