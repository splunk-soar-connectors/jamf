# Copyright (c) 2026 Jamf Software, LLC
"""Custom result views: view functions, manifest wiring and packaging."""

import importlib
import json
import re
from pathlib import Path

import jamf_view

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = json.loads((ROOT / "jamf.json").read_text())


class FakeResult:
    def __init__(self, data=None, message="", status=True, param=None, summary=None):
        self._data, self._message, self._status = data, message, status
        self._param, self._summary = param, summary

    def get_data(self):
        return self._data

    def get_message(self):
        return self._message

    def get_status(self):
        return self._status

    def get_param(self):
        return self._param

    def get_summary(self):
        return self._summary


def _custom_renders():
    return {a["action"]: a["render"] for a in MANIFEST["actions"] if a.get("render", {}).get("type") == "custom"}


def test_device_view_passes_data_and_message_through():
    device = {"id": "2", "type": "computer", "general": {"name": "Mac"}, "serial_number": "SN1"}
    runs = [({}, [FakeResult(data=[device], message="Found 1 device(s) for serial SN1", param={"serial_number": "SN1"})])]
    context = {}
    assert jamf_view.display_devices(None, runs, context) == jamf_view.DEVICE_TEMPLATE
    assert context["results"] == [
        {
            "param": {"serial_number": "SN1"},
            "data": [device],
            "summary": {},
            "message": "Found 1 device(s) for serial SN1",
            "succeeded": True,
        }
    ]


def test_device_view_no_match_keeps_the_message_and_no_rows():
    runs = [({}, [FakeResult(data=[], message="No device found for serial X")])]
    context = {}
    jamf_view.display_devices(None, runs, context)
    (result,) = context["results"]
    assert result["data"] == []
    assert result["message"] == "No device found for serial X"
    assert result["succeeded"] is True


def test_view_handles_none_values_and_failed_runs():
    runs = [({}, [FakeResult(data=None, message=None, status=False, param=None, summary=None)])]
    context = {}
    jamf_view.display_compliance(None, runs, context)
    assert context["results"] == [{"param": {}, "data": [], "summary": {}, "message": "", "succeeded": False}]


def test_view_flattens_every_run_and_result():
    runs = [({}, [FakeResult(message="a"), FakeResult(message="b")]), ({}, [FakeResult(message="c")])]
    context = {}
    jamf_view.display_devices(None, runs, context)
    assert [r["message"] for r in context["results"]] == ["a", "b", "c"]


def test_expected_actions_use_the_custom_views():
    renders = _custom_renders()
    devices = {"get device", "get device by serial", "get device by name", "get device by username", "get device by mac address"}
    for action in devices:
        assert renders[action]["view"] == "jamf_view.display_devices"
    assert renders["get compliance status"]["view"] == "jamf_view.display_compliance"
    assert set(renders) == devices | {"get compliance status"}


def test_every_custom_view_resolves_to_a_function_and_template():
    module = importlib.import_module("jamf_view")
    for action, render in _custom_renders().items():
        mod_name, func_name = render["view"].split(".")
        assert mod_name == "jamf_view", action
        func = getattr(module, func_name)
        template = func(None, [], {})
        assert (ROOT / template).is_file(), (action, template)
        assert {"title", "width", "height"} <= set(render), action


def test_templates_have_balanced_tags_and_extend_the_widget():
    for template in (jamf_view.DEVICE_TEMPLATE, jamf_view.COMPLIANCE_TEMPLATE):
        text = (ROOT / template).read_text()
        assert text.startswith("{% extends 'widgets/widget_template.html' %}")
        for opener, closer in (("if", "endif"), ("for", "endfor"), ("block", "endblock")):
            opens = len(re.findall(r"{%\s*" + opener + r"\b", text))
            closes = len(re.findall(r"{%\s*" + closer + r"\b", text))
            assert opens == closes, (template, opener, opens, closes)
        # Autoescaping does the HTML; every value inside an onclick JS string must also be escapejs'd.
        onclicks = re.findall(r'onclick="([^"]*)"', text)
        assert len(onclicks) == text.count("context_menu("), (template, "every context_menu call sits in an onclick")
        for handler in onclicks:
            for expr in re.findall(r"\{\{\s*([^}]+?)\s*\}\}", handler):
                if expr != "container.id":  # SOAR's integer container id
                    assert expr.endswith("|escapejs"), (template, expr)
        assert "|safe" not in text and "autoescape off" not in text, template


def test_view_files_ship_in_the_tgz_and_public_snapshot():
    build = (ROOT / "scripts" / "build_tgz.sh").read_text()
    snapshot = (ROOT / ".github" / "workflows" / "public-snapshot.yml").read_text()
    for name in ("jamf_view.py", jamf_view.DEVICE_TEMPLATE, jamf_view.COMPLIANCE_TEMPLATE):
        assert name in build, name
        assert re.search(r"^\s+" + re.escape(name) + r"$", snapshot, re.M), name


def _template_fields(template, var):
    text = (ROOT / template).read_text()
    return set(re.findall(r"\b" + var + r"\.([a-z_]+(?:\.[a-z_]+)?)", text)) - {"items"}


def _actions_using(view):
    return [a for a in MANIFEST["actions"] if a.get("render", {}).get("view") == view]


def test_template_fields_exist_in_every_actions_output():
    """A field renamed in the connector must not silently render as an empty column."""
    for view, template, var in (
        ("jamf_view.display_devices", jamf_view.DEVICE_TEMPLATE, "device"),
        ("jamf_view.display_compliance", jamf_view.COMPLIANCE_TEMPLATE, "record"),
    ):
        fields = _template_fields(template, var)
        assert fields, template
        for action in _actions_using(view):
            paths = {o["data_path"] for o in action["output"]}
            missing = {f for f in fields if f"action_result.data.*.{f}" not in paths}
            assert not missing, (action["action"], template, missing)


def test_context_menu_types_match_the_manifest():
    """A typo in a contains type makes the action menu empty without any error."""
    text = (ROOT / jamf_view.DEVICE_TEMPLATE).read_text()
    menu_types = set(re.findall(r"'contains': \['([^']+)'\]", text))
    assert menu_types
    for action in _actions_using("jamf_view.display_devices"):
        declared = {c for o in action["output"] for c in o.get("contains", [])}
        assert menu_types <= declared, (action["action"], menu_types - declared)
