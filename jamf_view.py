# Copyright (c) 2026 Jamf Software, LLC
"""Custom result views for the Jamf Pro SOAR connector.

These only change how results are displayed in SOAR. The action data, summaries
and datapaths that playbooks read are untouched.

SOAR calls each ``display_*`` function with every app run for the widget and
renders the template it returns. Templates use Django autoescaping, so values
from Jamf (device names, usernames) are escaped before they reach the page.
"""

DEVICE_TEMPLATE = "jamf_display_devices.html"
COMPLIANCE_TEMPLATE = "jamf_display_compliance.html"


def _collect_results(all_app_runs):
    """Flatten SOAR's app runs into plain dicts the templates can read."""
    results = []
    for _summary, action_results in all_app_runs:
        for result in action_results:
            results.append(
                {
                    "param": result.get_param() or {},
                    "data": result.get_data() or [],
                    "summary": result.get_summary() or {},
                    "message": result.get_message() or "",
                    "succeeded": bool(result.get_status()),
                }
            )
    return results


def display_devices(provides, all_app_runs, context):
    """Device lookups: a device table, or the action's message when nothing matched."""
    context["results"] = _collect_results(all_app_runs)
    return DEVICE_TEMPLATE


def display_compliance(provides, all_app_runs, context):
    """Compliance status: one row per compliance partner, or the action's message when there are none."""
    context["results"] = _collect_results(all_app_runs)
    return COMPLIANCE_TEMPLATE
