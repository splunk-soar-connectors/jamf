# Copyright (c) 2026 Jamf Software, LLC

"""Stub the Splunk SOAR `phantom` runtime (and `requests`) so the connector
modules import during unit tests without the platform installed. Also puts the
repo root on sys.path so `import jamf_client` / `jamf_connector` works."""

import os
import sys
import types


sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# --- phantom ---
_app = types.ModuleType("phantom.app")
_app.APP_SUCCESS = True
_app.APP_ERROR = False
_app.is_fail = lambda status: status == _app.APP_ERROR

_base = types.ModuleType("phantom.base_connector")


class BaseConnector:
    def __init__(self, *a, **k):
        pass

    def get_config(self):
        return {}

    def load_state(self):
        return {}

    def save_state(self, state):
        pass

    def debug_print(self, *a, **k):
        pass

    def save_progress(self, *a, **k):
        pass

    def get_action_identifier(self):
        return ""

    def add_action_result(self, ar):
        return ar

    def set_status(self, *a, **k):
        return _app.APP_ERROR

    def get_asset_id(self):
        return "test_asset_id"


_base.BaseConnector = BaseConnector

_ar = types.ModuleType("phantom.action_result")


class ActionResult:
    def __init__(self, *a, **k):
        self._status = None
        self._message = ""
        self._data = []
        self._summary = {}
        self._param = a[0] if a else {}

    def get_param(self):
        return self._param

    def set_status(self, status, msg=""):
        self._status = status
        self._message = msg
        return status

    def get_status(self):
        return self._status

    def get_message(self):
        return self._message

    def add_data(self, d):
        self._data.append(d)

    def get_data(self):
        return self._data

    def update_summary(self, s):
        self._summary.update(s)
        return self._summary

    def get_summary(self):
        return self._summary


_ar.ActionResult = ActionResult

_phantom = types.ModuleType("phantom")
_phantom.app = _app

# --- encryption_helper (SOAR ships this; stub a reversible, salt-checked transform so the
#     token-at-rest encryption path is exercisable off-platform) ---
_enc = types.ModuleType("encryption_helper")


def _enc_encrypt(data, salt):
    return f"enc::{salt}::{data}"


def _enc_decrypt(data, salt):
    prefix = f"enc::{salt}::"
    if not isinstance(data, str) or not data.startswith(prefix):
        raise ValueError("cannot decrypt: wrong salt or not encrypted")
    return data[len(prefix) :]


_enc.encrypt = _enc_encrypt
_enc.decrypt = _enc_decrypt

# --- requests (only stub if the real one isn't installed) ---
_req = types.ModuleType("requests")
_exc = types.ModuleType("requests.exceptions")


class RequestException(Exception):
    pass


# Same hierarchy as requests.exceptions, so code that tells "never sent" from "outcome
# unknown" behaves the same against the stub as against the real library.
class ConnectionError(RequestException):
    pass


class Timeout(RequestException):
    pass


class ConnectTimeout(ConnectionError, Timeout):
    pass


class ReadTimeout(Timeout):
    pass


class SSLError(ConnectionError):
    pass


for _cls in (RequestException, ConnectionError, Timeout, ConnectTimeout, ReadTimeout, SSLError):
    setattr(_exc, _cls.__name__, _cls)
_req.exceptions = _exc

for name, mod in {
    "phantom": _phantom,
    "phantom.app": _app,
    "phantom.base_connector": _base,
    "phantom.action_result": _ar,
    "encryption_helper": _enc,
    "requests": _req,
    "requests.exceptions": _exc,
}.items():
    sys.modules.setdefault(name, mod)
