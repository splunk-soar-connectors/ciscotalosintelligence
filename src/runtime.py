# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
from importlib import import_module

from soar_sdk.exceptions import ActionFailure
from soar_sdk.shims.phantom.install_info import is_soar_available


def legacy_state(asset):
    """Read pre-SDK state without deleting it, so upgrades retain cached knowledge."""
    state = asset.auth_state.backend.load_state()
    return state if isinstance(state, dict) else {}


def is_development_environment():
    if not is_soar_available():
        return False
    # The SDK shim does not expose is_dev_env; load it only on the SOAR platform.
    return import_module("phantom_common.install_info").is_dev_env()


def app_info(asset):
    # SOARClient has no installation-ID API. AssetState exposes the active backend.
    backend = asset.auth_state.backend
    device_id = backend.get_product_installation_id()
    version = backend.get_app_json().get("app_version")
    if not isinstance(device_id, str) or not device_id.strip() or not version:
        raise ActionFailure("Unable to read the SOAR installation ID or app version.")
    return {
        "product_family": "splunk",
        "product_id": "soar",
        "device_id": device_id,
        "product_version": version,
        "perf_testing": is_development_environment(),
    }
