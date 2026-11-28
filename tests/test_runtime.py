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
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from soar_sdk.exceptions import ActionFailure

from src import runtime


def test_installation_identity_and_app_version_do_not_use_asset_id(asset):
    assert runtime.app_info(asset) == {
        "product_family": "splunk",
        "product_id": "soar",
        "device_id": "installation-uuid",
        "product_version": "2.0.0",
        "perf_testing": False,
    }


@pytest.mark.parametrize("device_id", [None, "", " "])
def test_missing_installation_identity_fails_instead_of_substituting_asset_id(
    asset, backend, device_id
):
    backend.get_product_installation_id.return_value = device_id
    with pytest.raises(ActionFailure, match="installation ID"):
        runtime.app_info(asset)


@pytest.mark.parametrize("is_dev", [True, False])
def test_development_environment_flag_is_preserved(asset, monkeypatch, is_dev):
    monkeypatch.setattr(runtime, "is_soar_available", lambda: True)
    monkeypatch.setattr(
        runtime,
        "import_module",
        Mock(return_value=SimpleNamespace(is_dev_env=lambda: is_dev)),
    )
    assert runtime.app_info(asset)["perf_testing"] is is_dev
