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
from soar_sdk.abstract import SOARClient

from .asset import Asset
from .helper import REPUTATION_ENDPOINT, TAXONOMY_CACHE_KEY, app_info, request


def run_test_connectivity(soar: SOARClient, asset: Asset) -> None:
    """Validate the Talos asset by querying Cisco.com reputation."""
    metadata = app_info(asset)
    metadata["perf_testing"] = True
    request(
        asset,
        REPUTATION_ENDPOINT,
        {"urls": [{"raw_url": "cisco.com"}], "app_info": metadata},
    )
    # Keep the key so a later lookup cannot reload the invalidated legacy catalog.
    asset.cache_state[TAXONOMY_CACHE_KEY] = None
