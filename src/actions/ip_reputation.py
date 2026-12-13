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
from soar_sdk.action_results import ActionOutput, ActionResult
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..helper import reputation
from ..summary import ReputationSummary


class IpReputationParams(Params):
    ip: str = Param(
        description="IP to query", required=True, primary=True, cef_types=["ip", "ipv6"]
    )


class IpReputationOutput(ActionOutput):
    Observable: str
    Threat_Level: str
    Threat_Categories: str
    AUP: str


def ip_reputation(
    params: IpReputationParams, soar: SOARClient[ReputationSummary], asset: Asset
):
    try:
        result = reputation(asset, params.ip, "ip")
    except ActionFailure as exc:
        return ActionResult(
            status=False, message=exc.message, param=params.model_dump()
        )
    message = f"{params.ip} has a {result['Threat_Level']} threat level"
    soar.set_summary(ReputationSummary(message=message))
    soar.set_message(message)
    return IpReputationOutput(**result)
