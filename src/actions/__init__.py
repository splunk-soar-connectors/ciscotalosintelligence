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
from soar_sdk.app import App

from ..summary import ReputationSummary

from .domain_reputation import DomainReputationOutput, domain_reputation
from .ip_reputation import IpReputationOutput, ip_reputation
from .make_request import talos_make_request
from .url_reputation import UrlReputationOutput, url_reputation


def register_actions(app: App) -> App:
    """Register the Talos action handlers on the supplied app."""
    # The SDK uses explicit output classes for the schema because failures return
    # ActionResult to preserve the action parameters.
    app.register_action(
        action=domain_reputation,
        output_class=DomainReputationOutput,
        description="Look up Cisco Talos threat intelligence for a given domain",
        action_type="investigate",
        read_only=True,
        summary_type=ReputationSummary,
        verbose="Provides intelligence about a domain, so you can take appropriate actions against untrusted or unwanted resources.",
    )
    app.register_action(
        action=ip_reputation,
        output_class=IpReputationOutput,
        description="Look up Cisco Talos threat intelligence for a given IP address",
        action_type="investigate",
        read_only=True,
        summary_type=ReputationSummary,
        verbose="Provides intelligence about an IP, so you can take appropriate actions against untrusted or unwanted resources.",
    )
    app.make_request()(talos_make_request)
    app.register_action(
        action=url_reputation,
        output_class=UrlReputationOutput,
        description="Look up Cisco Talos threat intelligence for a given URL",
        action_type="investigate",
        read_only=True,
        summary_type=ReputationSummary,
        verbose="Provides intelligence about a URL, so you can take appropriate actions against untrusted or unwanted resources.",
    )
    return app
