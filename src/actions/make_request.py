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
import json
from urllib.parse import urlsplit, urlunsplit

import httpx2

from soar_sdk.action_results import MakeRequestOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams, Param

from ..asset import Asset
from ..helper import REQUEST_TIMEOUT, make_request


HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]


class TalosMakeRequestParams(MakeRequestParams):
    http_method: str = Param(
        description="The HTTP method to use for the request.",
        required=True,
        value_list=HTTP_METHODS,
    )
    endpoint: str = Param(
        description="Path relative to the configured Talos API host.", required=True
    )
    headers: str = Param(
        description='Request headers as a JSON object with string values, for example `{"Content-Type": "application/json"}`.',
        required=False,
    )
    body: str = Param(
        description='Request body as JSON, for example `{"key": "value"}`, or raw text.',
        required=False,
    )
    timeout: int = Param(
        description="Positive request timeout in seconds. Defaults to five seconds.",
        required=False,
    )
    verify_ssl: bool = Param(
        description="Verify the server certificate for this request. Defaults to true independently of the asset setting.",
        required=False,
        default=True,
    )


def talos_make_request(
    params: TalosMakeRequestParams, asset: Asset
) -> MakeRequestOutput:
    """Send a generic HTTP request to the configured Cisco Talos API host."""
    method = params.http_method.upper()
    if method not in HTTP_METHODS:
        raise ActionFailure(f"HTTP method must be one of {', '.join(HTTP_METHODS)}.")

    timeout = REQUEST_TIMEOUT if params.timeout is None else params.timeout
    if timeout <= 0:
        raise ActionFailure("Timeout must be a positive number of seconds.")

    endpoint = params.endpoint.strip()
    try:
        parts = urlsplit(endpoint)
    except ValueError as exc:
        raise ActionFailure("Invalid endpoint path.") from exc
    if not endpoint or parts.scheme or parts.netloc:
        raise ActionFailure(
            "Endpoint must be a relative path on the configured Talos API host."
        )

    try:
        headers = json.loads(params.headers) if params.headers else {}
    except json.JSONDecodeError as exc:
        raise ActionFailure(f"Invalid JSON headers: {exc}") from exc
    if not isinstance(headers, dict) or any(
        not isinstance(value, str) for value in headers.values()
    ):
        raise ActionFailure("Headers must be a JSON object with string values.")

    query = None
    if params.query_parameters:
        try:
            query = json.loads(params.query_parameters)
        except json.JSONDecodeError:
            query = httpx2.QueryParams(params.query_parameters.lstrip("?"))
        else:
            if not isinstance(query, dict):
                raise ActionFailure(
                    "Query parameters must be a JSON object or query string."
                )

        query = (
            httpx2.QueryParams(parts.query).multi_items()
            + httpx2.QueryParams(query).multi_items()
        )
        endpoint = urlunsplit(parts._replace(query="", fragment=""))

    body = None
    content = None
    if params.body:
        try:
            body = json.loads(params.body)
        except json.JSONDecodeError:
            content = params.body

    try:
        response = make_request(
            asset,
            endpoint,
            method=method,
            headers=headers,
            query=query,
            body=body,
            content=content,
            timeout=timeout,
            verify_ssl=params.verify_ssl,
        )
    except httpx2.TransportError as exc:
        raise ActionFailure(f"Talos request failed: {exc}") from exc
    except UnicodeEncodeError as exc:
        raise ActionFailure("Unable to encode the request.") from exc
    return MakeRequestOutput(
        status_code=response.status_code, response_body=response.text
    )
