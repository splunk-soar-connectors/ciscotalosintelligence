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
from unittest.mock import Mock

import httpx2
import pytest
from soar_sdk.params import MakeRequestParams
from soar_sdk.exceptions import ActionFailure

from src.actions import make_request as action


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("second=2", [("first", "1"), ("second", "2")]),
        ('{"second":2}', [("first", "1"), ("second", "2")]),
        ("?tag=a&tag=b", [("first", "1"), ("tag", "a"), ("tag", "b")]),
        ("encoded=a%26b", [("first", "1"), ("encoded", "a&b")]),
    ],
)
def test_generic_queries_preserve_existing_and_repeated_values(
    asset, monkeypatch, query, expected
):
    call = Mock(return_value=httpx2.Response(200, json={}))
    monkeypatch.setattr(action, "make_request", call)
    action.talos_make_request(
        MakeRequestParams(
            http_method="GET", endpoint="/test?first=1#fragment", query_parameters=query
        ),
        asset,
    )
    assert call.call_args.args[1] == "/test"
    assert call.call_args.kwargs["query"] == expected


@pytest.mark.parametrize(
    "endpoint",
    [
        "HTTP://other.example",
        "https://other.example/test",
        "//other.example/test",
        "ftp://other.example/test",
        " ",
    ],
)
def test_generic_endpoints_cannot_change_destination(asset, monkeypatch, endpoint):
    call = Mock()
    monkeypatch.setattr(action, "make_request", call)
    with pytest.raises(ActionFailure, match="relative path"):
        action.talos_make_request(
            MakeRequestParams(http_method="GET", endpoint=endpoint), asset
        )
    call.assert_not_called()
