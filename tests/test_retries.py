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
from soar_sdk.exceptions import ActionFailure

from src import helper
from src.actions.make_request import TalosMakeRequestParams, talos_make_request


@pytest.mark.parametrize(
    "failure",
    [
        httpx2.ConnectError("transient"),
        httpx2.ReadTimeout("timeout"),
        httpx2.Response(503),
        httpx2.Response(200, headers={"grpc-status": "14"}),
    ],
)
def test_transient_failure_recovers(asset, monkeypatch, failure):
    call = Mock(side_effect=[failure, httpx2.Response(200, json={"ok": True})])
    monkeypatch.setattr(helper, "make_request", call)
    sleep = Mock()
    monkeypatch.setattr(helper.time, "sleep", sleep)
    assert helper.request(asset, helper.REPUTATION_ENDPOINT, {}) == {"ok": True}
    assert call.call_count == 2
    sleep.assert_called_once_with(0.25)


@pytest.mark.parametrize(
    ("failure", "count"),
    [
        (httpx2.ConnectError("offline"), helper.MAX_CONNECTION_ATTEMPTS),
        (httpx2.Response(503), helper.MAX_RESPONSE_ATTEMPTS),
        (
            httpx2.Response(200, headers={"grpc-status": "14"}),
            helper.MAX_RESPONSE_ATTEMPTS,
        ),
    ],
)
def test_retry_attempts_are_bounded(asset, monkeypatch, failure, count):
    call = (
        Mock(side_effect=failure)
        if isinstance(failure, Exception)
        else Mock(return_value=failure)
    )
    monkeypatch.setattr(helper, "make_request", call)
    monkeypatch.setattr(helper.time, "sleep", Mock())
    with pytest.raises(ActionFailure):
        helper.request(asset, helper.REPUTATION_ENDPOINT, {})
    assert call.call_count == count


def test_retry_deadline_prevents_another_attempt(asset, monkeypatch):
    call = Mock(side_effect=httpx2.ConnectError("offline"))
    monkeypatch.setattr(helper, "make_request", call)
    monkeypatch.setattr(
        helper.time, "monotonic", Mock(side_effect=[0.0, 0.0, 5.0, 5.0])
    )
    with pytest.raises(ActionFailure, match="retry budget"):
        helper.request(asset, helper.REPUTATION_ENDPOINT, {})
    assert call.call_count == 1


@pytest.mark.parametrize(
    "response",
    [
        httpx2.Response(400, json={"error": "bad request"}),
        httpx2.Response(200, headers={"grpc-status": "3"}, json={}),
        httpx2.Response(200, text="<html>proxy error</html>"),
        httpx2.Response(200, headers={"content-type": "application/json"}, text="{"),
        httpx2.Response(
            200, headers={"content-type": "application/json"}, content=b"\xff"
        ),
    ],
)
def test_permanent_failure_is_not_retried(asset, monkeypatch, response):
    call = Mock(return_value=response)
    monkeypatch.setattr(helper, "make_request", call)
    with pytest.raises(ActionFailure):
        helper.request(asset, helper.REPUTATION_ENDPOINT, {})
    call.assert_called_once()


def test_generic_mutating_requests_are_not_retried(asset, monkeypatch):
    call = Mock(side_effect=httpx2.ConnectError("offline"))
    monkeypatch.setattr(httpx2.Client, "request", call)
    with pytest.raises(ActionFailure, match="Talos request failed: offline"):
        talos_make_request(
            TalosMakeRequestParams(http_method="POST", endpoint="/test"), asset
        )
    call.assert_called_once()
