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
import ssl
from unittest.mock import Mock

import httpx2
import pytest
from soar_sdk.exceptions import ActionFailure

from src import helper
from src.actions import make_request as request_module
from src.app import create_cisco_talos_intelligence_app


@pytest.mark.parametrize(
    ("asset_verify", "override", "expected"),
    [
        (True, None, True),
        (False, None, False),
        (True, False, False),
        (False, True, True),
    ],
)
def test_mutual_tls_context_preserves_verification_setting(
    asset, asset_verify, override, expected
):
    asset.verify_server_cert = asset_verify
    context = helper.make_client(asset, verify_ssl=override)
    assert isinstance(context, ssl.SSLContext)
    assert context.check_hostname is expected
    assert context.verify_mode == (ssl.CERT_REQUIRED if expected else ssl.CERT_NONE)


def test_http2_client_constructs_with_real_credentials_and_sends_request(
    asset, monkeypatch
):
    # Keep the real HTTPX2 client/transport construction: missing h2 must fail here.
    # Stub only the network call so this regression test needs no live Talos asset.
    response = httpx2.Response(200, json={"ok": True})
    send = Mock(return_value=response)
    monkeypatch.setattr(httpx2.Client, "request", send)
    assert helper.make_request(asset, "/test", body={"probe": True}) is response
    send.assert_called_once_with(
        "POST",
        "https://soar-api.talos.cisco.com/test",
        headers=None,
        params=None,
        json={"probe": True},
        content=None,
    )


@pytest.mark.parametrize(
    ("status", "body"), [(200, {"results": []}), (403, {"error": "denied"})]
)
def test_reputation_http_response_handling(asset, monkeypatch, status, body):
    monkeypatch.setattr(
        helper, "make_request", Mock(return_value=httpx2.Response(status, json=body))
    )
    if status == 200:
        assert helper.request(asset, "/test", {}) == body
    else:
        with pytest.raises(ActionFailure, match="Status Code: 403"):
            helper.request(asset, "/test", {})


def test_generic_request_preserves_sdk_output(asset, monkeypatch):
    response = httpx2.Response(200, text='{"ok":true}')
    call = Mock(return_value=response)
    monkeypatch.setattr(request_module, "make_request", call)
    output = request_module.talos_make_request(
        request_module.TalosMakeRequestParams(
            http_method="POST", endpoint="/test", body='{"probe":true}'
        ),
        asset,
    )
    assert output.model_dump() == {"status_code": 200, "response_body": '{"ok":true}'}
    assert call.call_args.kwargs["body"] == {"probe": True}


@pytest.mark.parametrize(("params", "expected"), [({}, 5), ({"timeout": 2}, 2)])
def test_generic_request_uses_default_only_when_timeout_is_omitted(
    asset, monkeypatch, params, expected
):
    call = Mock(return_value=httpx2.Response(404, text="Not found"))
    monkeypatch.setattr(request_module, "make_request", call)
    app = create_cisco_talos_intelligence_app()
    action = app.get_actions()["make_request"]
    assert action({"http_method": "get", "endpoint": "/test", **params}, asset=asset)
    assert call.call_args.kwargs["timeout"] == expected
    assert call.call_args.kwargs["method"] == "GET"
    result = app.actions_manager.get_action_results()[-1]
    assert result.get_data() == [{"status_code": 404, "response_body": "Not found"}]


@pytest.mark.parametrize(
    ("params", "message"),
    [
        ({"timeout": 0}, "Timeout must be a positive"),
        ({"timeout": -1}, "Timeout must be a positive"),
        ({"http_method": "CUSTOM"}, "HTTP method must be one of"),
        (
            {"headers": '{"Accept": 1}'},
            "Headers must be a JSON object with string values",
        ),
    ],
)
def test_generic_request_rejects_invalid_inputs_before_sending(
    asset, monkeypatch, params, message
):
    call = Mock()
    monkeypatch.setattr(request_module, "make_request", call)
    app = create_cisco_talos_intelligence_app()
    action = app.get_actions()["make_request"]
    assert not action(
        {"http_method": "GET", "endpoint": "/test", **params}, asset=asset
    )
    assert message in app.actions_manager.get_action_results()[-1].get_message()
    call.assert_not_called()
