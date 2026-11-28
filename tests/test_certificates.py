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
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import httpx2
import pytest
from soar_sdk.exceptions import ActionFailure

from src import certificates, helper


@pytest.mark.parametrize(
    ("before", "after", "reason", "message"),
    [(-2, -1, "expired", "expired as of"), (1, 2, "not_yet_valid", "not valid until")],
)
def test_invalid_certificates_fail_locally_and_are_remembered(
    asset_factory, monkeypatch, before, after, reason, message
):
    now = datetime.now(UTC)
    asset = asset_factory(
        not_before=now + timedelta(days=before), not_after=now + timedelta(days=after)
    )
    call = Mock()
    monkeypatch.setattr(httpx2, "Client", call)
    for _ in range(2):
        with pytest.raises(ActionFailure, match=message):
            helper.make_request(asset, "/test")
    assert asset.auth_state["invalid_certificates"]["1"]["reason"] == reason
    call.assert_not_called()


def test_pre_sdk_revocation_is_migrated_before_network_request(
    asset, backend, monkeypatch
):
    backend.save_state(
        {"invalid_certificates": {"1": {"reason": "revoked"}}, "unrelated": "keep"}
    )
    call = Mock()
    monkeypatch.setattr(httpx2, "Client", call)
    with pytest.raises(ActionFailure, match="has been revoked"):
        helper.make_request(asset, "/test")
    assert asset.auth_state["invalid_certificates"]["1"]["reason"] == "revoked"
    assert backend.load_state()["unrelated"] == "keep"
    call.assert_not_called()


def test_future_certificate_is_rechecked_when_valid(asset_factory, monkeypatch):
    now = datetime.now(UTC)
    asset = asset_factory(
        not_before=now + timedelta(hours=1), not_after=now + timedelta(days=1)
    )
    with pytest.raises(ActionFailure, match="not valid until"):
        certificates.certificate_preflight(asset)
    clock = Mock(wraps=datetime)
    clock.now.return_value = now + timedelta(hours=2)
    monkeypatch.setattr(certificates, "datetime", clock)
    certificates.certificate_preflight(asset)
    assert asset.auth_state["invalid_certificates"] == {}


def test_certificate_replacement_does_not_inherit_revocation(asset, asset_factory):
    certificates.remember_invalid_certificate(
        asset, certificates.load_certificate(asset), "revoked"
    )
    replacement = asset_factory(serial=2)
    certificates.certificate_preflight(replacement)
    with pytest.raises(ActionFailure, match="has been revoked"):
        certificates.certificate_preflight(asset)


def test_nested_ssl_revocation_is_remembered_without_retries(asset, monkeypatch):
    error = httpx2.ConnectError("TLS handshake failed")
    error.__cause__ = ssl.SSLError("SSLV3_ALERT_CERTIFICATE_REVOKED")
    call = Mock(side_effect=error)
    monkeypatch.setattr(httpx2.Client, "request", call)
    for _ in range(2):
        with pytest.raises(ActionFailure, match="has been revoked"):
            helper.request(asset, helper.REPUTATION_ENDPOINT, {})
    call.assert_called_once()
    assert asset.auth_state["invalid_certificates"]["1"]["reason"] == "revoked"


def test_ssl_error_cycle_is_safe():
    error = RuntimeError("unrelated")
    error.__cause__ = error
    assert not certificates.is_revoked_certificate_error(error)


def test_malformed_certificate_has_support_guidance(asset):
    asset.certificate = "invalid"
    with pytest.raises(ActionFailure, match=r"Unable to load.*support case"):
        helper.make_request(asset, "/test")


def test_disabled_server_verification_does_not_allow_expired_client_certificate(
    asset_factory,
):
    now = datetime.now(UTC)
    asset = asset_factory(
        not_before=now - timedelta(days=2), not_after=now - timedelta(days=1)
    )
    asset.verify_server_cert = False
    with pytest.raises(ActionFailure, match="expired"):
        helper.make_request(asset, "/test", verify_ssl=False)
