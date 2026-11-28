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

import certifi
import pytest
from soar_sdk.exceptions import ActionFailure

from src import certificates


def test_default_preserves_legacy_certifi_trust(asset, monkeypatch):
    call = Mock(wraps=ssl.create_default_context)
    monkeypatch.setattr(ssl, "create_default_context", call)
    context = certificates.make_client(asset)
    call.assert_called_once_with(cafile=certifi.where())
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname


def test_ssl_cert_file_is_loaded_with_client_credentials(asset, monkeypatch, tmp_path):
    bundle = tmp_path / "ca.pem"
    bundle.write_text(certificates.certificate_pem(asset))
    monkeypatch.setenv("SSL_CERT_FILE", str(bundle))
    call = Mock(wraps=ssl.create_default_context)
    monkeypatch.setattr(ssl, "create_default_context", call)
    context = certificates.make_client(asset)
    call.assert_called_once_with(cafile=str(bundle))
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname


def test_ssl_cert_dir_is_honored(asset, monkeypatch, tmp_path):
    monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path))
    call = Mock(wraps=ssl.create_default_context)
    monkeypatch.setattr(ssl, "create_default_context", call)
    assert certificates.make_client(asset).verify_mode == ssl.CERT_REQUIRED
    call.assert_called_once_with(capath=str(tmp_path))


def test_ssl_cert_file_takes_precedence_over_ssl_cert_dir(asset, monkeypatch, tmp_path):
    bundle = tmp_path / "ca.pem"
    bundle.write_text(certificates.certificate_pem(asset))
    monkeypatch.setenv("SSL_CERT_FILE", str(bundle))
    monkeypatch.setenv("SSL_CERT_DIR", "/missing/ca-dir")
    call = Mock(wraps=ssl.create_default_context)
    monkeypatch.setattr(ssl, "create_default_context", call)
    assert certificates.make_client(asset).verify_mode == ssl.CERT_REQUIRED
    call.assert_called_once_with(cafile=str(bundle))


def test_invalid_explicit_ssl_cert_file_does_not_fall_back(asset, monkeypatch):
    monkeypatch.setenv("SSL_CERT_FILE", "/missing/ca.pem")
    with pytest.raises(ActionFailure, match="mutual TLS"):
        certificates.make_client(asset)


@pytest.mark.parametrize("variable", ["REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"])
def test_requests_and_curl_ca_variables_are_ignored_as_in_legacy_talos(
    asset, monkeypatch, variable
):
    monkeypatch.setenv(variable, "/missing/ca.pem")
    call = Mock(wraps=ssl.create_default_context)
    monkeypatch.setattr(ssl, "create_default_context", call)
    assert certificates.make_client(asset).verify_mode == ssl.CERT_REQUIRED
    call.assert_called_once_with(cafile=certifi.where())


def test_explicit_verification_disable_ignores_ca_overrides(asset, monkeypatch):
    monkeypatch.setenv("SSL_CERT_FILE", "/missing/ca.pem")
    monkeypatch.setenv("SSL_CERT_DIR", "/missing/ca-dir")
    context = certificates.make_client(asset, verify_ssl=False)
    assert not context.check_hostname
    assert context.verify_mode == ssl.CERT_NONE
