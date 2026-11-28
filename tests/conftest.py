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
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from soar_sdk.actions_manager import ActionsManager
from soar_sdk.asset_state import AssetState

from src.asset import Asset

CA_VARIABLES = ("SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")


@pytest.fixture(autouse=True)
def clean_ca_environment(monkeypatch):
    for name in CA_VARIABLES:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(scope="session")
def private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def backend():
    manager = ActionsManager()
    manager.get_product_installation_id = Mock(return_value="installation-uuid")
    manager.get_app_json = Mock(return_value={"app_version": "2.0.0"})
    return manager


@pytest.fixture
def asset_factory(private_key, backend):
    def create(*, not_before=None, not_after=None, serial=1, manager=None):
        now = datetime.now(UTC)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Talos test")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(private_key.public_key())
            .serial_number(serial)
            .not_valid_before(not_before or now - timedelta(days=1))
            .not_valid_after(not_after or now + timedelta(days=1))
            .sign(private_key, hashes.SHA256())
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        key_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ).decode()
        asset = Asset(
            certificate="".join(cert_pem.splitlines()[1:-1]),
            key="".join(key_pem.splitlines()[1:-1]),
        )
        manager = backend if manager is None else manager
        # Exercise SDK state adapters with the local backend; encryption itself is SDK-owned.
        asset._auth_state = AssetState(manager, "auth", "42", encrypted=False)
        asset._cache_state = AssetState(manager, "cache", "42", encrypted=False)
        return asset

    return create


@pytest.fixture
def asset(asset_factory):
    return asset_factory()
