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
import os
import ssl
import tempfile
from datetime import UTC, datetime
from pathlib import Path

import certifi
import httpx2
from cryptography import x509
from soar_sdk.exceptions import ActionFailure

from .runtime import legacy_state

INVALID_CERTIFICATES = "invalid_certificates"
REVOKED_REASON = "SSLV3_ALERT_CERTIFICATE_REVOKED"
SUPPORT_CASE_MESSAGE = "Please open a SOAR Cloud support case for assistance."


def certificate_pem(asset):
    body = "".join(asset.certificate.split())
    return (
        "-----BEGIN CERTIFICATE-----\n"  # pragma: allowlist secret
        + "\n".join(body[i : i + 64] for i in range(0, len(body), 64))
        + "\n-----END CERTIFICATE-----\n"
    )


def load_certificate(asset):
    try:
        return x509.load_pem_x509_certificate(certificate_pem(asset).encode())
    except ValueError as exc:
        raise ActionFailure(
            f"Unable to load the Talos client certificate. {SUPPORT_CASE_MESSAGE}"
        ) from exc


def invalid_certificates(asset):
    invalid = asset.auth_state.get(INVALID_CERTIFICATES)
    if not isinstance(invalid, dict):
        old = legacy_state(asset).get(INVALID_CERTIFICATES)
        invalid = dict(old) if isinstance(old, dict) else {}
        asset.auth_state[INVALID_CERTIFICATES] = invalid
    return invalid


def format_datetime(value):
    return value.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def invalid_certificate_message(certificate, reason):
    serial = format(certificate.serial_number, "X")
    if reason == "expired":
        detail = f"is expired as of {format_datetime(certificate.not_valid_after_utc)}"
    elif reason == "not_yet_valid":
        detail = (
            f"is not valid until {format_datetime(certificate.not_valid_before_utc)}"
        )
    elif reason == "revoked":
        detail = "has been revoked"
    else:
        detail = "is known to be invalid"
    return f"Certificate serial number {serial} {detail}. {SUPPORT_CASE_MESSAGE}"


def remember_invalid_certificate(asset, certificate, reason):
    invalid = invalid_certificates(asset)
    invalid[format(certificate.serial_number, "X")] = {
        "reason": reason,
        "last_seen": format_datetime(datetime.now(UTC)),
        "not_before": format_datetime(certificate.not_valid_before_utc),
        "not_after": format_datetime(certificate.not_valid_after_utc),
    }
    asset.auth_state[INVALID_CERTIFICATES] = invalid


def certificate_preflight(asset):
    """Block invalid credentials locally, including failures remembered before SDK migration."""
    certificate = load_certificate(asset)
    now = datetime.now(UTC)
    serial = format(certificate.serial_number, "X")
    invalid = invalid_certificates(asset)
    known = invalid.get(serial)
    if isinstance(known, dict):
        reason = known.get("reason", "invalid")
        if reason == "not_yet_valid" and now >= certificate.not_valid_before_utc:
            del invalid[serial]
            asset.auth_state[INVALID_CERTIFICATES] = invalid
        else:
            raise ActionFailure(invalid_certificate_message(certificate, reason))
    reason = None
    if now > certificate.not_valid_after_utc:
        reason = "expired"
    elif now < certificate.not_valid_before_utc:
        reason = "not_yet_valid"
    if reason:
        remember_invalid_certificate(asset, certificate, reason)
        raise ActionFailure(invalid_certificate_message(certificate, reason))


def is_revoked_certificate_error(error):
    seen = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        if (
            isinstance(error, ssl.SSLError)
            and REVOKED_REASON
            in (str(getattr(error, "reason", "")) + " " + str(error)).upper()
        ):
            return True
        error = error.__cause__ or error.__context__
    return False


def raise_if_revoked(asset, error):
    if is_revoked_certificate_error(error):
        certificate = load_certificate(asset)
        remember_invalid_certificate(asset, certificate, "revoked")
        raise ActionFailure(
            invalid_certificate_message(certificate, "revoked")
        ) from error


def server_ssl_context(verify):
    """Preserve the CA selection used by legacy Talos's HTTPX client."""
    if not verify:
        return httpx2.create_ssl_context(verify=False)
    if cafile := os.environ.get("SSL_CERT_FILE"):
        return ssl.create_default_context(cafile=cafile)
    if capath := os.environ.get("SSL_CERT_DIR"):
        return ssl.create_default_context(capath=capath)
    return ssl.create_default_context(cafile=certifi.where())


def make_client(asset, verify_ssl=None):
    should_verify = asset.verify_server_cert if verify_ssl is None else verify_ssl
    key_body = "".join(asset.key.split())
    key_pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"  # pragma: allowlist secret
        + "\n".join(key_body[i : i + 64] for i in range(0, len(key_body), 64))
        + "\n-----END RSA PRIVATE KEY-----\n"  # pragma: allowlist secret
    )
    try:
        context = server_ssl_context(should_verify)
        with tempfile.TemporaryDirectory() as directory:
            cert_path = Path(directory) / "client.pem"
            key_path = Path(directory) / "client.key"
            cert_path.write_text(certificate_pem(asset))
            key_path.write_text(key_pem)
            context.load_cert_chain(str(cert_path), str(key_path))
        return context
    except (OSError, ValueError) as exc:
        raise ActionFailure(f"Unable to configure Talos mutual TLS: {exc}") from exc
