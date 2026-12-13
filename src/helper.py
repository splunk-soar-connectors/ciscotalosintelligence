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
import ipaddress
import json
import re
import time
from urllib.parse import urlparse

import httpx2
from soar_sdk.exceptions import ActionFailure

from .certificates import certificate_preflight, make_client, raise_if_revoked
from .runtime import app_info, legacy_state

REPUTATION_ENDPOINT = "/Talos.Service.URS/QueryReputationV3"
TAXONOMY_ENDPOINT = "/Talos.Service.TTS/QueryTaxonomyCatalogs"
TAXONOMY_CACHE_KEY = "talos_taxonomy"
REQUEST_TIMEOUT = 5.0
MAX_CONNECTION_ATTEMPTS = 10
MAX_RESPONSE_ATTEMPTS = 3
RETRYABLE_GRPC_CODES = {"2", "4", "8", "9", "13", "14"}


def make_request(
    asset,
    endpoint,
    method="POST",
    headers=None,
    query=None,
    body=None,
    content=None,
    timeout=REQUEST_TIMEOUT,
    verify_ssl=None,
):
    certificate_preflight(asset)
    context = make_client(asset, verify_ssl=verify_ssl)
    try:
        with httpx2.Client(verify=context, http2=True, timeout=timeout) as client:
            return client.request(
                method.upper(),
                asset.base_url.rstrip("/") + "/" + endpoint.lstrip("/"),
                headers=headers,
                params=query,
                json=body,
                content=content,
            )
    except httpx2.TransportError as exc:
        raise_if_revoked(asset, exc)
        raise


def parse_response(response):
    if not 200 <= response.status_code < 399:
        raise ActionFailure(
            f"Error from server. Status Code: {response.status_code}. Data from server: {response.text}"
        )
    if response.headers.get("grpc-status", "0") != "0":
        raise ActionFailure(
            f"Talos returned grpc-status {response.headers['grpc-status']}: "
            f"{response.headers.get('grpc-message', 'Request failed')}"
        )
    if "json" not in response.headers.get("content-type", "").lower():
        raise ActionFailure(
            f"Status Code: {response.status_code}. Data from server: {response.text.strip()}"
        )
    try:
        data = response.json()
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ActionFailure(f"Unable to parse JSON response: {exc}") from exc
    if not isinstance(data, dict):
        raise ActionFailure("Talos returned an invalid JSON response object.")
    return data


def request(asset, endpoint, payload):
    """Cap attempts and start retries only within the retry budget."""
    deadline = time.monotonic() + REQUEST_TIMEOUT
    connection_attempts = 0
    response_attempts = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ActionFailure("Talos request exceeded its five-second retry budget.")
        try:
            response = make_request(asset, endpoint, body=payload, timeout=remaining)
        except httpx2.TransportError as exc:
            connection_attempts += 1
            if connection_attempts >= MAX_CONNECTION_ATTEMPTS:
                raise ActionFailure(f"Error connecting to Talos: {exc}") from exc
            delay = 0.25 * 2 ** (connection_attempts - 1)
        else:
            retryable = (
                response.status_code == 503
                or response.headers.get("grpc-status", "0") in RETRYABLE_GRPC_CODES
            )
            if not retryable:
                return parse_response(response)
            response_attempts += 1
            if response_attempts >= MAX_RESPONSE_ATTEMPTS:
                raise ActionFailure(
                    f"Talos request failed after {response_attempts} response attempts: "
                    f"HTTP {response.status_code}, grpc-status {response.headers.get('grpc-status', '0')}."
                )
            delay = 0.25 * 2 ** (response_attempts - 1)
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(delay, remaining))


def taxonomy_version(value):
    if isinstance(value, bool) or not (
        isinstance(value, int) or (isinstance(value, str) and value.isdecimal())
    ):
        raise ActionFailure("Talos response has no valid taxonomy version.")
    return int(value)


def cached_taxonomy(asset):
    try:
        cached = asset.cache_state[TAXONOMY_CACHE_KEY]
    except KeyError:
        cached = None
        old = legacy_state(asset)
        catalog = old.get("taxonomy")
        if isinstance(catalog, dict) and isinstance(catalog.get("taxonomies"), dict):
            cached = {
                "version": old.get("taxonomy_version"),
                "taxonomies": catalog["taxonomies"],
            }
    if isinstance(cached, dict) and isinstance(cached.get("taxonomies"), dict):
        try:
            version = taxonomy_version(cached.get("version"))
        except ActionFailure:
            return None
        return {"version": version, "taxonomies": cached["taxonomies"]}
    return None


def fetch_taxonomy(asset, metadata, *, refresh=False):
    if not refresh and (cached := cached_taxonomy(asset)) is not None:
        if TAXONOMY_CACHE_KEY not in asset.cache_state:
            asset.cache_state[TAXONOMY_CACHE_KEY] = cached
        return cached
    response = request(asset, TAXONOMY_ENDPOINT, {"app_info": metadata})
    try:
        taxonomies = response["catalogs"]["2"]["taxonomies"]
    except (KeyError, TypeError) as exc:
        raise ActionFailure("Talos returned an invalid taxonomy catalog.") from exc
    if not isinstance(taxonomies, dict):
        raise ActionFailure("Talos returned an invalid taxonomy catalog.")
    cached = {
        "version": taxonomy_version(response.get("version")),
        "taxonomies": taxonomies,
    }
    asset.cache_state[TAXONOMY_CACHE_KEY] = cached
    return cached


def reputation_tags(response):
    try:
        results = response["results"]
        if not isinstance(results, list) or not results:
            raise ValueError("No reputation results returned")
        tags = []
        for result in results:
            url_results = result["results"]
            if not isinstance(url_results, list) or not url_results:
                raise ValueError("No reputation results returned")
            for url_result in url_results:
                context_tags = url_result["context_tags"]
                if not isinstance(context_tags, list) or any(
                    not isinstance(tag, dict)
                    or "taxonomy_id" not in tag
                    or "taxonomy_entry_id" not in tag
                    for tag in context_tags
                ):
                    raise ValueError("Invalid reputation context tags")
                tags.extend(context_tags)
    except (KeyError, TypeError, ValueError) as exc:
        raise ActionFailure(
            "Talos returned missing or invalid reputation results."
        ) from exc
    return tags


def classify_tags(taxonomy, tags):
    threat_level = ""
    threat_categories = []
    aup_categories = []
    for tag in tags:
        tax_id, entry_id = str(tag["taxonomy_id"]), str(tag["taxonomy_entry_id"])
        tax = taxonomy.get(tax_id)
        if tax is None:
            continue
        if not isinstance(tax, dict):
            raise ActionFailure(f"Talos returned an invalid taxonomy {tax_id}.")
        if not tax.get("is_avail"):
            continue
        try:
            category = tax["name"]["en-us"]["text"]
            name = tax["entries"][entry_id]["name"]["en-us"]["text"]
            if not isinstance(category, str) or not isinstance(name, str):
                raise TypeError("Category names must be strings")
        except (KeyError, TypeError) as exc:
            raise ActionFailure(
                f"Talos taxonomy has no usable entry {tax_id}/{entry_id}."
            ) from exc
        if category == "Threat Levels":
            threat_level = name
        elif category == "Threat Categories":
            threat_categories.append(name)
        elif category == "Acceptable Use Policy Categories":
            aup_categories.append(name)
    return {
        "Threat_Level": threat_level,
        "Threat_Categories": ", ".join(dict.fromkeys(threat_categories)),
        "AUP": ", ".join(dict.fromkeys(aup_categories)),
    }


def reputation(asset, observable, kind):
    if kind == "ip":
        try:
            address = ipaddress.ip_address(observable)
        except ValueError as exc:
            raise ActionFailure(
                f"{observable} is not a valid IPv4 or IPv6 address. Perhaps you meant to use the 'domain reputation' or 'url reputation' action instead of 'ip reputation'?"
            ) from exc
        encoded = (
            {"ipv4_addr": int(address)}
            if address.version == 4
            else {"ipv6_addr": address.packed.hex()}
        )
        urls = {"endpoint": [encoded]}
    elif kind == "domain":
        if not re.match(
            r"^(?!-)([A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,}$", observable
        ):
            raise ActionFailure(
                f"{observable} is not a valid domain name. Perhaps you meant to use the 'ip reputation' or 'url reputation' action instead of 'domain reputation'?"
            )
        urls = [{"raw_url": observable}]
    else:
        invalid_url_message = f"{observable} is not a valid URL. Perhaps you meant to use the 'ip reputation' or 'domain reputation' action instead of 'url reputation'?"
        try:
            parsed = urlparse(observable)
        except ValueError as exc:
            raise ActionFailure(invalid_url_message) from exc
        if not (parsed.scheme and parsed.netloc):
            raise ActionFailure(invalid_url_message)
        urls = [{"raw_url": observable}]

    metadata = app_info(asset)
    catalog = fetch_taxonomy(asset, metadata)
    response = request(asset, REPUTATION_ENDPOINT, {"urls": urls, "app_info": metadata})
    tags = reputation_tags(response)
    version = taxonomy_version(response.get("taxonomy_map_version"))
    if version > catalog["version"]:
        catalog = fetch_taxonomy(asset, metadata, refresh=True)
        if version > catalog["version"]:
            raise ActionFailure(
                "Talos taxonomy catalog is older than the reputation map."
            )
    return {"Observable": observable, **classify_tags(catalog["taxonomies"], tags)}
