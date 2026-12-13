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

import pytest
from soar_sdk.exceptions import ActionFailure

from src import helper


def catalog(version=1):
    taxonomies = {}
    for number, category, name in [
        (1, "Threat Levels", "Favorable"),
        (2, "Threat Categories", "Malware"),
        (3, "Acceptable Use Policy Categories", "Business"),
    ]:
        taxonomies[str(number)] = {
            "is_avail": True,
            "name": {"en-us": {"text": category}},
            "entries": {"1": {"name": {"en-us": {"text": name}}}},
        }
    return {"version": version, "catalogs": {"2": {"taxonomies": taxonomies}}}


def response(version=1, tags=None):
    if tags is None:
        tags = [{"taxonomy_id": 1, "taxonomy_entry_id": 1}]
    return {
        "taxonomy_map_version": version,
        "results": [{"results": [{"context_tags": tags}]}],
    }


def test_taxonomy_cached_and_refreshed_when_map_changes(asset, monkeypatch):
    updated = catalog(2)
    updated["catalogs"]["2"]["taxonomies"]["1"]["entries"]["2"] = {
        "name": {"en-us": {"text": "Untrusted"}}
    }
    call = Mock(
        side_effect=[
            catalog(),
            response(),
            response(2, [{"taxonomy_id": 1, "taxonomy_entry_id": 2}]),
            updated,
        ]
    )
    monkeypatch.setattr(helper, "request", call)
    assert (
        helper.reputation(asset, "example.com", "domain")["Threat_Level"] == "Favorable"
    )
    assert (
        helper.reputation(asset, "example.com", "domain")["Threat_Level"] == "Untrusted"
    )
    assert [c.args[1] for c in call.call_args_list] == [
        helper.TAXONOMY_ENDPOINT,
        helper.REPUTATION_ENDPOINT,
        helper.REPUTATION_ENDPOINT,
        helper.TAXONOMY_ENDPOINT,
    ]
    assert asset.cache_state["talos_taxonomy"]["version"] == 2


def test_legacy_catalog_migrates_without_extra_network_call(
    asset, backend, monkeypatch
):
    old = {
        "taxonomy": catalog()["catalogs"]["2"],
        "taxonomy_version": 1,
        "unrelated": "keep",
    }
    backend.save_state(old)
    call = Mock(return_value=response())
    monkeypatch.setattr(helper, "request", call)
    assert (
        helper.reputation(asset, "example.com", "domain")["Threat_Level"] == "Favorable"
    )
    call.assert_called_once()
    assert call.call_args.args[1] == helper.REPUTATION_ENDPOINT
    assert asset.cache_state["talos_taxonomy"]["version"] == 1
    assert backend.load_state()["unrelated"] == "keep"
    assert backend.load_state()["taxonomy"] == old["taxonomy"]


def test_legacy_catalog_still_refreshes_for_newer_map(asset, backend, monkeypatch):
    backend.save_state({"taxonomy": catalog()["catalogs"]["2"], "taxonomy_version": 1})
    call = Mock(side_effect=[response(2), catalog(2)])
    monkeypatch.setattr(helper, "request", call)
    assert (
        helper.reputation(asset, "example.com", "domain")["Threat_Level"] == "Favorable"
    )
    assert [c.args[1] for c in call.call_args_list] == [
        helper.REPUTATION_ENDPOINT,
        helper.TAXONOMY_ENDPOINT,
    ]


def test_still_stale_catalog_fails_clearly(asset, monkeypatch):
    monkeypatch.setattr(
        helper, "request", Mock(side_effect=[catalog(), response(2), catalog()])
    )
    with pytest.raises(ActionFailure, match="older than the reputation map"):
        helper.reputation(asset, "example.com", "domain")


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"version": 1, "catalogs": []},
        {"version": 1, "catalogs": {"2": {"taxonomies": []}}},
        {"catalogs": {"2": {"taxonomies": {}}}},
    ],
)
def test_malformed_catalog_has_clear_error_and_is_not_cached(asset, monkeypatch, bad):
    monkeypatch.setattr(helper, "request", Mock(return_value=bad))
    with pytest.raises(ActionFailure, match=r"taxonomy catalog|taxonomy version"):
        helper.reputation(asset, "example.com", "domain")
    assert "talos_taxonomy" not in asset.cache_state


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"results": []},
        {"results": None},
        {"results": [{}]},
        {"results": [{"results": []}]},
        {"results": [{"results": [{"context_tags": None}]}]},
    ],
)
def test_missing_results_never_become_blank_success(asset, monkeypatch, bad):
    monkeypatch.setattr(helper, "request", Mock(side_effect=[catalog(), bad]))
    with pytest.raises(ActionFailure, match="reputation results"):
        helper.reputation(asset, "example.com", "domain")


def test_valid_empty_tags_remain_unclassified(asset, monkeypatch):
    monkeypatch.setattr(
        helper, "request", Mock(side_effect=[catalog(), response(tags=[])])
    )
    assert helper.reputation(asset, "example.com", "domain") == {
        "Observable": "example.com",
        "Threat_Level": "",
        "Threat_Categories": "",
        "AUP": "",
    }


def test_repeated_categories_are_distinct_and_ordered(asset, monkeypatch):
    tags = [{"taxonomy_id": n, "taxonomy_entry_id": 1} for n in [1, 2, 3, 2, 3]]
    monkeypatch.setattr(
        helper, "request", Mock(side_effect=[catalog(), response(tags=tags)])
    )
    result = helper.reputation(asset, "example.com", "domain")
    assert result["Threat_Categories"] == "Malware"
    assert result["AUP"] == "Business"


def test_missing_taxonomy_entry_has_actionable_error(asset, monkeypatch):
    monkeypatch.setattr(
        helper,
        "request",
        Mock(
            side_effect=[
                catalog(),
                response(tags=[{"taxonomy_id": 1, "taxonomy_entry_id": 999}]),
            ]
        ),
    )
    with pytest.raises(ActionFailure, match="no usable entry 1/999"):
        helper.reputation(asset, "example.com", "domain")


@pytest.mark.parametrize(
    ("observable", "kind", "urls"),
    [
        ("192.0.2.1", "ip", {"endpoint": [{"ipv4_addr": 3221225985}]}),
        (
            "2001:db8::1",
            "ip",
            {"endpoint": [{"ipv6_addr": "20010db8000000000000000000000001"}]},
        ),
        ("https://example.com/a", "url", [{"raw_url": "https://example.com/a"}]),
    ],
)
def test_observable_encoding_is_unchanged(asset, monkeypatch, observable, kind, urls):
    call = Mock(side_effect=[catalog(), response()])
    monkeypatch.setattr(helper, "request", call)
    helper.reputation(asset, observable, kind)
    assert call.call_args.args[2]["urls"] == urls


@pytest.mark.parametrize(
    ("observable", "kind"), [("bad", "ip"), ("a/b", "domain"), ("example.com", "url")]
)
def test_invalid_observable_never_calls_talos(asset, monkeypatch, observable, kind):
    call = Mock()
    monkeypatch.setattr(helper, "request", call)
    with pytest.raises(ActionFailure, match="not a valid"):
        helper.reputation(asset, observable, kind)
    call.assert_not_called()
