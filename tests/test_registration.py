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
from importlib import import_module
from unittest.mock import Mock

import pytest
from soar_sdk.exceptions import ActionFailure

from src import helper
from src.app import app, create_cisco_talos_intelligence_app
from src.test_connectivity import run_test_connectivity

EXPECTED_ACTIONS = {
    "test_connectivity",
    "domain_reputation",
    "ip_reputation",
    "url_reputation",
    "make_request",
}


def test_factory_registers_all_actions_independently():
    other = create_cisco_talos_intelligence_app()
    assert set(app.get_actions()) == EXPECTED_ACTIONS
    assert set(other.get_actions()) == EXPECTED_ACTIONS
    for identifier in EXPECTED_ACTIONS:
        first = app.get_actions()[identifier]
        second = other.get_actions()[identifier]
        assert first is not second
        assert first.meta.identifier == identifier
        assert first.meta.action == identifier.replace("_", " ")
        assert first.meta.read_only == (identifier != "make_request")


@pytest.mark.parametrize(
    ("kind", "observable", "cef_types"),
    [
        ("domain", "example.com", ["domain"]),
        ("ip", "192.0.2.1", ["ip", "ipv6"]),
        ("url", "https://example.com", ["url"]),
    ],
)
def test_registered_reputation_actions_preserve_parameter_and_result_contract(
    asset, monkeypatch, kind, observable, cef_types
):
    module = import_module(f"src.actions.{kind}_reputation")
    registered = app.get_actions()[f"{kind}_reputation"]
    parameter = registered.meta.model_dump()["parameters"][kind]
    assert parameter["contains"] == cef_types
    params = registered.params_class(**{kind: observable})
    result = {
        "Observable": observable,
        "Threat_Level": "Favorable",
        "Threat_Categories": "",
        "AUP": "",
    }
    call = Mock(return_value=result)
    monkeypatch.setattr(module, "reputation", call)
    soar = Mock()
    output = getattr(module, f"{kind}_reputation")(params, soar, asset)
    assert output.model_dump() == result
    call.assert_called_once_with(asset, observable, kind)
    message = f"{observable} has a Favorable threat level"
    soar.set_message.assert_called_once_with(message)
    assert soar.set_summary.call_args.args[0].model_dump() == {"message": message}


@pytest.mark.parametrize("probe_succeeds", [True, False])
def test_connectivity_preserves_talos_probe(
    asset, backend, monkeypatch, probe_succeeds
):
    module = import_module("src.test_connectivity")
    legacy_catalog = {"version": 3, "taxonomies": {}}
    backend.save_state(
        {"taxonomy": {"taxonomies": {}}, "taxonomy_version": legacy_catalog["version"]}
    )
    assert helper.cached_taxonomy(asset) == legacy_catalog
    asset.auth_state["invalid_certificates"] = {"1": {"reason": "revoked"}}
    call = Mock(
        side_effect=None if probe_succeeds else ActionFailure("Talos unavailable")
    )
    monkeypatch.setattr(module, "request", call)
    soar = Mock()
    if probe_succeeds:
        run_test_connectivity(soar, asset)
        assert helper.cached_taxonomy(asset) is None
        assert backend.load_state()["taxonomy_version"] == 3
    else:
        with pytest.raises(ActionFailure, match="Talos unavailable"):
            run_test_connectivity(soar, asset)
        assert helper.cached_taxonomy(asset) == legacy_catalog
    assert asset.auth_state["invalid_certificates"] == {"1": {"reason": "revoked"}}
    assert call.call_args.args[1] == "/Talos.Service.URS/QueryReputationV3"
    payload = call.call_args.args[2]
    assert payload["urls"] == [{"raw_url": "cisco.com"}]
    assert payload["app_info"]["perf_testing"] is True


@pytest.mark.parametrize(
    ("kind", "observable"),
    [("domain", "example.com"), ("ip", "192.0.2.1"), ("url", "https://example.com")],
)
def test_sdk_emits_legacy_summary_and_data_on_success_only(
    asset, monkeypatch, kind, observable
):
    application = create_cisco_talos_intelligence_app()
    module = import_module(f"src.actions.{kind}_reputation")
    result = {
        "Observable": observable,
        "Threat_Level": "Favorable",
        "Threat_Categories": "",
        "AUP": "",
    }
    call = Mock(side_effect=[result, ActionFailure("Talos unavailable")])
    monkeypatch.setattr(module, "reputation", call)
    action = application.get_actions()[f"{kind}_reputation"]
    metadata = action.meta.model_dump()
    assert any(
        field["data_path"] == "action_result.summary.message"
        for field in metadata["output"]
    )
    params = action.params_class(**{kind: observable})
    assert action(params, asset=asset)
    success = application.actions_manager.get_action_results()[-1]
    message = f"{observable} has a Favorable threat level"
    assert success.get_summary() == {"message": message}
    assert success.get_data() == [result]
    assert success.get_message() == message
    assert not action(params, asset=asset)
    failure = application.actions_manager.get_action_results()[-1]
    assert failure.get_param() == {kind: observable}
    assert not failure.get_data()
    assert not failure.get_summary()
    assert "Talos unavailable" in failure.get_message()


@pytest.mark.parametrize(
    ("kind", "observable"), [("ip", "bad"), ("domain", "a/b"), ("url", "example.com")]
)
def test_reputation_validation_preserves_failed_indicator(asset, kind, observable):
    application = create_cisco_talos_intelligence_app()
    action = application.get_actions()[f"{kind}_reputation"]
    assert not action(action.params_class(**{kind: observable}), asset=asset)
    failure = application.actions_manager.get_action_results()[-1]
    assert failure.get_param() == {kind: observable}
    assert failure.get_message().startswith(f"{observable} is not a valid")
