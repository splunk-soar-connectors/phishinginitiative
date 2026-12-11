# Copyright (c) 2017-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.

import json
from unittest.mock import MagicMock

import httpx2
import pytest
from soar_sdk.exceptions import ActionFailure

from src import helpers
from src.actions.make_request import (
    PhishingInitiativeMakeRequestParams,
    http_action,
)
from src.actions.url_reputation import UrlReputationParams, url_reputation
from src.app import create_phishinginitiative_app
from src.asset import Asset

API_KEY = "test-api-key"  # pragma: allowlist secret
BASE_URL = "https://phishing-initiative.eu"
LOOKUP_OK = [{"tag": -1, "tag_label": "not submitted", "url": "https://example.com"}]


@pytest.fixture
def asset() -> Asset:
    return Asset.model_construct(base_url=BASE_URL, api_key=API_KEY)


def _install_transport(monkeypatch, handler) -> dict:
    real_client = httpx2.Client
    captured: dict = {}

    def factory(**kwargs):
        captured.update(kwargs)
        return real_client(transport=httpx2.MockTransport(handler), **kwargs)

    monkeypatch.setattr(httpx2, "Client", factory)
    return captured


def _make_request_params(**overrides) -> PhishingInitiativeMakeRequestParams:
    values = {"http_method": "GET", "endpoint": "/api/v1/urls/lookup/"}
    values.update(overrides)
    return PhishingInitiativeMakeRequestParams(**values)


def test_lookup_request_shape(monkeypatch, asset):
    seen = {}

    def handler(request):
        seen["url"] = request.url
        seen["auth"] = request.headers.get("Authorization")
        return httpx2.Response(200, json=LOOKUP_OK)

    captured = _install_transport(monkeypatch, handler)
    result = helpers.make_rest_call(asset, "https://example.com")

    assert result == LOOKUP_OK
    assert seen["url"].path == "/api/v1/urls/lookup"
    assert seen["url"].params["url"] == "https://example.com"
    assert seen["auth"] == f"Token {API_KEY}"
    assert captured["verify"] is True
    assert captured["timeout"] == 30
    assert captured["follow_redirects"] is True


def test_base_url_trailing_slash_is_ignored(monkeypatch, asset):
    asset.base_url = f"{BASE_URL}/"
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        return httpx2.Response(200, json=LOOKUP_OK)

    _install_transport(monkeypatch, handler)
    helpers.make_rest_call(asset, "https://example.com")

    assert seen["url"].startswith(f"{BASE_URL}/api/v1/urls/lookup?")


def test_api_error_message(monkeypatch, asset):
    _install_transport(
        monkeypatch,
        lambda request: httpx2.Response(
            401, json={"status": 401, "message": "Unauthorized"}
        ),
    )
    with pytest.raises(ActionFailure) as exc:
        helpers.make_rest_call(asset, "https://example.com")
    assert exc.value.message == (
        'API failed, Status code: 401, Detail: "status": 401, "message": "Unauthorized"'
    )


def test_non_json_response_message(monkeypatch, asset):
    _install_transport(
        monkeypatch, lambda request: httpx2.Response(502, text="bad gateway")
    )
    with pytest.raises(ActionFailure) as exc:
        helpers.make_rest_call(asset, "https://example.com")
    assert exc.value.message == ("bad gatewayExpecting value: line 1 column 1 (char 0)")


def test_connection_error_message(monkeypatch, asset):
    def handler(request):
        raise httpx2.ConnectError("boom", request=request)

    _install_transport(monkeypatch, handler)
    with pytest.raises(ActionFailure) as exc:
        helpers.make_rest_call(asset, "https://example.com")
    assert exc.value.message == "Error connecting to server. Error: boom"


def test_ca_bundle_env_is_used(monkeypatch, tmp_path):
    monkeypatch.delenv("CURL_CA_BUNDLE", raising=False)
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(tmp_path))
    created = {}

    def fake_context(**kwargs):
        created.update(kwargs)
        return "context"

    monkeypatch.setattr(helpers.ssl, "create_default_context", fake_context)

    assert helpers.get_tls_verification() == "context"
    assert created == {"capath": str(tmp_path)}
    assert helpers.get_tls_verification(False) is False


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        ("https://example.com", "https://example.com"),
        ("  https://example.com  ", "https://example.com"),
        ("hxxps://example[.]com", "https://example.com"),
        ("hxxp://example(dot)com", "http://example.com"),
        ("HTTPS[:]//example[.]com", "https://example.com"),
    ],
)
def test_url_reputation_normalizes_input(monkeypatch, asset, given, expected):
    seen = {}

    def handler(request):
        seen["url"] = request.url.params["url"]
        return httpx2.Response(200, json=LOOKUP_OK)

    _install_transport(monkeypatch, handler)
    soar = MagicMock()
    output = url_reputation(UrlReputationParams(url=given), soar, asset)

    assert seen["url"] == expected
    assert output.tag_label == "not submitted"
    assert soar.set_summary.call_args.args[0].tag_label == "not submitted"
    soar.set_message.assert_called_once_with("Tag label: not submitted")


@pytest.mark.parametrize(
    "given",
    ["www.splunk.com", "10.1.19.150", "ftp://example.com", "https://", "http://[bad"],
)
def test_url_reputation_rejects_invalid_url(monkeypatch, asset, given):
    _install_transport(
        monkeypatch, lambda request: httpx2.Response(200, json=LOOKUP_OK)
    )
    result = url_reputation(UrlReputationParams(url=given), MagicMock(), asset)

    assert result.get_status() is False
    assert result.get_message() == (
        "Action failure in url reputation: Parameter 'url' must be a valid HTTP(S) URL"
    )
    assert result.get_param()["url"] == given


@pytest.mark.parametrize("payload", [[], {}, ["text"], None])
def test_url_reputation_unexpected_response(monkeypatch, asset, payload):
    _install_transport(
        monkeypatch,
        lambda request: httpx2.Response(200, content=json.dumps(payload)),
    )
    result = url_reputation(
        UrlReputationParams(url="https://example.com"), MagicMock(), asset
    )

    assert result.get_status() is False
    assert result.get_message() == (
        "Action failure in url reputation: Response not in the expected format"
    )


def test_url_reputation_api_failure_keeps_param(monkeypatch, asset):
    _install_transport(
        monkeypatch,
        lambda request: httpx2.Response(
            401, json={"status": 401, "message": "Unauthorized"}
        ),
    )
    result = url_reputation(
        UrlReputationParams(url="https://example.com"), MagicMock(), asset
    )

    assert result.get_status() is False
    assert result.get_message().startswith(
        "Action failure in url reputation: API failed"
    )
    assert result.get_param()["url"] == "https://example.com"


def test_make_request_returns_status_and_body(monkeypatch, asset):
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["method"] = request.method
        return httpx2.Response(200, text="payload")

    captured = _install_transport(monkeypatch, handler)
    output = http_action(
        _make_request_params(query_parameters='{"url": "https://example.com"}'), asset
    )

    assert output.status_code == 200
    assert output.response_body == "payload"
    assert seen["method"] == "GET"
    assert seen["url"].startswith(f"{BASE_URL}/api/v1/urls/lookup/?url=")
    assert captured["verify"] is True


def test_make_request_http_error_is_not_a_failure(monkeypatch, asset):
    _install_transport(monkeypatch, lambda request: httpx2.Response(404, text="nope"))
    output = http_action(_make_request_params(endpoint="/api/v1/doesnotexist"), asset)

    assert output.status_code == 404
    assert output.response_body == "nope"


def test_make_request_does_not_follow_redirects(monkeypatch, asset):
    def handler(request):
        return httpx2.Response(301, headers={"Location": "/elsewhere"}, text="moved")

    _install_transport(monkeypatch, handler)
    output = http_action(_make_request_params(endpoint="/api/v1/urls/lookup"), asset)

    assert output.status_code == 301


@pytest.mark.parametrize(
    "header_name", ["Authorization", "authorization", "AUTHORIZATION"]
)
def test_make_request_user_authorization_is_replaced(monkeypatch, asset, header_name):
    seen = {}

    def handler(request):
        seen["auth"] = request.headers.get_list("Authorization")
        seen["accept"] = request.headers.get("Accept")
        return httpx2.Response(200, text="ok")

    _install_transport(monkeypatch, handler)
    http_action(
        _make_request_params(
            headers=json.dumps({header_name: "Token wrong", "Accept": "text/plain"})
        ),
        asset,
    )

    assert seen["auth"] == [f"Token {API_KEY}"]
    assert seen["accept"] == "text/plain"


@pytest.mark.parametrize(
    "query", ["url=https://example.com", "?url=https://example.com"]
)
def test_make_request_raw_query_string(monkeypatch, asset, query):
    seen = {}

    def handler(request):
        seen["params"] = dict(request.url.params)
        return httpx2.Response(200, text="ok")

    _install_transport(monkeypatch, handler)
    http_action(_make_request_params(query_parameters=query), asset)

    assert seen["params"] == {"url": "https://example.com"}


def test_make_request_json_body_is_sent(monkeypatch, asset):
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return httpx2.Response(200, text="ok")

    _install_transport(monkeypatch, handler)
    http_action(_make_request_params(http_method="POST", body='{"a": 1}'), asset)

    assert seen["body"] == {"a": 1}


def test_make_request_verify_ssl_flag(monkeypatch, asset):
    captured = _install_transport(
        monkeypatch, lambda r: httpx2.Response(200, text="ok")
    )
    http_action(_make_request_params(verify_ssl=False), asset)

    assert captured["verify"] is False


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        (
            {"endpoint": f"{BASE_URL}/api/v1/urls/lookup"},
            f"Invalid endpoint: {BASE_URL}/api/v1/urls/lookup. Do not include the base URL.",
        ),
        ({"headers": "not-json"}, "The 'headers' parameter must be valid JSON"),
        ({"headers": '["a"]'}, "The 'headers' parameter must be a JSON object"),
        ({"headers": '{"X": 1}'}, "The value of header 'X' must be a string"),
        (
            {"query_parameters": "[1, 2]"},
            "The 'query_parameters' parameter must be a JSON object or a raw query string",
        ),
        ({"body": "not-json"}, "The 'body' parameter must be valid JSON"),
    ],
)
def test_make_request_validation_failures_keep_param(
    monkeypatch, asset, overrides, message
):
    _install_transport(monkeypatch, lambda request: httpx2.Response(200, text="ok"))
    params = _make_request_params(**overrides)
    result = http_action(params, asset)

    assert result.get_status() is False
    assert result.get_message() == f"Action failure in make request: {message}"
    assert result.get_param()["endpoint"] == params.endpoint


def test_make_request_connection_error(monkeypatch, asset):
    def handler(request):
        raise httpx2.ConnectError("boom", request=request)

    _install_transport(monkeypatch, handler)
    result = http_action(_make_request_params(), asset)

    assert result.get_status() is False
    assert (
        result.get_message() == "Action failure in make request: Request failed: boom"
    )
    assert API_KEY not in result.get_message()


def _connectivity_handler(asset):
    app = create_phishinginitiative_app()
    app._asset = asset
    return app, app.actions_manager.get_action("test_connectivity")


def test_test_connectivity_success(monkeypatch, asset):
    _install_transport(
        monkeypatch, lambda request: httpx2.Response(200, json=LOOKUP_OK)
    )
    app, handler = _connectivity_handler(asset)

    assert handler(None, soar=MagicMock()) is True
    assert (
        app.actions_manager.get_results()[-1].get_message()
        == "Test connectivity successful"
    )


def test_test_connectivity_failure_message(monkeypatch, asset):
    _install_transport(
        monkeypatch, lambda request: httpx2.Response(502, text="bad gateway")
    )
    app, handler = _connectivity_handler(asset)

    assert handler(None, soar=MagicMock()) is False
    assert (
        app.actions_manager.get_results()[-1]
        .get_message()
        .endswith("Test connectivity failed")
    )
