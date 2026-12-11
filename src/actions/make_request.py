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

import httpx2
from soar_sdk.action_results import MakeRequestOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams, Param

from ..asset import Asset
from ..helpers import failed_result, get_tls_verification
from ..phishinginitiative_consts import PHISINIT_DEFAULT_REQUEST_TIMEOUT

HTTP_METHOD_VALUE_LIST = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]


class PhishingInitiativeMakeRequestParams(MakeRequestParams):
    # Overridden: the value is joined to the asset's Base URL, so the description says not to include it
    endpoint: str = Param(
        description=(
            "Phishing Initiative API endpoint to call, appended to the asset's "
            "Base URL. Do not include the base URL. "
            "Example: '/api/v1/urls/lookup/'"
        ),
        required=True,
    )


def http_action(
    params: PhishingInitiativeMakeRequestParams, asset: Asset
) -> MakeRequestOutput:
    """Make an authenticated request to the Phishing Initiative API."""
    try:
        return _send_request(params, asset)
    except ActionFailure as error:
        return failed_result(error, "make request", params)  # type: ignore[return-value]


def _send_request(
    params: PhishingInitiativeMakeRequestParams, asset: Asset
) -> MakeRequestOutput:
    if params.http_method not in HTTP_METHOD_VALUE_LIST:
        raise ActionFailure(
            f"Please provide valid input from {HTTP_METHOD_VALUE_LIST} "
            "in 'http_method' action parameter"
        )

    endpoint = params.endpoint.strip()
    if endpoint.startswith(("http://", "https://")):
        raise ActionFailure(
            f"Invalid endpoint: {endpoint}. Do not include the base URL."
        )
    url = f"{asset.base_url.rstrip('/')}/{endpoint.lstrip('/')}"

    headers: dict[str, str] = {}
    if params.headers:
        try:
            user_headers = json.loads(params.headers)
        except json.JSONDecodeError as e:
            raise ActionFailure("The 'headers' parameter must be valid JSON") from e
        if not isinstance(user_headers, dict):
            raise ActionFailure("The 'headers' parameter must be a JSON object")
        for name, value in user_headers.items():
            if not isinstance(value, str):
                raise ActionFailure(f"The value of header '{name}' must be a string")
            if name.lower() != "authorization":
                headers[name] = value
    headers["Authorization"] = f"Token {asset.api_key}"

    query_params: dict | str | None = None
    if params.query_parameters:
        try:
            parsed = json.loads(params.query_parameters)
        except json.JSONDecodeError:
            query_params = params.query_parameters.split("#", 1)[0].lstrip("?")
        else:
            if not isinstance(parsed, dict):
                raise ActionFailure(
                    "The 'query_parameters' parameter must be a JSON object "
                    "or a raw query string"
                )
            query_params = parsed

    body = None
    if params.body:
        try:
            body = json.loads(params.body)
        except json.JSONDecodeError as e:
            raise ActionFailure("The 'body' parameter must be valid JSON") from e

    timeout = params.timeout or PHISINIT_DEFAULT_REQUEST_TIMEOUT

    try:
        request_url = httpx2.URL(url)
        if query_params:
            request_url = request_url.copy_merge_params(query_params)
        # Redirects are not followed so the caller sees the raw API response, unlike url reputation
        with httpx2.Client(verify=get_tls_verification(params.verify_ssl)) as client:
            response = client.request(
                params.http_method,
                request_url,
                headers=headers,
                json=body,
                timeout=timeout,
            )
    except Exception as e:
        raise ActionFailure(f"Request failed: {e}") from None

    return MakeRequestOutput(
        status_code=response.status_code, response_body=response.text
    )
