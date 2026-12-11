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
import os
import ssl
from pathlib import Path
from typing import Any

import httpx2
from soar_sdk.action_results import ActionResult
from soar_sdk.exceptions import ActionFailure
from soar_sdk.logging import getLogger
from soar_sdk.params import Params

from .asset import Asset
from .phishinginitiative_consts import (
    PHISINIT_DEFAULT_REQUEST_TIMEOUT,
    PHISINIT_ERROR_FROM_SERVER,
    PHISINIT_ERROR_SERVER_CONNECTIVITY,
    PHISINIT_LOOKUP_URL,
)

logger = getLogger()


def get_tls_verification(verify_ssl: bool = True) -> bool | ssl.SSLContext:
    if not verify_ssl:
        return False
    ca_bundle = os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("CURL_CA_BUNDLE")
    if not ca_bundle:
        return True
    if Path(ca_bundle).is_dir():
        return ssl.create_default_context(capath=ca_bundle)
    return ssl.create_default_context(cafile=ca_bundle)


def make_rest_call(asset: Asset, url: str) -> Any:
    lookup_url = f"{asset.base_url.rstrip('/')}{PHISINIT_LOOKUP_URL}"
    headers = {"Authorization": f"Token {asset.api_key}"}

    try:
        with httpx2.Client(
            verify=get_tls_verification(),
            follow_redirects=True,
            timeout=PHISINIT_DEFAULT_REQUEST_TIMEOUT,
        ) as client:
            response = client.get(lookup_url, params={"url": url}, headers=headers)
    except Exception as e:
        logger.error(f"Error occured while making a REST API call: {e}")
        raise ActionFailure(PHISINIT_ERROR_SERVER_CONNECTIVITY.format(e)) from None

    logger.debug(f"Response text: {response.text}")

    try:
        resp_json = response.json()
    except Exception as e:
        logger.error(f"Error while parsing response to json: {e}")
        raise ActionFailure(
            response.text.replace("{", "").replace("}", "") + str(e)
        ) from None

    if response.status_code == 200:
        return resp_json

    details = json.dumps(resp_json).replace("{", "").replace("}", "")
    raise ActionFailure(
        PHISINIT_ERROR_FROM_SERVER.format(status=response.status_code, detail=details)
    )


def failed_result(
    error: ActionFailure, action_name: str, params: Params
) -> ActionResult:
    # Returned instead of raised: the SDK drops the parameters of a raised ActionFailure, and legacy kept them in failed results
    error.set_action_name(action_name)
    return ActionResult(False, str(error), param=params.model_dump())
