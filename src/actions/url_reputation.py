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

import re
from urllib.parse import urlsplit

from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, OutputField, PermissiveActionOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.logging import getLogger
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..helpers import failed_result, make_rest_call
from ..phishinginitiative_consts import PHISINIT_LOOKUP_URL, PHISINIT_USING_BASE_URL

logger = getLogger()


class UrlReputationParams(Params):
    url: str = Param(
        description="URL to Query",
        primary=True,
        cef_types=["url", "domain"],
        column_name="URL",
    )


class UrlReputationOutput(PermissiveActionOutput):
    # Permissive: legacy stored the API's lookup object as returned, and the API may add fields; tag, tag_label and url are declared for playbooks
    tag: int | None = OutputField(example_values=[2])
    tag_label: str | None = OutputField(example_values=["clean"])
    url: str | None = OutputField(
        cef_types=["url", "domain"], example_values=["https://test.com"]
    )


class UrlReputationSummary(ActionOutput):
    tag_label: str | None = OutputField(
        column_name="Tag Label", example_values=["clean"]
    )


def url_reputation(
    params: UrlReputationParams,
    soar: SOARClient[UrlReputationSummary],
    asset: Asset,
) -> UrlReputationOutput:
    try:
        return _lookup_reputation(params, soar, asset)
    except ActionFailure as error:
        return failed_result(error, "url reputation", params)  # type: ignore[return-value]


def _lookup_reputation(
    params: UrlReputationParams,
    soar: SOARClient[UrlReputationSummary],
    asset: Asset,
) -> UrlReputationOutput:
    logger.info(PHISINIT_USING_BASE_URL.format(PHISINIT_LOOKUP_URL))

    url = params.url.strip()
    url = re.sub(
        r"^(hxxps?|https?)(?::|\[:\])//",
        lambda match: f"{match.group(1).lower().replace('xx', 'tt')}://",
        url,
        flags=re.IGNORECASE,
    )
    url = re.sub(r"(?:\[(?:\.|dot)\]|\((?:\.|dot)\))", ".", url, flags=re.IGNORECASE)

    try:
        parsed_url = urlsplit(url)
        valid_url = parsed_url.scheme in ("http", "https") and bool(parsed_url.hostname)
    except ValueError:
        valid_url = False
    if not valid_url:
        raise ActionFailure("Parameter 'url' must be a valid HTTP(S) URL")

    if url != params.url:
        logger.info("Input URL was normalized before the reputation lookup")

    response = make_rest_call(asset, url)

    try:
        data = response[0]
    except Exception as e:
        logger.error(f"Response not in the expected format: {e}")
        raise ActionFailure("Response not in the expected format") from None

    if not isinstance(data, dict):
        raise ActionFailure("Response not in the expected format")

    soar.set_summary(UrlReputationSummary(tag_label=data.get("tag_label")))
    soar.set_message(f"Tag label: {data.get('tag_label')}")
    return UrlReputationOutput(**data)
