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

from soar_sdk.abstract import SOARClient
from soar_sdk.app import App
from soar_sdk.exceptions import ActionFailure
from soar_sdk.logging import getLogger

from .actions import register_actions
from .asset import Asset
from .helpers import make_rest_call
from .phishinginitiative_consts import (
    PHISINIT_ERROR_CONNECTIVITY_TEST,
    PHISINIT_LOOKUP_URL,
    PHISINIT_SUCCESS_CONNECTIVITY_TEST,
    PHISINIT_USING_BASE_URL,
)

logger = getLogger()


def create_phishinginitiative_app() -> App:
    app = App(
        name="Phishing Initiative",
        app_type="reputation",
        logo="logo_phishinginitiative.svg",
        logo_dark="logo_phishinginitiative_dark.svg",
        product_vendor="Phishing Initiative",
        product_name="Phishing Initiative",
        publisher="Splunk",
        appid="4ec9654f-f9d1-47bb-a097-5d4dd0aad73a",
        min_phantom_version="7.0.0",
        fips_compliant=True,
        asset_cls=Asset,
    )

    @app.test_connectivity()
    def test_connectivity(soar: SOARClient, asset: Asset) -> None:
        """Validate the asset configuration for connectivity"""
        logger.info(PHISINIT_USING_BASE_URL.format(PHISINIT_LOOKUP_URL))
        logger.info("Querying a domain to check connectivity")
        try:
            make_rest_call(asset, "https://www.google.com")
        except ActionFailure as error:
            raise ActionFailure(
                f"{error.message}. {PHISINIT_ERROR_CONNECTIVITY_TEST}"
            ) from None
        logger.info(PHISINIT_SUCCESS_CONNECTIVITY_TEST)

    return register_actions(app)


app: App = create_phishinginitiative_app()


if __name__ == "__main__":
    app.cli()
