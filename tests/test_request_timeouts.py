"""
Tests for the timeouts set on the calls to OpenCTI (#95).

Requires the app's pinned runtime libraries (see test_connector_registration.py).
    .venv/bin/python -m unittest discover -s tests -v
"""
import os
import re
import sys
import unittest
from unittest import mock

APP_BIN = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "TA-opencti-for-splunk-enterprise", "package", "bin")
)
sys.path.insert(0, APP_BIN)

import constants  # noqa: E402
from app_connector_helper import SplunkAppConnectorHelper  # noqa: E402


class GraphQLTimeoutTest(unittest.TestCase):

    def test_graphql_call_has_a_connect_and_read_timeout(self):
        helper = SplunkAppConnectorHelper(
            connector_id="id",
            connector_name="name",
            opencti_url="https://opencti.example",
            opencti_api_key="key",
            proxy_settings={},
        )
        response = mock.Mock(status_code=200, **{"json.return_value": {"data": {}}})
        with mock.patch("app_connector_helper.requests.post", return_value=response) as post:
            helper.graphql_query("query { about { version } }")
        self.assertEqual(post.call_args.kwargs["timeout"], constants.GRAPHQL_TIMEOUT)

    def test_timeouts_are_finite_connect_read_pairs(self):
        for timeout in (constants.GRAPHQL_TIMEOUT, constants.STREAM_TIMEOUT):
            self.assertEqual(len(timeout), 2)
            self.assertTrue(all(0 < value < 600 for value in timeout))


class StreamTimeoutTest(unittest.TestCase):

    def test_sse_client_gets_the_stream_timeout(self):
        # opencti_stream_helper needs the Splunk runtime to be imported: check the call site.
        with open(os.path.join(APP_BIN, "opencti_stream_helper.py"), encoding="utf-8") as handle:
            source = handle.read()
        call = re.search(r"SSEClient\((.*?)\n\s+\)\n\s+for msg in messages", source, re.S)
        self.assertIsNotNone(call)
        self.assertIn("timeout=STREAM_TIMEOUT", call.group(1))


if __name__ == "__main__":
    unittest.main()
