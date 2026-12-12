"""
Tests for fetching OpenCTI's custom field definitions (#93).

Requires the app's pinned runtime libraries (requests, solnlib, stix2). From
the repository root:
    python3 -m venv .venv && .venv/bin/pip install -r TA-opencti-for-splunk-enterprise/package/lib/requirements.txt
    .venv/bin/python -m unittest discover -s tests -v
"""
import os
import sys
import unittest
from unittest import mock

APP_BIN = os.path.join(os.path.dirname(__file__), "..", "TA-opencti-for-splunk-enterprise", "package", "bin")
sys.path.insert(0, os.path.abspath(APP_BIN))

from app_connector_helper import SplunkAppConnectorHelper  # noqa: E402


def _response(payload, status_code=200):
    return mock.Mock(status_code=status_code, content=b"", **{"json.return_value": payload})


def _connector():
    return SplunkAppConnectorHelper(
        connector_id="a6edc906-2f9f-5fb2-a373-efac406f0ef3",
        connector_name="Splunk Enterprise App",
        opencti_url="https://opencti.example",
        opencti_api_key="key",
        proxy_settings={},
    )


class GetCustomFieldDefinitionsTest(unittest.TestCase):

    def test_definitions_are_flattened_from_the_connection(self):
        payload = {
            "data": {
                "customFieldDefinitionsForEntityType": {
                    "edges": [
                        {"node": {"name": "customer_name", "field_type": "string"}},
                        {"node": {"name": "priority_tier", "field_type": "select", "select_options": ["gold", "silver"]}},
                    ]
                }
            }
        }
        with mock.patch("app_connector_helper.requests.post", return_value=_response(payload)) as post:
            definitions = _connector().get_custom_field_definitions("Incident")

        self.assertEqual(
            definitions,
            [
                {"name": "customer_name", "field_type": "string"},
                {"name": "priority_tier", "field_type": "select", "select_options": ["gold", "silver"]},
            ],
        )
        variables = post.call_args.kwargs["json"]["variables"]
        self.assertEqual(variables, {"entityType": "Incident"})

    def test_no_definitions_configured_returns_an_empty_list(self):
        payload = {"data": {"customFieldDefinitionsForEntityType": {"edges": []}}}
        with mock.patch("app_connector_helper.requests.post", return_value=_response(payload)):
            definitions = _connector().get_custom_field_definitions("Case-Incident")
        self.assertEqual(definitions, [])


if __name__ == "__main__":
    unittest.main()
