"""
Tests for the Custom Fields parameter of the Create Sighting alert action (#93).

Requires the app's pinned runtime libraries (splunktaucclib, solnlib, stix2).
From the repository root:
    python3 -m venv .venv && .venv/bin/pip install -r TA-opencti-for-splunk-enterprise/package/lib/requirements.txt
    .venv/bin/python -m unittest discover -s tests -v
"""
import json
import os
import sys
import unittest
from unittest import mock

APP_BIN = os.path.join(os.path.dirname(__file__), "..", "TA-opencti-for-splunk-enterprise", "package", "bin")
sys.path.insert(0, os.path.abspath(APP_BIN))

# splunktaucclib.alert_actions_base imports the splunk module, which only exists
# inside Splunk: stub it to import the alert action, which only uses it for typing
with mock.patch.dict(sys.modules, {
    "splunktaucclib.alert_actions_base": mock.MagicMock(ModularAlertBase=object),
}):
    import alert_create_sighting_helper  # noqa: E402

EVENT = {"_time": "1727000000", "host": "splunk01"}

STRING_DEF = {"name": "x_opencti_cf_customer_name", "field_type": "string", "aliases": []}


class CreateSightingCustomFieldsTest(unittest.TestCase):

    def _run(self, custom_fields, definitions):
        alert_params = {
            "sighting_of_value": "example.com",
            "sighting_of_type": "domain_observable",
            "where_sighted_value": "edr01",
            "where_sighted_type": "system",
            "labels": "",
            "tlp": "tlp_clear",
            "false_positive": "",
            "description": "",
            "custom_fields": custom_fields,
        }
        helper = mock.MagicMock()
        helper.get_param.side_effect = alert_params.get
        helper.get_global_setting.return_value = ""
        helper.get_proxy.return_value = {}
        with mock.patch.object(alert_create_sighting_helper, "SplunkAppConnectorHelper") as connector, \
                mock.patch.object(alert_create_sighting_helper, "get_user_agent", return_value="test"):
            connector.return_value.get_custom_field_definitions.return_value = definitions
            connector.return_value.send_stix_bundle.return_value = False
            alert_create_sighting_helper.create_sighting(helper, EVENT)
            fetch_call = connector.return_value.get_custom_field_definitions.call_args
        send_call = connector.return_value.send_stix_bundle.call_args
        sighting = None
        if send_call is not None:
            bundle = send_call.kwargs["bundle"]
            sighting = [o for o in json.loads(bundle)["objects"] if o["type"] == "sighting"][0]
        return helper, sighting, fetch_call

    def test_custom_field_values_reach_the_sighting(self):
        _, sighting, fetch_call = self._run("x_opencti_cf_customer_name=Acme Corp", [STRING_DEF])
        self.assertEqual(sighting["x_opencti_cf_customer_name"], "Acme Corp")
        self.assertEqual(fetch_call.args[0], "stix-sighting-relationship")

    def test_definitions_are_not_fetched_without_custom_fields(self):
        helper = mock.MagicMock()
        alert_params = {
            "sighting_of_value": "example.com",
            "sighting_of_type": "domain_observable",
            "where_sighted_value": "edr01",
            "where_sighted_type": "system",
            "labels": "",
            "tlp": "tlp_clear",
            "false_positive": "",
            "description": "",
            "custom_fields": "",
        }
        helper.get_param.side_effect = alert_params.get
        helper.get_global_setting.return_value = ""
        helper.get_proxy.return_value = {}
        with mock.patch.object(alert_create_sighting_helper, "SplunkAppConnectorHelper") as connector, \
                mock.patch.object(alert_create_sighting_helper, "get_user_agent", return_value="test"):
            connector.return_value.send_stix_bundle.return_value = False
            alert_create_sighting_helper.create_sighting(helper, EVENT)
            connector.return_value.get_custom_field_definitions.assert_not_called()

    def test_unknown_custom_field_is_skipped_and_logged(self):
        helper, sighting, _ = self._run("x_opencti_cf_unknown=value", [STRING_DEF])
        self.assertNotIn("x_opencti_cf_unknown", sighting)
        helper.log_warn.assert_called_once()

    def test_definitions_fetch_failure_aborts_before_sending_the_bundle(self):
        alert_params = {
            "sighting_of_value": "example.com",
            "sighting_of_type": "domain_observable",
            "where_sighted_value": "edr01",
            "where_sighted_type": "system",
            "labels": "",
            "tlp": "tlp_clear",
            "false_positive": "",
            "description": "",
            "custom_fields": "x_opencti_cf_customer_name=Acme",
        }
        helper = mock.MagicMock()
        helper.get_param.side_effect = alert_params.get
        helper.get_global_setting.return_value = ""
        helper.get_proxy.return_value = {}
        with mock.patch.object(alert_create_sighting_helper, "SplunkAppConnectorHelper") as connector, \
                mock.patch.object(alert_create_sighting_helper, "get_user_agent", return_value="test"):
            connector.return_value.get_custom_field_definitions.side_effect = Exception("HTTP 502")
            alert_create_sighting_helper.create_sighting(helper, EVENT)
            connector.return_value.send_stix_bundle.assert_not_called()
        helper.log_error.assert_called_once()
        self.assertIn("Unable to create sighting", helper.log_error.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
