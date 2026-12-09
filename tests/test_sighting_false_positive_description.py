"""
Tests for the False Positive and Description parameters of the Create Sighting
alert action (#91).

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
from stix_converter import convert_to_sighting  # noqa: E402
from utils import parse_boolean  # noqa: E402

INDICATOR_ID = "indicator--0d2b5b3e-3f5b-5d2e-9c1a-6f3e4a7b8c9d"
EVENT = {"_time": "1727000000", "host": "splunk01"}


def _params(**extra):
    params = {
        "sighting_of_value": "example.com",
        "sighting_of_type": "domain_observable",
        "where_sighted_value": "edr01",
        "where_sighted_type": "system",
        "labels": [],
        "tlp": "tlp_clear",
    }
    params.update(extra)
    return params


def _sighting(params):
    objects = json.loads(convert_to_sighting(params, EVENT))["objects"]
    return [o for o in objects if o["type"] == "sighting"][0]


class ParseBooleanTest(unittest.TestCase):

    def test_true_values(self):
        for value in ["true", "TRUE", " True ", "yes", "Yes", "1"]:
            with self.subTest(value=value):
                self.assertIs(parse_boolean(value), True)

    def test_false_values(self):
        for value in ["false", "FALSE", " False ", "no", "No", "0"]:
            with self.subTest(value=value):
                self.assertIs(parse_boolean(value), False)

    def test_empty_value_is_not_set(self):
        for value in [None, "", "  ", "\n"]:
            with self.subTest(value=value):
                self.assertIsNone(parse_boolean(value))

    def test_unrecognized_value_raises_clear_error(self):
        # includes an unresolved token and a multivalue token rendered by Splunk
        for value in ["maybe", "2", "$result.is_fp$", "true\nfalse"]:
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "Unrecognized boolean value"):
                    parse_boolean(value)


class SightingFalsePositiveTest(unittest.TestCase):

    def test_false_positive_true_is_sent(self):
        self.assertIs(_sighting(_params(false_positive=True))["x_opencti_negative"], True)

    def test_false_positive_false_is_sent(self):
        self.assertIs(_sighting(_params(false_positive=False))["x_opencti_negative"], False)

    def test_false_positive_not_set_is_not_sent(self):
        self.assertNotIn("x_opencti_negative", _sighting(_params()))
        self.assertNotIn("x_opencti_negative", _sighting(_params(false_positive=None)))

    def test_observable_sighting_keeps_sighting_of_ref(self):
        sighting = _sighting(_params(false_positive=True))
        self.assertIn("x_opencti_sighting_of_ref", sighting)
        self.assertIs(sighting["x_opencti_negative"], True)

    def test_indicator_sighting_carries_false_positive(self):
        sighting = _sighting(_params(
            sighting_of_value=INDICATOR_ID,
            sighting_of_type="indicator_stix_id",
            false_positive=True,
        ))
        self.assertEqual(sighting["sighting_of_ref"], INDICATOR_ID)
        self.assertIs(sighting["x_opencti_negative"], True)

    def test_false_positive_does_not_change_sighting_id(self):
        self.assertEqual(
            _sighting(_params(false_positive=True))["id"],
            _sighting(_params())["id"],
        )


class SightingDescriptionTest(unittest.TestCase):

    def test_description_is_sent(self):
        sighting = _sighting(_params(description="Vetted by the SOC: known scanner"))
        self.assertEqual(sighting["description"], "Vetted by the SOC: known scanner")

    def test_description_is_stripped(self):
        self.assertEqual(_sighting(_params(description="  comment \n"))["description"], "comment")

    def test_empty_description_is_not_sent(self):
        for value in [None, "", "   "]:
            with self.subTest(value=value):
                self.assertNotIn("description", _sighting(_params(description=value)))

    def test_description_does_not_change_sighting_id(self):
        self.assertEqual(
            _sighting(_params(description="comment"))["id"],
            _sighting(_params())["id"],
        )


class CreateSightingAlertTest(unittest.TestCase):

    def _run(self, false_positive, description=""):
        alert_params = {
            "sighting_of_value": "example.com",
            "sighting_of_type": "domain_observable",
            "where_sighted_value": "edr01",
            "where_sighted_type": "system",
            "labels": "",
            "tlp": "tlp_clear",
            "false_positive": false_positive,
            "description": description,
        }
        helper = mock.MagicMock()
        helper.get_param.side_effect = alert_params.get
        helper.get_global_setting.return_value = ""
        helper.get_proxy.return_value = {}
        with mock.patch.object(alert_create_sighting_helper, "SplunkAppConnectorHelper") as connector, \
                mock.patch.object(alert_create_sighting_helper, "get_user_agent", return_value="test"):
            connector.return_value.send_stix_bundle.return_value = False
            alert_create_sighting_helper.create_sighting(helper, EVENT)
        bundle = connector.return_value.send_stix_bundle.call_args.kwargs["bundle"]
        sighting = [o for o in json.loads(bundle)["objects"] if o["type"] == "sighting"][0]
        return helper, sighting

    def test_parameters_reach_the_sighting(self):
        _, sighting = self._run("yes", "analyst comment")
        self.assertIs(sighting["x_opencti_negative"], True)
        self.assertEqual(sighting["description"], "analyst comment")

    def test_invalid_false_positive_is_skipped_with_warning(self):
        helper, sighting = self._run("maybe", "analyst comment")
        self.assertNotIn("x_opencti_negative", sighting)
        self.assertEqual(sighting["description"], "analyst comment")
        helper.log_warn.assert_called_once()
        self.assertIn("False Positive parameter ignored", helper.log_warn.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
