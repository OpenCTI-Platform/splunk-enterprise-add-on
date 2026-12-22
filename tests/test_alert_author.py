"""
Tests for the Author set in the add-on configuration for the alert actions (#105).

Requires the app's pinned runtime libraries, see test_sighting_false_positive_description.py.
"""
import json
import os
import sys
import unittest

APP_BIN = os.path.join(os.path.dirname(__file__), "..", "TA-opencti-for-splunk-enterprise", "package", "bin")
sys.path.insert(0, os.path.abspath(APP_BIN))

from stix_converter import convert_to_incident, convert_to_incident_response, convert_to_sighting  # noqa: E402
from utils import generate_identity_id  # noqa: E402

EVENT = {"_time": "1727000000", "host": "splunk01", "dest_ip": "10.0.0.1"}

CONVERTERS = {
    "incident": (convert_to_incident, {}),
    "incident_response": (convert_to_incident_response, {}),
    "sighting": (convert_to_sighting, {
        "sighting_of_value": "example.com",
        "sighting_of_type": "domain_observable",
        "where_sighted_value": "edr01",
        "where_sighted_type": "system",
    }),
}


def _convert(action, **extra):
    converter, specific = CONVERTERS[action]
    params = {"name": "Alert", "labels": [], "tlp": "tlp_clear", "observables_extraction": "cim_model"}
    params.update(specific)
    params.update(extra)
    return json.loads(converter(params, EVENT))["objects"]


def _assert_author(test, objects, name, identity_class):
    author_id = generate_identity_id(name, identity_class)
    author = [o for o in objects if o["id"] == author_id]
    test.assertEqual(len(author), 1)
    test.assertEqual(author[0]["name"], name)
    test.assertEqual(author[0]["identity_class"], identity_class)
    created_by = {o["created_by_ref"] for o in objects if "created_by_ref" in o}
    test.assertEqual(created_by, {author_id})


class AlertAuthorTest(unittest.TestCase):

    def test_host_is_the_author_when_nothing_is_configured(self):
        for action in CONVERTERS:
            for name in [None, "", "  "]:
                with self.subTest(action=action, name=name):
                    objects = _convert(action, author_name=name, author_type="organization")
                    _assert_author(self, objects, "splunk01", "system")

    def test_configured_author_is_used_for_every_type(self):
        for action in CONVERTERS:
            for identity_class in ["organization", "system", "individual"]:
                with self.subTest(action=action, identity_class=identity_class):
                    objects = _convert(action, author_name=" ACME ", author_type=identity_class)
                    _assert_author(self, objects, "ACME", identity_class)

    def test_type_defaults_to_organization(self):
        objects = _convert("incident", author_name="ACME", author_type=None)
        _assert_author(self, objects, "ACME", "organization")

    def test_unsupported_type_is_rejected(self):
        for identity_class in ["securityplatform", "class"]:
            with self.subTest(identity_class=identity_class):
                with self.assertRaisesRegex(ValueError, "Invalid Author type"):
                    _convert("incident", author_name="ACME", author_type=identity_class)

    def test_incident_keeps_host_as_source(self):
        objects = _convert("incident", author_name="ACME")
        incident = [o for o in objects if o["type"] == "incident"][0]
        self.assertEqual(incident["source"], "splunk01")


if __name__ == "__main__":
    unittest.main()
