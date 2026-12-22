"""
Tests for the Custom Fields parameter of the alert actions (#93).

Requires the app's pinned runtime libraries (solnlib, stix2). From the
repository root:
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

from custom_fields_helper import (  # noqa: E402
    build_custom_field_stix_properties,
    coerce_custom_field_value,
    parse_custom_fields_param,
    resolve_custom_field_properties,
)

STRING_DEF = {"name": "x_opencti_cf_customer_name", "field_type": "string", "aliases": []}
SELECT_DEF = {
    "name": "x_opencti_cf_priority_tier",
    "field_type": "select",
    "aliases": [],
    "select_options": ["gold", "silver", "bronze"],
}
MULTI_SELECT_DEF = {
    "name": "x_opencti_cf_impacted_systems",
    "field_type": "multi_select",
    "aliases": [],
    "select_options": ["web", "db", "api"],
}
INTEGER_DEF = {
    "name": "x_opencti_cf_score",
    "field_type": "integer",
    "aliases": [],
    "min_value": 0,
    "max_value": 100,
}
DECIMAL_DEF = {"name": "x_opencti_cf_confidence", "field_type": "decimal", "aliases": []}
BOOLEAN_DEF = {"name": "x_opencti_cf_is_vip", "field_type": "boolean", "aliases": []}
DATE_DEF = {"name": "x_opencti_cf_due_date", "field_type": "date", "aliases": []}
ALIASED_DEF = {
    "name": "x_opencti_cf_customer_name",
    "field_type": "string",
    "aliases": ["client_name"],
}


class ParseCustomFieldsParamTest(unittest.TestCase):

    def test_empty_value(self):
        for value in [None, "", "  \n  "]:
            with self.subTest(value=value):
                self.assertEqual(parse_custom_fields_param(value), [])

    def test_single_pair(self):
        self.assertEqual(
            parse_custom_fields_param("customer_name=Acme Corp"),
            [("customer_name", "Acme Corp", "customer_name=Acme Corp")],
        )

    def test_multiple_lines(self):
        pairs = parse_custom_fields_param("customer_name=Acme\npriority_tier=gold")
        self.assertEqual([(n, v) for n, v, _ in pairs], [("customer_name", "Acme"), ("priority_tier", "gold")])

    def test_windows_line_breaks(self):
        pairs = parse_custom_fields_param("a=1\r\nb=2")
        self.assertEqual([(n, v) for n, v, _ in pairs], [("a", "1"), ("b", "2")])

    def test_whitespace_around_name_and_value_is_stripped(self):
        pairs = parse_custom_fields_param("  customer_name = Acme Corp  ")
        self.assertEqual(pairs, [("customer_name", "Acme Corp", "  customer_name = Acme Corp  ")])

    def test_value_may_contain_equals_signs(self):
        pairs = parse_custom_fields_param("query=a=b=c")
        self.assertEqual([(n, v) for n, v, _ in pairs], [("query", "a=b=c")])

    def test_line_without_equals_sign_is_reported_as_malformed(self):
        pairs = parse_custom_fields_param("not_a_pair")
        self.assertEqual(pairs, [(None, None, "not_a_pair")])

    def test_blank_lines_are_skipped(self):
        pairs = parse_custom_fields_param("a=1\n\n\nb=2")
        self.assertEqual([(n, v) for n, v, _ in pairs], [("a", "1"), ("b", "2")])


class CoerceCustomFieldValueTest(unittest.TestCase):

    def test_string(self):
        self.assertEqual(coerce_custom_field_value("Acme Corp", STRING_DEF), "Acme Corp")

    def test_integer(self):
        self.assertEqual(coerce_custom_field_value("42", INTEGER_DEF), 42)

    def test_integer_rejects_non_numeric(self):
        with self.assertRaises(ValueError):
            coerce_custom_field_value("abc", INTEGER_DEF)

    def test_integer_rejects_out_of_bounds(self):
        with self.assertRaises(ValueError):
            coerce_custom_field_value("150", INTEGER_DEF)
        with self.assertRaises(ValueError):
            coerce_custom_field_value("-1", INTEGER_DEF)

    def test_decimal(self):
        self.assertEqual(coerce_custom_field_value("0.85", DECIMAL_DEF), 0.85)

    def test_decimal_rejects_non_numeric(self):
        with self.assertRaises(ValueError):
            coerce_custom_field_value("abc", DECIMAL_DEF)

    def test_boolean(self):
        self.assertTrue(coerce_custom_field_value("true", BOOLEAN_DEF))
        self.assertFalse(coerce_custom_field_value("no", BOOLEAN_DEF))

    def test_boolean_rejects_unrecognized(self):
        with self.assertRaises(ValueError):
            coerce_custom_field_value("maybe", BOOLEAN_DEF)

    def test_date_is_normalized_to_iso_utc(self):
        self.assertEqual(coerce_custom_field_value("2026-12-25T10:00:00Z", DATE_DEF), "2026-12-25T10:00:00+00:00")

    def test_date_rejects_invalid(self):
        with self.assertRaises(ValueError):
            coerce_custom_field_value("not a date", DATE_DEF)

    def test_select_accepts_allowed_option(self):
        self.assertEqual(coerce_custom_field_value("gold", SELECT_DEF), "gold")

    def test_select_rejects_unknown_option(self):
        with self.assertRaises(ValueError):
            coerce_custom_field_value("platinum", SELECT_DEF)

    def test_multi_select_accepts_comma_separated_values(self):
        self.assertEqual(coerce_custom_field_value("web,db", MULTI_SELECT_DEF), ["web", "db"])

    def test_multi_select_rejects_unknown_option(self):
        with self.assertRaises(ValueError):
            coerce_custom_field_value("web,unknown", MULTI_SELECT_DEF)


class BuildCustomFieldStixPropertiesTest(unittest.TestCase):

    def setUp(self):
        self.warnings = []

    def _build(self, value, definitions):
        return build_custom_field_stix_properties(value, definitions, self.warnings.append)

    def test_valid_pairs_are_mapped_to_x_opencti_cf_properties(self):
        properties = self._build(
            "x_opencti_cf_customer_name=Acme Corp\nx_opencti_cf_priority_tier=gold",
            [STRING_DEF, SELECT_DEF],
        )
        self.assertEqual(
            properties,
            {"x_opencti_cf_customer_name": "Acme Corp", "x_opencti_cf_priority_tier": "gold"},
        )
        self.assertEqual(self.warnings, [])

    def test_unknown_field_name_is_skipped_and_logged(self):
        properties = self._build("unknown_field=value", [STRING_DEF])
        self.assertEqual(properties, {})
        self.assertEqual(len(self.warnings), 1)

    def test_mistyped_value_is_skipped_and_logged_without_failing_other_fields(self):
        properties = self._build(
            "x_opencti_cf_score=not_a_number\nx_opencti_cf_customer_name=Acme",
            [INTEGER_DEF, STRING_DEF],
        )
        self.assertEqual(properties, {"x_opencti_cf_customer_name": "Acme"})
        self.assertEqual(len(self.warnings), 1)

    def test_malformed_line_is_skipped_and_logged(self):
        properties = self._build("not_a_pair\nx_opencti_cf_customer_name=Acme", [STRING_DEF])
        self.assertEqual(properties, {"x_opencti_cf_customer_name": "Acme"})
        self.assertEqual(len(self.warnings), 1)

    def test_lookup_by_alias_resolves_to_the_field_name(self):
        properties = self._build("client_name=Acme", [ALIASED_DEF])
        self.assertEqual(properties, {"x_opencti_cf_customer_name": "Acme"})


class NonFiniteDecimalTest(unittest.TestCase):

    def test_non_finite_decimal_is_rejected(self):
        for raw_value in ["nan", "NaN", "inf", "-Infinity"]:
            with self.subTest(raw_value=raw_value):
                with self.assertRaisesRegex(ValueError, "not a finite decimal"):
                    coerce_custom_field_value(raw_value, {"field_type": "decimal"})


class ResolveCustomFieldPropertiesTest(unittest.TestCase):

    UNKNOWN_QUERY = 'Cannot query field "customFieldDefinitionsForEntityType" on type "Query".'

    def _resolve(self, error=None, definitions=(), value="x_opencti_cf_customer_name=Acme"):
        self.warnings = []
        self.calls = 0

        def get_custom_field_definitions(entity_type):
            self.calls += 1
            if error:
                raise error
            return list(definitions)

        connector = mock.Mock(get_custom_field_definitions=get_custom_field_definitions)
        return resolve_custom_field_properties(connector, value, "Incident", self.warnings.append)

    def test_definitions_are_applied(self):
        properties = self._resolve(definitions=[STRING_DEF])
        self.assertEqual(properties, {"x_opencti_cf_customer_name": "Acme"})

    def test_nothing_is_fetched_without_custom_fields(self):
        self.assertEqual(self._resolve(value=""), {})
        self.assertEqual(self.calls, 0)

    def test_platform_without_custom_fields_ignores_them(self):
        # same GraphQL error, as raised for an HTTP 200 and for an HTTP 400 answer
        body = json.dumps({"errors": [{"message": self.UNKNOWN_QUERY}]}).encode()
        for error in [
            Exception(f"OpenCTI GraphQL errors: {[{'message': self.UNKNOWN_QUERY}]}"),
            Exception(f"OpenCTI GraphQL HTTP 400: {body}"),
        ]:
            with self.subTest(error=str(error)):
                self.assertEqual(self._resolve(error=error), {})
                self.assertEqual(len(self.warnings), 1)
                self.assertIn("7.261106.0", self.warnings[0])

    def test_other_errors_are_raised(self):
        # a resolver error also names the query, in its "path"
        for error in [
            ConnectionError("unreachable"),
            Exception("OpenCTI GraphQL errors: [{'message': 'You are not allowed to do this.', "
                      "'path': ['customFieldDefinitionsForEntityType']}]"),
        ]:
            with self.subTest(error=str(error)):
                with self.assertRaises(type(error)):
                    self._resolve(error=error)


if __name__ == "__main__":
    unittest.main()
