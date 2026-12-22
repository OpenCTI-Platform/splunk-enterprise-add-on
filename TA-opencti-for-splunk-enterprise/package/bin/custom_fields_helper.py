import math
import re
from datetime import datetime, timezone

from utils import parse_boolean

# 32-bit signed integer range: OpenCTI's int_value is a GraphQL Int / Elasticsearch integer.
INT32_MIN = -2147483648
INT32_MAX = 2147483647

MIN_OPENCTI_VERSION = "7.261106.0"
# GraphQL validation error of a platform without custom fields. \W* absorbs the
# quotes and escapes, which differ between an HTTP 200 and an HTTP 400 answer.
UNKNOWN_QUERY_REGEX = re.compile(r"Cannot query field \W*customFieldDefinitionsForEntityType")


def parse_custom_fields_param(value):
    """
    Split the Custom Fields alert parameter into raw (name, value) pairs.

    One ``field_name=value`` pair per line (Splunk renders a multivalue
    $result.<field>$ token as its values joined by "\n", same convention as
    Labels). A line without "=", or with an empty name, is skipped with its
    raw text kept so the caller can log it.

    :param value: raw Custom Fields parameter
    :return: list of (field_name, raw_value, raw_line) tuples, in input order
    """
    if not value:
        return []
    pairs = []
    for raw_line in value.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        name, sep, raw_value = line.partition("=")
        name = name.strip()
        if not sep or not name:
            pairs.append((None, None, raw_line))
            continue
        pairs.append((name, raw_value.strip(), raw_line))
    return pairs


def _find_definition(name, definitions_by_name):
    """
    :param name: field name as typed in the Custom Fields parameter
    :param definitions_by_name: {name_or_alias: definition dict}
    :return: definition dict, or None
    """
    return definitions_by_name.get(name)


def index_definitions_by_name(definitions):
    """
    Index custom field definitions by their name and every alias, so a
    lookup by either resolves to the same definition.

    :param definitions: list of CustomFieldDefinition dicts (field_type,
        name, aliases, select_options, min_value, max_value)
    :return: {name_or_alias: definition}
    """
    index = {}
    for definition in definitions:
        index[definition["name"]] = definition
        for alias in definition.get("aliases") or []:
            index.setdefault(alias, definition)
    return index


def _normalize_date(raw_value):
    """
    :param raw_value: str
    :return: ISO 8601 UTC string
    :raise ValueError: if raw_value is not a recognized date
    """
    text = raw_value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def _coerce_integer(raw_value, definition):
    try:
        int_value = int(raw_value)
    except ValueError:
        raise ValueError(f"not a valid integer: {raw_value!r}")
    if not (INT32_MIN <= int_value <= INT32_MAX):
        raise ValueError(f"out of 32-bit integer range: {raw_value!r}")
    min_value = definition.get("min_value")
    if min_value is not None and int_value < min_value:
        raise ValueError(f"below minimum ({min_value}): {raw_value!r}")
    max_value = definition.get("max_value")
    if max_value is not None and int_value > max_value:
        raise ValueError(f"above maximum ({max_value}): {raw_value!r}")
    return int_value


def _coerce_decimal(raw_value):
    try:
        number = float(raw_value)
    except ValueError:
        raise ValueError(f"not a valid decimal: {raw_value!r}")
    # float() accepts "nan" and "inf", which the JSON bundle cannot hold
    if not math.isfinite(number):
        raise ValueError(f"not a finite decimal: {raw_value!r}")
    return number


def _coerce_select(raw_value, definition):
    select_options = definition.get("select_options") or []
    if raw_value not in select_options:
        raise ValueError(
            f"{raw_value!r} is not one of the allowed options: {select_options}"
        )
    return raw_value


def _coerce_multi_select(raw_value, definition):
    select_options = definition.get("select_options") or []
    values = [v.strip() for v in raw_value.split(",") if v.strip()]
    invalid = [v for v in values if v not in select_options]
    if invalid:
        raise ValueError(
            f"{invalid} are not among the allowed options: {select_options}"
        )
    return values


def coerce_custom_field_value(raw_value, definition):
    """
    Coerce a raw string value into the Python type expected by OpenCTI for
    this custom field's field_type.

    :param raw_value: str, already resolved from any Splunk token
    :param definition: CustomFieldDefinition dict (must hold field_type, and
        select_options/min_value/max_value when relevant)
    :return: coerced value (str, int, float, bool, or list[str])
    :raise ValueError: if raw_value cannot be coerced to the field's type,
        or does not meet the field's constraints
    """
    field_type = definition["field_type"]
    if field_type in ("string", "markdown"):
        return raw_value
    if field_type == "integer":
        return _coerce_integer(raw_value, definition)
    if field_type == "decimal":
        return _coerce_decimal(raw_value)
    if field_type == "boolean":
        parsed = parse_boolean(raw_value)
        if parsed is None:
            raise ValueError(f"not a valid boolean: {raw_value!r}")
        return parsed
    if field_type == "date":
        try:
            return _normalize_date(raw_value)
        except ValueError:
            raise ValueError(f"not a valid ISO 8601 date: {raw_value!r}")
    if field_type == "select":
        return _coerce_select(raw_value, definition)
    if field_type == "multi_select":
        return _coerce_multi_select(raw_value, definition)
    raise ValueError(f"unsupported custom field type: {field_type!r}")


def build_custom_field_stix_properties(value, definitions, log_warning):
    """
    Parse the Custom Fields alert parameter and build the STIX extension
    properties to merge into the entity's custom_properties.

    OpenCTI's custom field "name" (its technical name, e.g.
    "x_opencti_cf_score") already is the STIX extension property name, so it
    is used as-is, not re-prefixed.

    A line that does not match "field_name=value", an unknown field name, or
    a value that does not match the field's declared type, is skipped and
    logged (a single bad custom field must not fail the whole alert).

    :param value: raw Custom Fields parameter
    :param definitions: list of CustomFieldDefinition dicts fetched from
        OpenCTI for the target entity type
    :param log_warning: callable(str), e.g. helper.log_warn
    :return: {definition_name: coerced_value, ...}
    """
    definitions_by_name = index_definitions_by_name(definitions)
    properties = {}
    for name, raw_value, raw_line in parse_custom_fields_param(value):
        if name is None:
            log_warning(
                f"Custom Fields: ignoring malformed line (expected "
                f"field_name=value): {raw_line!r}"
            )
            continue
        definition = _find_definition(name, definitions_by_name)
        if definition is None:
            log_warning(
                f"Custom Fields: ignoring unknown custom field {name!r} "
                "(no such custom field defined in OpenCTI for this entity type)"
            )
            continue
        try:
            coerced_value = coerce_custom_field_value(raw_value, definition)
        except ValueError as ex:
            log_warning(
                f"Custom Fields: ignoring custom field {name!r}, {ex}"
            )
            continue
        properties[definition["name"]] = coerced_value
    return properties


def resolve_custom_field_properties(connector, value, entity_type, log_warning):
    """
    Fetch the custom field definitions of an entity type and build the STIX
    properties for the Custom Fields alert parameter.

    :param connector: SplunkAppConnectorHelper
    :param value: raw Custom Fields parameter
    :param entity_type: OpenCTI entity type, e.g. "Incident"
    :param log_warning: callable(str), e.g. helper.log_warn
    :return: STIX custom properties, empty when there is nothing to set or the
        platform does not support custom fields
    :raise Exception: when the definitions can't be fetched for another reason
    """
    if not value:
        return {}
    try:
        definitions = connector.get_custom_field_definitions(entity_type)
    except Exception as ex:
        if not UNKNOWN_QUERY_REGEX.search(str(ex)):
            raise
        log_warning(
            "Custom Fields ignored: they require OpenCTI Enterprise Edition "
            f"{MIN_OPENCTI_VERSION} or later"
        )
        return {}
    return build_custom_field_stix_properties(value, definitions, log_warning)
