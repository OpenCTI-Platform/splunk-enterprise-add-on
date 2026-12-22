# encoding = utf-8
import json
from app_connector_helper import SplunkAppConnectorHelper
from custom_fields_helper import build_custom_field_stix_properties
from stix_converter import convert_to_sighting
from constants import CONNECTOR_NAME, CONNECTOR_ID, resolve_ssl_verify
from utils import get_user_agent, parse_boolean, parse_labels
from splunktaucclib.alert_actions_base import ModularAlertBase  # type: ignore

CUSTOM_FIELDS_ENTITY_TYPE = "stix-sighting-relationship"


def create_sighting(helper, event):
    """
    :param helper:
    :param event:
    :return:
    """
    labels = parse_labels(helper.get_param("labels"))

    # an invalid value is skipped, so that the sighting is still created
    try:
        false_positive = parse_boolean(helper.get_param("false_positive"))
    except ValueError as ex:
        helper.log_warn(f"False Positive parameter ignored: {str(ex)}")
        false_positive = None

    opencti_url = helper.get_global_setting("opencti_url")
    opencti_api_key = helper.get_global_setting("opencti_api_key")
    ca_bundle_path = helper.get_global_setting("ca_bundle_path") or ""
    ssl_verify = resolve_ssl_verify(ca_bundle_path)
    proxy_settings = helper.get_proxy()
    helper.log_debug(f"Proxy settings: {proxy_settings}")

    splunk_app_connector = SplunkAppConnectorHelper(
        connector_id=CONNECTOR_ID,
        connector_name=CONNECTOR_NAME,
        opencti_url=opencti_url,
        opencti_api_key=opencti_api_key,
        proxy_settings=proxy_settings,
        verify=ssl_verify,
        user_agent=get_user_agent(helper.session_key),
    )

    # custom fields (#93): resolved against OpenCTI's live schema for this
    # entity type, so the raw text typed in the alert can be coerced to the
    # type each custom field expects (int, boolean, date, select...)
    custom_fields_param = helper.get_param("custom_fields")
    custom_field_properties = {}
    if custom_fields_param:
        try:
            definitions = splunk_app_connector.get_custom_field_definitions(
                CUSTOM_FIELDS_ENTITY_TYPE
            )
        except Exception as ex:
            # OpenCTI is unreachable for this call, so creating the sighting
            # is about to fail the same way: abort now instead of logging a
            # false "unknown custom field" per field below.
            helper.log_error(
                "Unable to create sighting, "
                f"could not fetch OpenCTI custom field definitions, exception: {str(ex)}"
            )
            return
        custom_field_properties = build_custom_field_stix_properties(
            custom_fields_param, definitions, helper.log_warn
        )

    params = {
        "sighting_of_value": helper.get_param("sighting_of_value"),
        "sighting_of_type": helper.get_param("sighting_of_type"),
        "where_sighted_value": helper.get_param("where_sighted_value"),
        "where_sighted_type": helper.get_param("where_sighted_type"),
        "labels": labels,
        "tlp": helper.get_param("tlp"),
        "false_positive": false_positive,
        "description": helper.get_param("description"),
        "custom_field_properties": custom_field_properties,
    }
    params["author_name"] = helper.get_global_setting("default_author_name")
    params["author_type"] = helper.get_global_setting("default_author_type")
    helper.log_debug(f"Alert params={params}")

    # convert to_stix
    try:
        bundle = convert_to_sighting(
            alert_params=params,
            event=event
        )
    except Exception as ex:
        helper.log_error(
            "Unable to create sighting, "
            "an exception occurred while converting event to STIX, "
            f"exception: {str(ex)}"
        )
        return

    # registers the App as an OpenCTI connector only when needed
    try:
        registered = splunk_app_connector.send_stix_bundle(bundle=bundle)
        if registered:
            helper.log_info("Splunk App registered in OpenCTI as connector "
                            f"'{CONNECTOR_NAME}' ({CONNECTOR_ID})")
        helper.log_info("STIX bundle has been sent successfully")
    except Exception as ex:
        helper.log_error(f"Unable to create sighting, "
                         f"an exception occurred while sending STIX bundle,"
                         f"exception: {str(ex)}")
        return


def process_event(helper: ModularAlertBase, *args, **kwargs):
    """
    :param helper:
    :param args:
    :param kwargs:
    :return:
    """
    helper.log_info("Alert action create_sighting started.")
    helper.set_log_level(helper.log_level)

    events = helper.get_events()
    for event in events:
        helper.log_debug("event={}".format(json.dumps(event)))
        create_sighting(helper, event)

    return 0
