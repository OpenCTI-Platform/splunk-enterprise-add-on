import re
import stix2
from datetime import datetime, timezone

from stix_constants import CustomObservableUserAgent, CustomObservableText, CustomObjectCaseIncident
from utils import get_hash_type, is_ipv6, is_ipv4, disambiguate_created
from utils import generate_incident_id, generate_identity_id, generate_relation_id, generate_case_incident_id, generate_sighting_id

FAKE_INDICATOR_ID = "indicator--51b92778-cef0-4a90-b7ec-ebd620d01ac8"
INDICATOR_ID_REGEX = re.compile(
    r"^indicator--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)

# TLP:AMBER+STRICT is not a stix2 built-in; the ID is OpenCTI's static one
# (pycti MarkingDefinition.generate_id("TLP", "TLP:AMBER+STRICT"))
TLP_AMBER_STRICT = stix2.MarkingDefinition(
    id="marking-definition--826578e1-40ad-459f-bc73-ede076f81f37",
    definition_type="statement",
    definition={"statement": "custom"},
    allow_custom=True,
    x_opencti_definition_type="TLP",
    x_opencti_definition="TLP:AMBER+STRICT",
)


AUTHOR_IDENTITY_CLASSES = ("organization", "system", "individual")


def _get_stix_marking_id(value):
    if value == "tlp_clear":
        return stix2.TLP_WHITE
    if value == "tlp_green":
        return stix2.TLP_GREEN
    if value == "tlp_amber":
        return stix2.TLP_AMBER
    if value == "tlp_amber_strict":
        return TLP_AMBER_STRICT
    if value == "tlp_red":
        return stix2.TLP_RED
    raise ValueError(
        f"Invalid TLP value: {value!r} "
        "(expected tlp_clear, tlp_green, tlp_amber, tlp_amber_strict or tlp_red)"
    )


def _build_author(alert_params, event):
    """
    Author set in the add-on configuration, else the event host (system)
    """
    name = (alert_params.get("author_name") or "").strip()
    if name:
        identity_class = alert_params.get("author_type") or "organization"
        if identity_class not in AUTHOR_IDENTITY_CLASSES:
            raise ValueError(
                f"Invalid Author type: {identity_class!r} "
                f"(expected one of {', '.join(AUTHOR_IDENTITY_CLASSES)})"
            )
    else:
        name = event.get("host", "Splunk")
        identity_class = "system"
    return stix2.Identity(
        id=generate_identity_id(name, identity_class),
        name=name,
        identity_class=identity_class
    )


def _extract_observables_from_cim_model(event, marking, creator):
    """
    :param event:
    :param marking:
    :param creator:
    :return:
    """
    observables = []
    if "url" in event and event.get("url") != "":
        observables.append({"type": "url", "value": event.get("url")})
    if "url_domain" in event and event.get("url_domain") != "":
        observables.append({"type": "domain", "value": event.get("url_domain")})
    if "user" in event and event.get("user") != "unknown" and event.get("user") != "":
        observables.append({"type": "user_account", "value": event.get("user")})
    if "user_name" in event and event.get("user_name") != "unknown" and event.get("user_name") != "":
        observables.append({"type": "user_account", "value": event.get("user_name")})
    if "user_agent" in event and event.get("user_agent") != "":
        observables.append({"type": "user_agent", "value": event.get("http_user_agent")})
    if "http_user_agent" in event and event.get("http_user_agent") != "":
        observables.append({"type": "user_agent", "value": event.get("http_user_agent")})
    if "dest" in event and event.get("dest") != "":
        if is_ipv4(event.get("dest")):
            observables.append({"type": "ipv4", "value": event.get("dest")})
        elif is_ipv6(event.get("dest")):
            observables.append({"type": "ipv6", "value": event.get("dest")})
        else:
            observables.append({"type": "hostname", "value": event.get("dest")})
    if "dest_ip" in event and event.get("dest_ip") != "":
        if is_ipv4(event.get("dest_ip")):
            observables.append({"type": "ipv4", "value": event.get("dest_ip")})
        if is_ipv6(event.get("dest_ip")):
            observables.append({"type": "ipv6", "value": event.get("dest_ip")})
    if "src" in event and event.get("src") != "":
        if is_ipv4(event.get("src")):
            observables.append({"type": "ipv4", "value": event.get("src")})
        elif is_ipv6(event.get("src")):
            observables.append({"type": "ipv6", "value": event.get("src")})
        else:
            observables.append({"type": "hostname", "value": event.get("src")})
    if "src_ip" in event and event.get("src_ip") != "":
        if is_ipv4(event.get("src_ip")):
            observables.append({"type": "ipv4", "value": event.get("src_ip")})
        if is_ipv6(event.get("src_ip")):
            observables.append({"type": "ipv6", "value": event.get("src_ip")})
    if "file_hash" in event and event.get("file_hash") != "":
        file_hash = event.get("file_hash").strip()
        hash_type = get_hash_type(file_hash)
        if hash_type:
            observables.append({"type": hash_type, "value": file_hash})
    if "file_name" in event and event.get("file_name") != "":
        observables.append({"type": "file_name", "value": event.get("file_name")})

    return _convert_observables_to_stix(observables, marking, creator)


def _extract_observables_from_key_model(event, marking, creator):
    """
    :param event:
    :param marking:
    :param creator:
    :return:
    """
    observables = []
    prefix = "octi"
    # print the keys and values
    for field in event:
        if field.startswith(prefix):
            for key in ["ip", "url", "domain", "hash", "email_addr",
                        "user_agent", "mutex", "text", "windows_registry_key",
                        "windows_registry_value_type", "directory", "email_message",
                        "file_name", "mac_addr", "user_account"]:
                if field == prefix + "_" + key:
                    if key == "hash":
                        hash_type = get_hash_type(event[field])
                        if hash_type:
                            observables.append({"type": hash_type, "value": event[field]})
                    elif key == "ip":
                        ipv4 = is_ipv4(event[field])
                        if ipv4:
                            observables.append({"type": "ipv4", "value": event[field]})
                        ipv6 = is_ipv6(event[field])
                        if ipv6:
                            observables.append({"type": "ipv6", "value": event[field]})
                    else:
                        observables.append({"type": key, "value": event[field]})
    return _convert_observables_to_stix(observables, marking, creator)


def _convert_observables_to_stix(observables, marking, creator):
    """
    :param observables:
    :param marking:
    :param creator:
    :return:
    """
    stix_observables = []
    customer_properties = {
        "created_by_ref": creator["id"]
    }

    for observable in observables:
        if observable.get("type") == "ipv4":
            stix_observable = stix2.IPv4Address(
                value=observable.get("value"),
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
        if observable.get("type") == "ipv6":
            stix_observable = stix2.IPv6Address(
                value=observable.get("value"),
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
        if observable.get("type") == "url":
            stix_observable = stix2.URL(
                value=observable.get("value"),
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
        if observable.get("type") == "domain":
            stix_observable = stix2.DomainName(
                value=observable.get("value"),
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
        if observable.get("type") == "md5":
            stix_observable = stix2.File(
                hashes={"MD5": observable.get("value")},
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
        if observable.get("type") == "sha1":
            stix_observable = stix2.File(
                hashes={"SHA-1": observable.get("value")},
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
        if observable.get("type") == "sha256":
            stix_observable = stix2.File(
                hashes={"SHA-256": observable.get("value")},
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
        if observable.get("type") == "sha512":
            stix_observable = stix2.File(
                hashes={"SHA-512": observable.get("value")},
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
        if observable.get("type") == "file_name":
            stix_observable = stix2.File(
                name=observable.get("value"),
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
        if observable.get("type") == "email_addr":
            stix_observable = stix2.EmailAddress(
                type="email-addr",
                value=observable.get("value"),
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
        if observable.get("type") == "user_agent":
            stix_observable = CustomObservableUserAgent(
                value=observable.get("value"),
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
        if observable.get("type") == "mutex":
            stix_observable = stix2.Mutex(
                type="mutex",
                name=observable.get("value"),
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
        if observable.get("type") == "text":
            stix_observable = CustomObservableText(
                value=observable.get("value"),
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
        if observable.get("type") == "windows_registry_key":
            stix_observable = stix2.WindowsRegistryKey(
                key=observable.get("value"),
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
        if observable.get("type") == "windows_registry_value_type":
            stix_observable = stix2.WindowsRegistryValueType(
                data=observable.get("value"),
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
        if observable.get("type") == "directory":
            stix_observable = stix2.Directory(
                path=observable.get("value"),
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
        if observable.get("type") == "email_message":
            stix_observable = stix2.EmailMessage(
                subject=observable.get("value"),
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
        if observable.get("type") == "mac_addr":
            stix_observable = stix2.MACAddress(
                subject=observable.get("value"),
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
        if observable.get("type") == "user_account":
            stix_observable = stix2.UserAccount(
                account_login=observable.get("value"),
                display_name=observable.get("value"),
                object_marking_refs=[marking],
                custom_properties=customer_properties
            )
            stix_observables.append(stix_observable)
    return stix_observables


def convert_to_incident_response(alert_params, event):
    """
    :param alert_params:
    :param event:
    :return:
    """
    bundle_objects = []

    # event date
    if "_time" in event and event.get("_time"):
        event_date = datetime.fromtimestamp(float(event.get("_time")), timezone.utc)
    else:
        event_date = datetime.now(timezone.utc)

    # created: disambiguated so same-second results don't share an ID (#50)
    created_date = disambiguate_created(event_date, event)

    # manage marking
    marking = alert_params.get("tlp")
    marking_id = _get_stix_marking_id(marking)
    bundle_objects.append(marking_id)

    # manage author
    stix_author = _build_author(alert_params, event)
    bundle_objects.append(stix_author)

    # observables extraction
    observable_ref_ids = []
    if alert_params.get("observables_extraction") == "cim_model":
        observables = _extract_observables_from_cim_model(
            event=event,
            marking=marking_id,
            creator=stix_author
        )
        for observable in observables:
            bundle_objects.append(observable)
            observable_ref_ids.append(observable.id)
    if alert_params.get("observables_extraction") == "field_mapping":
        observables = _extract_observables_from_key_model(
            event=event,
            marking=marking_id,
            creator=stix_author
        )
        for observable in observables:
            bundle_objects.append(observable)
            observable_ref_ids.append(observable.id)

    # create incident response case
    stix_case_incident = CustomObjectCaseIncident(
        id=generate_case_incident_id(alert_params.get("name"), created_date),
        name=alert_params.get("name"),
        description=alert_params.get("description"),
        severity=alert_params.get("severity"),
        priority=alert_params.get("priority"),
        labels=alert_params.get("labels"),
        created=created_date,
        external_references=[],
        created_by_ref=stix_author.id,
        object_marking_refs=[marking_id],
        object_refs=observable_ref_ids,
        allow_custom=True,
        custom_properties=alert_params.get("custom_field_properties") or {},
    )
    bundle_objects.append(stix_case_incident)

    bundle = stix2.Bundle(objects=bundle_objects, allow_custom=True)
    return bundle.serialize()


def convert_to_incident(alert_params, event):
    """
    :param alert_params:
    :param event:
    :return:
    """
    bundle_objects = []

    # event date
    if "_time" in event and event.get("_time"):
        event_date = datetime.fromtimestamp(float(event.get("_time")), timezone.utc)
    else:
        event_date = datetime.now(timezone.utc)

    # created: disambiguated so same-second results don't share an ID (#50)
    created_date = disambiguate_created(event_date, event)

    # manage marking
    marking = alert_params.get("tlp")
    marking_id = _get_stix_marking_id(marking)
    bundle_objects.append(marking_id)

    # manage author
    stix_author = _build_author(alert_params, event)
    bundle_objects.append(stix_author)

    # observables extraction
    observable_ref_ids = []
    if alert_params.get("observables_extraction") == "cim_model":
        observables = _extract_observables_from_cim_model(
            event=event,
            marking=marking_id,
            creator=stix_author
        )
        for observable in observables:
            bundle_objects.append(observable)
            observable_ref_ids.append(observable.id)
    if alert_params.get("observables_extraction") == "field_mapping":
        observables = _extract_observables_from_key_model(
            event=event,
            marking=marking_id,
            creator=stix_author
        )
        for observable in observables:
            bundle_objects.append(observable)
            observable_ref_ids.append(observable.id)

    # create incident
    stix_incident = stix2.Incident(
        id=generate_incident_id(alert_params.get("name"), created_date),
        name=alert_params.get("name"),
        created=created_date,
        description=alert_params.get("description"),
        object_marking_refs=[marking_id],
        created_by_ref=stix_author.id,
        external_references=[],
        labels=alert_params.get("labels"),
        allow_custom=True,
        custom_properties={
            "source": event.get("host", "Splunk"),
            "severity": alert_params.get("severity"),
            "incident_type": alert_params.get("type"),
            "first_seen": event_date,
            **(alert_params.get("custom_field_properties") or {}),
        }
    )
    bundle_objects.append(stix_incident)

    for observable_id in observable_ref_ids:
        stix_relation_account = stix2.Relationship(
            id=generate_relation_id(
                "related-to", observable_id, stix_incident.id),
            relationship_type="related-to",
            source_ref=observable_id,
            target_ref=stix_incident.id,
            created_by_ref=stix_author.id)
        bundle_objects.append(stix_relation_account)

    bundle = stix2.Bundle(objects=bundle_objects, allow_custom=True)
    return bundle.serialize()


def convert_to_sighting(alert_params, event):
    """
    :param alert_params:
    :param event:
    :return:
    """
    bundle_objects = []

    # event date
    if "_time" in event and event.get("_time"):
        event_date = datetime.fromtimestamp(float(event.get("_time")), timezone.utc)
    else:
        event_date = datetime.now(timezone.utc)

    # manage marking
    marking = alert_params.get("tlp")
    marking_id = _get_stix_marking_id(marking)
    bundle_objects.append(marking_id)

    # manage author
    stix_author = _build_author(alert_params, event)
    bundle_objects.append(stix_author)

    sighting_of_value=alert_params.get("sighting_of_value")
    sighting_of_type=alert_params.get("sighting_of_type") or ""
    where_sighted_value=alert_params.get("where_sighted_value")
    where_sighted_type=alert_params.get("where_sighted_type")

    if where_sighted_type.lower() == "organization":
        where_sighted = stix2.Identity(
            id=generate_identity_id(str(where_sighted_value), "organization"),
            name=str(where_sighted_value),
            identity_class="organization"
        )
    elif where_sighted_type.lower() == "system":
        where_sighted = stix2.Identity(
            id=generate_identity_id(str(where_sighted_value), "system"),
            name=str(where_sighted_value),
            identity_class="system"
        )
    else:
        raise Exception(f"Invalid where_sighted_type: {where_sighted_type}")

    bundle_objects.append(where_sighted)

    # sighting_of conversion
    if "_observable" in sighting_of_type:
        observable_type = sighting_of_type.split("_observable")[0]

        # file hash: algorithm is auto-detected from the digest length
        if observable_type == "file_hash":
            sighting_of_value = (sighting_of_value or "").strip()
            observable_type = get_hash_type(sighting_of_value)
            if observable_type is None:
                raise ValueError(
                    f"Unrecognized hash value: {sighting_of_value!r} "
                    "(expected an MD5, SHA-1, SHA-256 or SHA-512 hex digest)"
                )

        obs = {
            "type": observable_type,
            "value": sighting_of_value
        }

        stix_observables = _convert_observables_to_stix(
            observables=[obs],
            marking=marking_id,
            creator=stix_author
        )
        if not stix_observables:
            raise ValueError(f"Unsupported sighting_of_type: {sighting_of_type}")
        stix_observable = stix_observables[0]
        bundle_objects.append(stix_observable)

        sighted_id = stix_observable["id"]
        sighting_of_ref = FAKE_INDICATOR_ID
        custom_properties = {"x_opencti_sighting_of_ref": sighted_id}

    # existing OpenCTI indicator: referenced directly, not added to the bundle
    elif sighting_of_type == "indicator_stix_id":
        # lowercased: stix2 rejects an uppercase prefix and OpenCTI matches IDs case-sensitively
        sighted_id = (sighting_of_value or "").strip().lower()
        if not INDICATOR_ID_REGEX.match(sighted_id):
            raise ValueError(
                f"Invalid indicator ID: {sighting_of_value!r} "
                "(expected a STIX ID such as indicator--<uuid>)"
            )
        sighting_of_ref = sighted_id
        custom_properties = {}

    else:
        raise ValueError(f"Unsupported sighting_of_type: {sighting_of_type}")

    # false positive qualification: only sent when set in the alert (#91)
    false_positive = alert_params.get("false_positive")
    if false_positive is not None:
        custom_properties["x_opencti_negative"] = false_positive

    custom_properties.update(alert_params.get("custom_field_properties") or {})

    sighting = stix2.Sighting(
        id=generate_sighting_id(
            sighted_id,
            where_sighted["id"],
            #event_date,
            #event_date,
        ),
        created_by_ref=stix_author.id,
        description=(alert_params.get("description") or "").strip() or None,
        sighting_of_ref=sighting_of_ref,
        first_seen=event_date,
        last_seen=event_date,
        where_sighted_refs=[where_sighted],
        #count=1,
        object_marking_refs=[marking_id],
        labels=alert_params.get("labels"),
        custom_properties=custom_properties,
    )

    bundle_objects.append(sighting)

    bundle = stix2.Bundle(objects=bundle_objects, allow_custom=True)
    return bundle.serialize()
