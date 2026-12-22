# OpenCTI for Splunk Enterprise

Version 1.3.0  
Author: Filigran  
Package: TA-opencti-for-splunk-enterprise


## Overview

The **OpenCTI for Splunk Enterprise Add-on** provides a modular framework for integrating threat intelligence from [OpenCTI](https://filigran.io/platforms/opencti/) into Splunk.  
It enables analysts to collect, normalize, and enrich OpenCTI indicators and observables, making them searchable within Splunk Enterprise for correlation, detection, and incident response.


## Key Features

- Modular inputs for ingesting OpenCTI data via the OpenCTI Stream API.
- Ability to trigger OpenCTI actions in response of Alerts and to investigate them directly in OpenCTI
- Support for multiple object types (Indicators, Observables, Relationships, Sightings).

---

## Installation

### Installation from Splunkbase

1. Log in to the Splunk Web UI and navigate to "Apps" and click on "Find more Apps"
2. Search for "OpenCTI for Splunk Enterprise Add-on"
3. Click Install
   The app is installed

### Installing from file through the UI

1. Download latest version of the Splunk App: [TA-opencti-for-splunk-enterprise-1.3.0.tar.gz](https://github.com/OpenCTI-Platform/splunk-enterprise-add-on/releases/download/1.3.0/TA-opencti-for-splunk-enterprise-1.3.0.tar.gz)
2. Log in to the Splunk Web UI and navigate to "Apps" and click on "Manage Apps"
3. Click "Install app from file"
4. Choose file and select the "TA-opencti-for-splunk-enterprise-1.3.0.tar.gz" file
5. Click on Upload
   The app is installed

---

## General Configuration

### OpenCTI user account

Before configuring the App, we strongly recommend that you create a dedicated account in OpenCTI with the same properties as for a connector service account.
To create this service account, please refer to [Create a Service Account](https://docs.opencti.io/latest/administration/users/?h=service+account#create-a-service-account) documentation.

### General Add-On settings

1. Navigate to Splunk Web UI home page, open the "OpenCTI for Splunk Enterprise Add-on" and navigate to "Configuration" page.
2. Click on "Account" tab and complete the form with the required settings:

| Parameter                  | Description                                                      |
|----------------------------|------------------------------------------------------------------|
| `OpenCTI URL`              | The URL of the OpenCTI platform (A HTTPS connection is required) |
| `OpenCTI API Key`          | The API Token of the previously created user                     |
| `Custom CA Bundle Path`    | Optional. Absolute path to a PEM file of CA certificates used to verify the OpenCTI certificate (see [TLS certificate verification](#tls-certificate-verification)) |

![](./.github/img/addon_settings.png "Add-on settings")

Configuration parameters are stored securely in `local/passwords.conf`.  
Never ship credentials in `default/passwords.conf`.

If a proxy configuration is required to connect to OpenCTI platform, you can configure it on the Proxy page

| Parameter        | Description                                                                 |
|------------------|-----------------------------------------------------------------------------|
| `Enable Proxy`   | Determines whether a proxy is required to communicate with OpenCTI platform |
| `Proxy Type`     | The type of proxy to use                                                    |
| `Proxy Host`     | The proxy hostname or IP address                                            |
| `Proxy Port`     | The proxy port                                                              |
| `Proxy Username` | An optional proxy username                                                  |
| `Proxy Password` | An optional proxy password                                                  |

### Author of the objects created by the alert actions

By default, the Author of everything an alert action sends to OpenCTI is a `System` identity named after the `host` field of the event (`Splunk` when the event has no such field). To use another Author, fill the "Alert Actions" tab of the "Configuration" page:

| Parameter             | Description                                                                 |
|-----------------------|-----------------------------------------------------------------------------|
| `Default Author Name` | Optional. Name of the Author. Leave empty to keep the default behaviour     |
| `Default Author Type` | `Organization` (default), `System` or `Individual`. Used only when a name is set |

OpenCTI identifies an identity by its name and type: to reuse an existing identity, select its type. When a name is set, `host` is no longer kept on incident response cases and sightings (incidents still store it as their source).

### TLS certificate verification

The App always verifies the TLS certificate of the OpenCTI platform. There is no setting in the UI to turn the verification off: Splunk Cloud vetting does not allow an option that disables it.

#### OpenCTI uses a certificate signed by a private or internal CA, or a self-signed certificate (recommended)

Keep the verification enabled and give the App the CA that signed the certificate:

1. Put the CA certificate (or the whole chain, if the server does not send the intermediate certificates) in a PEM file on the Splunk instance that runs the App, for example `/opt/splunk/etc/auth/opencti_ca.pem`. For a self-signed certificate, use the certificate itself.
2. In the "Configuration" page, "Account" tab, fill `Custom CA Bundle Path` with the absolute path of this file.
3. Save.

This bundle is used instead of the default system certificate store, so it must contain every CA needed to reach OpenCTI. If the file does not exist, the App logs a warning (`CA bundle path '...' not found, falling back to default certificate store`) and uses the default store: verification stays enabled and the connection fails if OpenCTI's certificate is not trusted by it.

The file must be readable on the instance that runs the input or the alert action. On a distributed deployment, this is the heavy forwarder or the search head, not necessarily the instance where you edit the configuration.

#### Disabling the verification (on-premises only, not recommended)

If you cannot provide the CA, you can turn the verification off by editing the App code. This is possible only on a Splunk Enterprise instance you manage. It is not possible on Splunk Cloud, and an App modified this way would not pass the Splunk Cloud vetting.

1. Open `$SPLUNK_HOME/etc/apps/TA-opencti-for-splunk-enterprise/bin/constants.py`.
2. Set `VERIFY_SSL = False`.
3. Save the file and restart Splunk (or disable then enable the input) so that the running inputs load the new value.

A warning (`VERIFY_SSL is set to False - SSL verification is disabled`) is then logged each time. The connection to OpenCTI is no longer protected against interception, so the API key can be exposed. The change is lost when the App is upgraded, and must be made again.

## OpenCTI Data Inputs Configuration

The "OpenCTI for Splunk Enterprise Add-on" enables Splunk to be feed with intelligence exposed through an OpenCTI live stream. 
To do this, the add-on implements and manages Splunk modular inputs.

When configuring a modular input, you have two options for storing intelligence data:
- Write directly to dedicated KV Store collections defined by the application
- Write to a Splunk index, which will then propagate the data to a KV Store using saved searches


### KV Store Ingestion Configuration

The KV Store data input type mode allows pre-defined KV Store to be directly fed with intelligence exposed by the OpenCTI live stream.

![](./.github/img/kvstore_based_ingestion.png "KV Store based ingestion")

Proceed as follows to enable the ingestion of data in pre-defined KV Store:

1. From the "OpenCTI for Splunk Enterprise Add-on" sub menus, select the "Inputs" sub menu.
2. Click on "Create new input" button.
3. Complete the form with the following settings:

| Parameter     | Description                                                                                                    |
|---------------|----------------------------------------------------------------------------------------------------------------|
| `Name`        | Unique name for the input being configured                                                                     |
| `Interval`    | Time interval of input in seconds. Leave as default (0) to allow continuous execution of the ingestion process |
| `Index`       | Leave empty. Not applicable when writing directly to KV Store                                                  |
| `Stream Id`   | The Live Stream ID of the OpenCTI stream to consume                                                            |
| `Import from` | The number of days to go back for the initial data collection (default: 30) (optional)                         |
| `Input Type`  | Select KV Store entry                                                                                          |

4. Once the Input parameters have been correctly configured click "Add".

![](./.github/img/input_config_kvstore.png "KV Store Input Configuration")

5. Validate the newly created Input and ensure it's set to "Enabled".

As soon as the input is created, the ingestion of data begins.

Here are the KV Store names used to store intelligence: 
- opencti_indicators: store STIX indicators and related context information (related threat actors, vulnerabilities, malware, attack patterns...)
- opencti_reports: store STIX reports
- opencti_markings: store STIX markings definitions
- opencti_identities: store STIX identities definitions

You can monitor the import of indicators using the following Splunk SPL query that list all indicators ingested in the 'opencti_indicators' KV Store:

```
| inputlookup opencti_indicators
```

You can also consult the "Monitoring Dashboard" which gives you an overview of indicators ingested in the 'opencti_indicators' KV Store.

![](./.github/img/indicators_dashboard.png "Indicators Dashboard")

The ingestion process can also be monitored by consulting the log file ```ta-opencti-for-splunk-enterprise_{DATA_INPUT_NAME}.log``` present in the directory ```$SPLUNK_HOME/var/log/splunk/```

---
### Index-Based Ingestion Configuration (Required for Saved Searches)

When using **Index mode** ingestion, OpenCTI data is first written to a Splunk index and then synchronized into KV Store collections via saved searches.  
![](./.github/img/index_based_ingestion.png "Index based ingestion")

This section explains **how to define the index**, **configure macros**, and **enable the required saved searches**.


#### 1. Choose or Create a Splunk Index

By default, the add-on **does not assume a fixed Index name**.

#### Recommended default index
```
opencti_data
```
#### Create a dedicated index (recommended)

In Splunk Web:

1. Go to **Settings ▸ Indexes**
2. Click **New Index**
3. Set:
   - **Index name:** `opencti_data`
   - Leave other settings at defaults (or align with your data retention policy)
4. Save

> ⚠️ If you choose a **custom index name**, you must update the OpenCTI macro configuration (see below).

---

#### 2. Configure the OpenCTI Modular Input (Index Mode)

1. From the "OpenCTI for Splunk Enterprise" Add-on sub menus, select the "Inputs" sub menu.
2. Click on "Create new input" button.
3. Complete the form with the following settings:

| Parameter     | Description                                                                                                    |
|---------------|----------------------------------------------------------------------------------------------------------------|
| `Name`        | Unique name for the input being configured                                                                     |
| `Interval`    | Time interval of input in seconds. Leave as default (0) to allow continuous execution of the ingestion process |
| `Index`       | `opencti_data` (or your custom index)                                                                          |
| `Stream Id`   | The Live Stream ID of the OpenCTI stream to consume                                                            |
| `Import from` | The number of days to go back for the initial data collection (default: 30) (optional)                         |
| `Input Type`  | Select `Index entry`                                                                                           |

![](./.github/img/input_config_index.png "Index based Input Configuration")

4. Once the Input parameters have been correctly configured click "Add".

Once enabled:
- Each **OpenCTI stream event** is written as a **Splunk event**
- Events are **append-only**
- The same indicator may appear multiple times as it evolves over time

#### Event metadata

| Field        | Value                                       |
|--------------|---------------------------------------------|
| `source`     | `opencti`                                   |
| `sourcetype` | `opencti:indicator`, `opencti:report`, etc. |

---

#### 3. Configure the OpenCTI Index Macro (Required)

All shipped saved searches rely on a macro to locate OpenCTI data.

#### Macro name

```
opencti_index
```

#### Default definition

```
index=opencti_data
```

#### How to configure

1. Go to **Settings ▸ Advanced Search ▸ Search macros**
2. Locate `opencti_index`
3. Edit the macro definition:
```
index=<YOUR_INDEX_NAME>
```
4. Save

> ⚠️ If this macro is not updated correctly:
> - Saved searches will return **zero results**
> - KV Store synchronization will silently fail

---

#### 4. Enable Required Saved Searches (Index → KV Store Sync)

Index mode relies on scheduled searches to populate KV Store collections.

#### Required saved searches

| Saved Search Name                           | Purpose                                            |
|---------------------------------------------|----------------------------------------------------|
| `Update OpenCTI Indicators Lookup`          | Sync indicators into `opencti_indicators` KV Store |
| `Update OpenCTI Reports Lookup`             | Sync reports into `opencti_reports`                |
| `Nightly Rebuild OpenCTI Indicators Lookup` | Full rebuild safety net                            |

#### Enable them

1. Go to **Settings ▸ Searches, reports, and alerts**
2. Set **App context** to `TA-opencti-for-splunk-enterprise`
3. Enable:
- `Update OpenCTI Indicators Lookup`
- `Update OpenCTI Reports Lookup`
4. Verify schedules are enabled (default is sufficient)

---

#### 5. Data Flow Summary (Index Mode)
```
OpenCTI Stream
↓
Splunk Index (opencti_data)
↓
Saved Searches
↓
KV Store Collections
↓
Dashboards / Alert Actions
```
---

#### 6. Common Failure Modes (and How to Avoid Them)

| Issue                       | Cause                       | Fix                    |
|-----------------------------|-----------------------------|------------------------|
| No indicators in dashboards | Macro points to wrong index | Update `opencti_index` |
| KV Stores empty             | Saved searches disabled     | Enable saved searches  |
| Duplicate indicators        | Expected behavior           | Events are versioned   |

---

#### 7. Verification Checklist

Run these searches to confirm everything is working:

#### Index ingestion
```
`opencti_index`
| stats count by sourcetype
```

#### KV Store population

```
| inputlookup opencti_indicators
| head 10
```

## OpenCTI custom alert actions

You can use the "OpenCTI for Splunk Enterprise" to create custom alert actions that automatically create 'incidents' or/and 'incident response cases' or/and 'sighting' in response to alert trigger by Splunk.

### Create an incident or/and an incident response case or/and a sighting in OpenCTI

You can create an incident or an incident response case in OpenCTI from a custom alert action.
1. Write a Splunk search query.
2. Click Save As > Alert.
3. Fill out the Splunk Alert form. Give your alert a unique name and indicate whether the alert is a real-time alert or a scheduled alert.
4. Under Trigger Actions, click Add Actions.
5. From the list, select "OpenCTI - Create Incident" if you want the alert to create an incident in OpenCTI or "OpenCTI - Create Incident Response" if you want to create an incident response case in OpenCTI or "OpenCTI - Create Sighting" if you want to create a sighting in OpenCTI.

![](./.github/img/alert_actions.png "Custom Alert Actions")

6. To create and incident or an incident response case, complete the form with the following settings:

| Parameter                | Description                                           | Scope                             |
|--------------------------|-------------------------------------------------------|-----------------------------------|
| `Name`                   | Name of the incident                                  | Incident & Incident response case |
| `Description`            | Description of the incident or incident response case | Incident & Incident response case |                              
| `Type`                   | Incident Type or incident response case type          | Incident & Incident response case |                              
| `Severity`               | Severity of the incident or incident response case    | Incident & Incident response case | 
| `Priority`               | Priority of the incident response case                | Incident response case            | 
| `Labels`                 | Labels to apply, separated by commas or line breaks   | Incident & Incident response case | 
| `Custom Fields`          | Custom field values, one `field_name=value` per line  | Incident & Incident response case | 
| `TLP`                    | Markings to be applied                                | Incident & Incident response case | 
| `Observables extraction` | Method for extracting observables                     | Incident & Incident response case | 

### Custom Fields

> **Enterprise Edition, OpenCTI 7.261106.0 or later**: creating and attaching custom fields in OpenCTI requires an Enterprise Edition license. On a platform without custom fields, any value set here is ignored with a warning and the object is still created. Without one (including on a Community Edition instance, or an expired license), no custom field is defined for your entity types, so any value set here is ignored (see [OpenCTI's custom fields documentation](https://docs.opencti.io/latest/administration/custom-fields/)). If OpenCTI cannot be reached at all to look up the custom field definitions, the alert fails instead, since the incident or case would very likely fail to be created anyway.

Set custom field values defined in OpenCTI for the Incident, Incident response case, or Sighting entity type, one `field_name=value` per line:

```
x_opencti_cf_customer_name=$result.customer$
x_opencti_cf_priority_tier=gold
```

The field name must match the **Technical Name** of a custom field configured in OpenCTI for the target entity type (`Incident`, `Case-Incident`, or the `Sighting` entity type) — this is the name shown next to the field's label in OpenCTI's custom field configuration, and already includes its `x_opencti_cf_` prefix; do not strip it. Values support [Splunk tokens](https://docs.splunk.com/Documentation/Splunk/9.2.2/Alert/EmailNotificationTokens#Result_tokens), and are coerced to the type OpenCTI expects for that field (text, number, boolean, date, or a selection among the field's configured options). For a `multi_select` field, separate values with commas on the same line, e.g. `x_opencti_cf_impacted_systems=web,db`.

An unknown field name, or a value that does not match the field's type or its allowed options, is ignored for that one field: the incident, case or sighting is still created with the rest of its fields, and a warning is logged in `$SPLUNK_HOME/var/log/splunk/opencti_create_incident_modalert.log` (or `opencti_create_incident_response_modalert.log`, `opencti_create_sighting_modalert.log`).

7. To create a sighting, complete the form with the following settings:

| Parameter               | Description                                                                      | Scope    |
|-------------------------|----------------------------------------------------------------------------------|----------|
| `Sighting Of (value)`   | Value of what was sighted                                                        | Sighting |
| `Sighting Of (type)`    | Type of what was sighted (URL, Domain, IPV4, IPV6, File Hash, Indicator STIX ID) | Sighting |
| `Where Sighted (value)` | Value of the 'System' or 'Organization' that saw the sighting                    | Sighting |
| `Where Sighted (type)`  | 'System' or 'Organization' that saw the sighting                                 | Sighting |
| `Labels`                | Labels to apply, separated by commas or line breaks                              | Sighting |
| `Custom Fields`         | Custom field values, one `field_name=value` per line                             | Sighting |
| `False Positive`        | `true` flags the sighting as a false positive, `false` means it is not (also `yes`/`no`, `1`/`0`); empty to not set it | Sighting |
| `Description`           | Description of the sighting, for example an analyst comment                     | Sighting |
| `TLP`                   | Markings to be applied                                                           | Sighting |

The App builds the sighting ID from the sighted observable or indicator and the `Where Sighted` entity, so each new alert for the same pair is sent with the same ID. How OpenCTI handles it (update or duplicate, and whether `False Positive` and `Description` are updated) depends on its deduplication configuration. When `False Positive` holds a value that is not a boolean, it is ignored with a warning in the alert action logs and the sighting is still created. To fill both from the search, use tokens, for example `$result.is_false_positive$` and `$result.analyst_comment$`.

To sight an indicator that already exists in OpenCTI (instead of an observable), select the `Indicator STIX ID` type and pass the STIX ID of the indicator (`indicator--<uuid>`) as value. The sighting then directly references the indicator, so OpenCTI rules such as "Raise incident based on sighting" apply. Indicators imported by the app are stored in the `opencti_indicators` KV Store, for example:

```
... | lookup opencti_indicators value OUTPUT id AS indicator_id
    | where isnotnull(indicator_id)
    | mvexpand indicator_id
```

Then set `Sighting Of (value)` to `$result.indicator_id$`. Only one indicator ID per result is accepted.

Configure the alert with **Trigger: For each result** (see the note on tokens below).

If the indicator does not exist in OpenCTI, the sighting is rejected by OpenCTI when the bundle is ingested.

You can use [Splunk "tokens"](https://docs.splunk.com/Documentation/Splunk/9.2.2/Alert/EmailNotificationTokens#Result_tokens) as variables in the form to contextualize the data imported into OpenCTI.
Tokens represent data that a search generates. They work as placeholders or variables for data values that populate when the search completes.

`Labels` accepts labels separated by commas or line breaks, so a multivalue field can be passed as a token. For example, to apply the labels of the matched OpenCTI indicators (stored in the `opencti_indicators` KV Store):

```
... | lookup opencti_indicators value OUTPUT labels AS ioc_labels
```

Then set `Labels` to `splunk,$result.ioc_labels$`: each value of `ioc_labels` becomes a separate label.

Splunk resolves `$result.<field>$` tokens from the first result only. To use the values of every result, configure the alert with **Trigger: For each result**.

Example of a configuration to create an incident in OpenCTI

![](./.github/img/alert_example.png "Alert Example")

### Observables extraction

To extract and model alert fields as OpenCTI observables attached to the incident or incident response case, the Add-on purpose two methods describe below.

#### CIM model

The “CIM model” method is based on the definition of CIM model fields. With this method, the Add-on will extract all the following fields and model them as follows:

| CIM Field         | Observable type                     |
|-------------------|-------------------------------------|
| `url`             | URL observable                      | 
| `url_domain`      | Domain observable                   |                       
| `user`            | User account observable             |                            
| `user_name`       | User account observable             | 
| `user_agent`      | User agent Observable               |
| `http_user_agent` | User agent Observable               |
| `dest`            | IPv4 or IPv6 or Hostname observable |
| `dest_ip`         | IPv4 or IPv6 observable             |
| `src`             | IPv4 or IPv6 or Hostname observable |
| `src_ip`          | IPv4 or IPv6 observable             |
| `file_hash`       | File observable                     |
| `file_name`       | File observable                     |


#### Field mapping

The “Field mapping” method searches for event fields starting with the string “octi_” and ending with an observable type.
The following list describe list of supported fields:

| OCTI Field                         | Observable type                       |
|------------------------------------|---------------------------------------|
| `octi_ip`                          | IPv4 or IPv6 observable               | 
| `octi_url`                         | URL observable                        |
| `octi_domain`                      | Domain observable                     |                       
| `octi_hash`                        | File observable                       |                       
| `octi_email_addr`                  | Email address observable              |                       
| `octi_user_agent`                  | User agent observable                 |                       
| `octi_mutex`                       | Mutex observable                      |                       
| `octi_text`                        | Text observable                       |                       
| `octi_windows_registry_key`        | Windows Registry Key observable       |                       
| `octi_windows_registry_value_type` | Windows Registry Key Value observable |                       
| `octi_directory`                   | Directory observable                  |                       
| `octi_email_message`               | Email message observable              |    
| `octi_file_name`                   | File observable                       |    
| `octi_mac_addr`                    | MAC address observable                | 
| `octi_user_account`                | User account address observable       |    

You can use the Splunk ```eval``` command to create a new field based on the value of another field.

Example:

```sourcetype=* | lookup opencti_indicators value as url_domain OUTPUT id as match_ioc_id | search match_ioc_id=* | eval octi_domain=url_domain | eval octi_url=url ```


Logs related to OpenCTI customer alerts are available in the following two log file:

```$SPLUNK_HOME/var/log/splunk/opencti_create_incident_modalert.log```

```$SPLUNK_HOME/var/log/splunk/opencti_create_incident_response_modalert.log```