# Zscaler ZPA

This integration is for Zscaler Private Access logs and metrics. It can be used
to receive logs and metrics sent by LSS Log Receiver on respective TCP ports.

The log message is expected to be in JSON format. The data is mapped to
ECS fields where applicable and the remaining fields are written under
`zscaler_zpa.<data-stream-name>.*`.

## Setup steps

1. Enable the integration with the TCP input.
2. Configure the Zscaler LSS Log Receiver to send logs to the Elastic Agent
that is running this integration. See [_Setup Log Receiver_](https://help.zscaler.com/zpa/configuring-log-receiver). Use the IP address/hostname of the Elastic Agent as the 'Log Receiver Domain or IP Address', and use the listening port of the Elastic Agent as the 'TCP Port' on the _Add Log Receiver_ configuration screen.
3. *Please make sure to use the latest version of given response formats.*

## ZPA Log Receiver Setup

For detailed docs on setting up the ZPA log receiver, refer to the Zscaler documentation at
- [About the Log Streaming Service](https://help.zscaler.com/zpa/about-log-streaming-service)
- [Configuring a Log Receiver](https://help.zscaler.com/zpa/configuring-log-receiver)

**Domain or IP**: Use the IP address/hostname of the Elastic Agent  
**TCP port**: Use the listening port of the Elastic Agent

With the default **Listen Address** of `localhost`, only an App Connector on the same host as the Elastic Agent can deliver logs. Set it to `0.0.0.0`, or to the address of a specific interface, to accept logs from other hosts.

Use one log receiver per log type, pointed at the listening port of the matching data stream. LSS can resend up to 15 minutes of logs after a connection outage, so duplicate records are possible.

### Log templates with `version` and `sourcetype` keys

Data streams whose response format starts with `version` and `sourcetype` keys have an advanced **Require Strict Field/Version Check** setting, which is off by default. When it is on, a record gets an `error.message` if its `version` or `sourcetype` is missing or doesn't match the data stream. Such records are still indexed.

## Compatibility

This package has been tested against `Zscaler Private Access Client Connector version 3.7.1.44`

## Documentation and configuration

### App Connector Status Logs

Default port: _9015_

Vendor documentation: https://help.zscaler.com/zpa/about-connector-status-log-fields

Zscaler App Connector Status response format (v3):  
```
{"version":"v3","sourcetype":"zscaler_zpa.app_connector_status","LogTimestamp": %j{LogTimestamp:time},"Customer": %j{Customer},"SessionID": %j{SessionID},"SessionType": %j{SessionType},"SessionStatus": %j{SessionStatus},"Version": %j{Version},"Platform": %j{Platform},"ZEN": %j{ZEN},"Connector": %j{Connector},"ConnectorGroup": %j{ConnectorGroup},"PrivateIP": %j{PrivateIP},"PublicIP": %j{PublicIP},"Latitude": %f{Latitude},"Longitude": %f{Longitude},"CountryCode": %j{CountryCode},"TimestampAuthentication": %j{TimestampAuthentication:iso8601},"TimestampUnAuthentication": %j{TimestampUnAuthentication:iso8601},"CPUUtilization": %d{CPUUtilization},"MemUtilization": %d{MemUtilization},"ServiceCount": %d{ServiceCount},"InterfaceDefRoute": %j{InterfaceDefRoute},"DefRouteGW": %j{DefRouteGW},"PrimaryDNSResolver": %j{PrimaryDNSResolver},"HostStartTime": %j{HostStartTime},"ConnectorStartTime": %j{ConnectorStartTime},"NumOfInterfaces": %d{NumOfInterfaces},"BytesRxInterface": %d{BytesRxInterface},"PacketsRxInterface": %d{PacketsRxInterface},"ErrorsRxInterface": %d{ErrorsRxInterface},"DiscardsRxInterface": %d{DiscardsRxInterface},"BytesTxInterface": %d{BytesTxInterface},"PacketsTxInterface": %d{PacketsTxInterface},"ErrorsTxInterface": %d{ErrorsTxInterface},"DiscardsTxInterface": %d{DiscardsTxInterface},"TotalBytesRx": %d{TotalBytesRx},"TotalBytesTx": %d{TotalBytesTx},"MicroTenantID": %j{MicroTenantID}}\n
```

Sample Response: 
```json
{"version":"v3","sourcetype":"zscaler_zpa.app_connector_status","LogTimestamp":"Wed Jul 3 05:17:22 2019","Customer":"Safe March","SessionID":"8A64Qwj9zCkfYDGJVoUZ","SessionType":"ZPN_ASSISTANT_BROKER_CONTROL","SessionStatus":"ZPN_STATUS_AUTHENTICATED","Version":"19.20.3","Platform":"el7","ZEN":"US-NY-8179","Connector":"Seattle App Connector 1","ConnectorGroup":"Azure App Connectors","PrivateIP":"10.0.0.4","PublicIP":"0.0.0.0","Latitude":47,"Longitude":-122,"CountryCode":"","TimestampAuthentication":"2019-06-27T05:05:23.348Z","TimestampUnAuthentication":"","CPUUtilization":1,"MemUtilization":20,"ServiceCount":2,"InterfaceDefRoute":"eth0","DefRouteGW":"10.0.0.1","PrimaryDNSResolver":"168.63.129.16","HostStartTime":"1513229995","ConnectorStartTime":"1555920005","NumOfInterfaces":2,"BytesRxInterface":319831966346,"PacketsRxInterface":1617569938,"ErrorsRxInterface":0,"DiscardsRxInterface":0,"BytesTxInterface":192958782635,"PacketsTxInterface":1797471190,"ErrorsTxInterface":0,"DiscardsTxInterface":0,"TotalBytesRx":10902554,"TotalBytesTx":48931771,"MicroTenantID":"0"}
```

### Audit Logs

Default port: _9016_

Vendor documentation: https://help.zscaler.com/zpa/about-audit-log-fields

Zscaler Audit response format (v2):  
```
{"version":"v2","sourcetype":"zscaler_zpa.audit","ModifiedTime":%j{modifiedTime:iso8601},"CreationTime":%j{creationTime:iso8601},"ModifiedBy":%d{modifiedBy},"RequestID":%j{requestId},"SessionID":%j{sessionId},"AuditOldValue":%j{auditOldValue},"AuditNewValue":%j{auditNewValue},"AuditOperationType":%j{auditOperationType},"ObjectType":%j{objectType},"ObjectName":%j{objectName},"ObjectID":%d{objectId},"CustomerID":%d{customerId},"User":%j{modifiedByUser},"ClientAuditUpdate":%d{clientAuditUpdate}}\n
```

Sample Response: 
```json
{"version":"v2","sourcetype":"zscaler_zpa.audit","ModifiedTime":"2021-11-17T04:29:38.000Z","CreationTime":"2021-11-17T04:29:38.000Z","ModifiedBy":12345678901234567,"RequestID":"11111111-1111-1111-1111-111111111111","SessionID":"1idn23nlfm2q1txa5h3r4mep6","AuditOldValue":"","AuditNewValue":"{\"id\":\"72058340288495701\",\"name\":\"Some-Name\",\"domainOrIpAddress\":\"1.0.0.1\",\"description\":\"This is a description field\",\"enabled\":\"true\"}","AuditOperationType":"Create","ObjectType":"Server","ObjectName":"Some-Name","ObjectID":12345678901234567,"CustomerID":98765432109876543,"User":"zpaadmin@xxxxxxxxxxxxxxxxx.zpa-customer.com","ClientAuditUpdate":0}
```

### Browser Access Logs

Default port: _9017_

Vendor documentation: https://help.zscaler.com/zpa/about-browser-access-log-fields

Zscaler Browser Access response format (v2):  
```
{"version":"v2","sourcetype":"zscaler_zpa.browser_access","LogTimestamp":%j{LogTimestamp:time},"ConnectionID":%j{ConnectionID},"Exporter":%j{Exporter},"TimestampRequestReceiveStart":%j{TimestampRequestReceiveStart:iso8601},"TimestampRequestReceiveHeaderFinish":%j{TimestampRequestReceiveHeaderFinish:iso8601},"TimestampRequestReceiveFinish":%j{TimestampRequestReceiveFinish:iso8601},"TimestampRequestTransmitStart":%j{TimestampRequestTransmitStart:iso8601},"TimestampRequestTransmitFinish":%j{TimestampRequestTransmitFinish:iso8601},"TimestampResponseReceiveStart":%j{TimestampResponseReceiveStart:iso8601},"TimestampResponseReceiveFinish":%j{TimestampResponseReceiveFinish:iso8601},"TimestampResponseTransmitStart":%j{TimestampResponseTransmitStart:iso8601},"TimestampResponseTransmitFinish":%j{TimestampResponseTransmitFinish:iso8601},"TotalTimeRequestReceive":%d{TotalTimeRequestReceive},"TotalTimeRequestTransmit":%d{TotalTimeRequestTransmit},"TotalTimeResponseReceive":%d{TotalTimeResponseReceive},"TotalTimeResponseTransmit":%d{TotalTimeResponseTransmit},"TotalTimeConnectionSetup":%d{TotalTimeConnectionSetup},"TotalTimeServerResponse":%d{TotalTimeServerResponse},"Method":%j{Method},"Protocol":%j{Protocol},"Host":%j{Host},"URL":%j{URL},"UserAgent":%j{UserAgent},"XFF":%j{XFF},"NameID":%j{NameID},"StatusCode":%d{StatusCode},"RequestSize":%d{RequestSize},"ResponseSize":%d{ResponseSize},"ApplicationPort":%d{ApplicationPort},"ClientPublicIp":%j{ClientPublicIp},"ClientPublicPort":%d{ClientPublicPort},"ClientPrivateIp":%j{ClientPrivateIp},"Customer":%j{Customer},"ConnectionStatus":%j{ConnectionStatus},"ConnectionReason":%j{ConnectionReason},"Origin":%j{Origin},"CorsToken":%j{CorsToken}}\n
```

Sample Response: 
```json
{"version":"v2","sourcetype":"zscaler_zpa.browser_access","LogTimestamp":"Wed Jul 3 05:12:25 2019","ConnectionID":"","Exporter":"unset","TimestampRequestReceiveStart":"2019-07-03T05:12:25.723Z","TimestampRequestReceiveHeaderFinish":"2019-07-03T05:12:25.723Z","TimestampRequestReceiveFinish":"2019-07-03T05:12:25.723Z","TimestampRequestTransmitStart":"2019-07-03T05:12:25.790Z","TimestampRequestTransmitFinish":"2019-07-03T05:12:25.790Z","TimestampResponseReceiveStart":"2019-07-03T05:12:25.791Z","TimestampResponseReceiveFinish":"2019-07-03T05:12:25.791Z","TimestampResponseTransmitStart":"2019-07-03T05:12:25.791Z","TimestampResponseTransmitFinish":"2019-07-03T05:12:25.791Z","TotalTimeRequestReceive":127,"TotalTimeRequestTransmit":21,"TotalTimeResponseReceive":73,"TotalTimeResponseTransmit":13,"TotalTimeConnectionSetup":66995,"TotalTimeServerResponse":1349,"Method":"GET","Protocol":"HTTPS","Host":"portal.beta.zdemo.net","URL":"/media/Regular.woff","UserAgent":"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/12.1.1 Safari/605.1.15","XFF":"","NameID":"admin@zdemo.net","StatusCode":304,"RequestSize":615,"ResponseSize":331,"ApplicationPort":443,"ClientPublicIp":"175.16.199.1","ClientPublicPort":60006,"ClientPrivateIp":"","Customer":"ANZ Team/zdemo in beta","ConnectionStatus":"","ConnectionReason":""}
```

### User Activity Logs

Default port: _9018_

Vendor documentation: https://help.zscaler.com/zpa/about-user-activity-log-fields

Zscaler User Activity response format (v2):  
```
{"version":"v2","sourcetype":"zscaler_zpa.user_activity","LogTimestamp": %j{LogTimestamp:time},"Customer": %j{Customer},"SessionID": %j{SessionID},"ConnectionID": %j{ConnectionID},"InternalReason": %j{InternalReason},"ConnectionStatus": %j{ConnectionStatus},"IPProtocol": %d{IPProtocol},"DoubleEncryption": %d{DoubleEncryption},"Username": %j{Username},"ServicePort": %d{ServicePort},"ClientPublicIP": %j{ClientPublicIP},"ClientPrivateIP": %j{ClientPrivateIP},"ClientLatitude": %f{ClientLatitude},"ClientLongitude": %f{ClientLongitude},"ClientCountryCode": %j{ClientCountryCode},"ClientZEN": %j{ClientZEN},"Policy": %j{Policy},"Connector": %j{Connector},"ConnectorZEN": %j{ConnectorZEN},"ConnectorIP": %j{ConnectorIP},"ConnectorPort": %d{ConnectorPort},"Host": %j{Host},"Application": %j{Application},"AppGroup": %j{AppGroup},"Server": %j{Server},"ServerIP": %j{ServerIP},"ServerPort": %d{ServerPort},"PolicyProcessingTime": %d{PolicyProcessingTime},"ServerSetupTime": %d{ServerSetupTime},"TimestampConnectionStart": %j{TimestampConnectionStart:iso8601},"TimestampConnectionEnd": %j{TimestampConnectionEnd:iso8601},"TimestampCATx": %j{TimestampCATx:iso8601},"TimestampCARx": %j{TimestampCARx:iso8601},"TimestampAppLearnStart": %j{TimestampAppLearnStart:iso8601},"TimestampZENFirstRxClient": %j{TimestampZENFirstRxClient:iso8601},"TimestampZENFirstTxClient": %j{TimestampZENFirstTxClient:iso8601},"TimestampZENLastRxClient": %j{TimestampZENLastRxClient:iso8601},"TimestampZENLastTxClient": %j{TimestampZENLastTxClient:iso8601},"TimestampConnectorZENSetupComplete": %j{TimestampConnectorZENSetupComplete:iso8601},"TimestampZENFirstRxConnector": %j{TimestampZENFirstRxConnector:iso8601},"TimestampZENFirstTxConnector": %j{TimestampZENFirstTxConnector:iso8601},"TimestampZENLastRxConnector": %j{TimestampZENLastRxConnector:iso8601},"TimestampZENLastTxConnector": %j{TimestampZENLastTxConnector:iso8601},"ZENTotalBytesRxClient": %d{ZENTotalBytesRxClient},"ZENBytesRxClient": %d{ZENBytesRxClient},"ZENTotalBytesTxClient": %d{ZENTotalBytesTxClient},"ZENBytesTxClient": %d{ZENBytesTxClient},"ZENTotalBytesRxConnector": %d{ZENTotalBytesRxConnector},"ZENBytesRxConnector": %d{ZENBytesRxConnector},"ZENTotalBytesTxConnector": %d{ZENTotalBytesTxConnector},"ZENBytesTxConnector": %d{ZENBytesTxConnector},"Idp": %j{Idp},"ClientToClient": %j{c2c},"ClientCity": %j{ClientCity},"MicroTenantID": %j{MicroTenantID},"AppMicroTenantID": %j{AppMicroTenantID},"PRAConnectionID": %j{PRAConnectionID},"PRAConsoleType": %j{PRAConsoleType},"PRAApprovalID": %d{PRAApprovalID},"PRACapabilityPolicyID": %d{PRACapabilityPolicyID},"PRACredentialPolicyID": %d{PRACredentialPolicyID},"PRACredentialUserName": %j{PRACredentialUserName},"PRACredentialLoginType": %j{PRACredentialLoginType},"PRAErrorStatus": %j{PRAErrorStatus},"PRAFileTransferList": %j{PRAFileTransferList},"PRARecordingStatus": %j{PRARecordingStatus},"PRASharedUsersList": %j{PRASharedUsersList},"PRASessionType": %j{PRASessionType},"PRASharedMode": %j{PRASharedMode},"ConnectorZENSetupTime":%d{ConnectorZENSetupTime},"ConnectionSetupTime":%d{ConnectionSetupTime}}\n
```

Sample Response: 
```json
{"version":"v2","sourcetype":"zscaler_zpa.user_activity","LogTimestamp": "Fri May 31 17:35:42 2019","Customer": "Customer XYZ","SessionID": "LHJdkjmNDf12nclBsvwA","ConnectionID": "SqyZIMkg0JTj7EABsvwA,Q+EjXGdrvbF2lPiBbedm","InternalReason": "","ConnectionStatus": "active","IPProtocol": 6,"DoubleEncryption": 0,"Username": "ZPA LSS Client","ServicePort": 10011,"ClientPublicIP": "81.2.69.193","ClientPrivateIP": "","ClientLatitude": 45.000000,"ClientLongitude": -119.000000,"ClientCountryCode": "US","ClientZEN": "broker2b.pdx","Policy": "ANZ Lab Apps","Connector": "ZDEMO ANZ","ConnectorZEN": "broker2b.pdx","ConnectorIP": "67.43.156.12","ConnectorPort": 60266,"Host": "175.16.199.1","Application": "ANZ Lab Apps","AppGroup": "ANZ Lab Apps","Server": "0","ServerIP": "175.16.199.1","ServerPort": 10011,"PolicyProcessingTime": 28,"CAProcessingTime": 1330,"ServerSetupTime": 465,"AppLearnTime": 0,"TimestampConnectionStart": "2019-05-30T08:20:42.230Z","TimestampConnectionEnd": "","TimestampCATx": "2019-05-30T08:20:42.230Z","TimestampCARx": "2019-05-30T08:20:42.231Z","TimestampAppLearnStart": "","TimestampZENFirstRxClient": "2019-05-30T08:20:42.424Z","TimestampZENFirstTxClient": "","TimestampZENLastRxClient": "2019-05-31T17:34:27.348Z","TimestampZENLastTxClient": "","TimestampConnectorZENSetupComplete": "2019-05-30T08:20:42.422Z","TimestampZENFirstRxConnector": "","TimestampZENFirstTxConnector": "2019-05-30T08:20:42.424Z","TimestampZENLastRxConnector": "","TimestampZENLastTxConnector": "2019-05-31T17:34:27.348Z","ZENTotalBytesRxClient": 2406926,"ZENBytesRxClient": 7115,"ZENTotalBytesTxClient": 0,"ZENBytesTxClient": 0,"ZENTotalBytesRxConnector": 0,"ZENBytesRxConnector": 0,"ZENTotalBytesTxConnector": 2406926,"ZENBytesTxConnector": 7115,"Idp": "Example IDP Config","ClientCity": "Portland","MicroTenantID": "0","AppMicroTenantID": "0","PRAConnectionID": "","PRAConsoleType": "","PRAApprovalID": 0,"PRACapabilityPolicyID": 0,"PRACredentialPolicyID": 0,"PRACredentialUserName": "","PRACredentialLoginType": "","PRAErrorStatus": "","PRAFileTransferList": "","PRARecordingStatus": "","PRASharedUsersList": "","PRASessionType": "","PRASharedMode": "","ConnectorZENSetupTime":1640674274,"ConnectionSetupTime":1640675274}
```

**Note: In order to populate _Slowest Applications_ (visualization); _"ConnectorZENSetupTime"_ and _"ConnectionSetupTime"_ fields are added into the default response format of Zscaler User Activity Log above.**

### User Status Logs

Default port: _9019_

Vendor documentation: https://help.zscaler.com/zpa/about-user-status-log-fields

Zscaler User Status response format (v3):  
```
{"version":"v3","sourcetype":"zscaler_zpa.user_status","LogTimestamp": %j{LogTimestamp:time},"Customer": %j{Customer},"Username": %j{Username},"SessionID": %j{SessionID},"SessionStatus": %j{SessionStatus},"Version": %j{Version},"ZEN": %j{ZEN},"CertificateCN": %j{CertificateCN},"PrivateIP": %j{PrivateIP},"PublicIP": %j{PublicIP},"Latitude": %f{Latitude},"Longitude": %f{Longitude},"CountryCode": %j{CountryCode},"TimestampAuthentication": %j{TimestampAuthentication:iso8601},"TimestampUnAuthentication": %j{TimestampUnAuthentication:iso8601},"TotalBytesRx": %d{TotalBytesRx},"TotalBytesTx": %d{TotalBytesTx},"Idp": %j{Idp},"Hostname": %j{Hostname},"Platform": %j{Platform},"ClientType": %j{ClientType},"TrustedNetworks": [%j(,){TrustedNetworks}],"TrustedNetworksNames": [%j(,){TrustedNetworksNames}],"SAMLAttributes": %j{SAMLAttributes},"PosturesHit": [%j(,){PosturesHit}],"PosturesMiss": [%j(,){PosturesMiss}],"ZENLatitude": %f{ZENLatitude},"ZENLongitude": %f{ZENLongitude},"ZENCountryCode": %j{ZENCountryCode},"FQDNRegistered": %j{fqdn_registered},"FQDNRegisteredError": %j{fqdn_register_error},"City": %j{City},"MicroTenantID": %j{MicroTenantID}}\n
```

Sample Response: 
```json
{"version":"v3","sourcetype":"zscaler_zpa.user_status","LogTimestamp":"Fri May 31 17:34:48 2019","Customer":"Customer XYZ","Username":"ZPA LSS Client","SessionID":"vkczUERSLl88Y+ytH8v5","SessionStatus":"ZPN_STATUS_AUTHENTICATED","Version":"19.12.0-36-g87dad18","ZEN":"broker2b.pdx","CertificateCN":"loggerz2x.pde.zpabeta.net","PrivateIP":"","PublicIP":"81.2.69.144","Latitude":45,"Longitude":-119,"CountryCode":"US","TimestampAuthentication":"2019-05-29T21:18:38.000Z","TimestampUnAuthentication":"","TotalBytesRx":31274866,"TotalBytesTx":25424152,"Idp":"IDP Config","Hostname":"DESKTOP-99HCSJ1","Platform":"windows","ClientType":"zpn_client_type_zapp","TrustedNetworks":"TN1_stc1","TrustedNetworksNames":"145248739466696953","SAMLAttributes":"myname:user,myemail:user@zscaler.com","PosturesHit":"sm-posture1,sm-posture2","PosturesMiss":"sm-posture11,sm-posture12","ZENLatitude":47,"ZENLongitude":-122,"ZENCountryCode":"","City":"Portland","MicroTenantID":"0"}
```

### AppProtection Logs

Default port: _9020_

Vendor documentation: https://help.zscaler.com/zpa/understanding-appprotection-log-fields

Zscaler AppProtection response format (v1):  
```
{"version":"v1","sourcetype":"zscaler_zpa.app_protection","LogTimestamp": %j{LogTimestamp:time},"Customer": %j{Customer},"ConnectionID": %j{ConnectionID},"UserID": %j{UserID},"AssistantID": %j{AssistantID},"ExchangeSequenceIndex": %d{ExchangeSequenceIndex},"TimestampRequestReceiveStart": %d{TimestampRequestReceiveStart},"TimestampRequestReceiveHeaderFinish": %d{TimestampRequestReceiveHeaderFinish},"TimestampRequestReceiveFinish": %d{TimestampRequestReceiveFinish},"TimestampRequestTransmitStart": %d{TimestampRequestTransmitStart},"TimestampRequestTransmitFinish": %d{TimestampRequestTransmitFinish},"TimestampResponseReceiveStart": %d{TimestampResponseReceiveStart},"TimestampResponseReceiveFinish": %d{TimestampResponseReceiveFinish},"TimestampResponseTransmitStart": %d{TimestampResponseTransmitStart},"TimestampResponseTransmitFinish": %d{TimestampResponseTransmitFinish},"TotalTimeRequestReceive": %d{TotalTimeRequestReceive},"TotalTimeRequestTransmit": %d{TotalTimeRequestTransmit},"TotalTimeResponseReceive": %d{TotalTimeResponseReceive},"TotalTimeResponseTransmit": %d{TotalTimeResponseTransmit},"Domain": %j{Domain},"Method": %j{Method},"Protocol": %j{Protocol},"ProtocolVersion": %j{ProtocolVersion},"ContentType": %j{ContentType},"ContentEncoding": %j{ContentEncoding},"TransferEncoding": %j{TransferEncoding},"Host": %j{Host},"Destination": %j{Destination},"OriginDomain": %j{OriginDomain},"URL": %j{URL},"UserAgent": %j{UserAgent},"HTTPError": %j{HTTPError},"ClientPublicIp": %j{ClientPublicIp},"ClientPort": %d{ClientPort},"UpgradeHeaderPresent": %d{UpgradeHeaderPresent},"StatusCode": %d{StatusCode},"RequestHdrSize": %d{RequestHdrSize},"ResponseHdrSize": %d{ResponseHdrSize},"RequestBodySize": %d{RequestBodySize},"ResponseBodySize": %d{ResponseBodySize},"Application": %d{Application},"ApplicationGroup": %d{ApplicationGroup},"InspectionPolicy": %d{InspectionPolicy},"InspectionProfile": %d{InspectionProfile},"ParanoiaLevel": %d{ParanoiaLevel},"InspectionControlsHitCount": %d{InspectionControlsHitCount},"InspectionRuleProcessingTime": %d{InspectionRuleProcessingTime},"InspectionReqHeadersProcessingTime": %d{InspectionReqHeadersProcessingTime},"InspectionReqBodyProcessingTime": %d{InspectionReqBodyProcessingTime},"InspectionRespHeadersProcessingTime": %d{InspectionRespHeadersProcessingTime},"InspectionRespBodyProcessingTime": %d{InspectionRespBodyProcessingTime},"CertificateId": %d{CertificateId},"DoubleEncryption": %d{DoubleEncryption},"SSLInspection": %d{SSLInspection},"TotalBytesProcessed": %d{TotalBytesProcessed},"InspectionControls": [%j(,){InspectionControlArray}],"InspectionControlTypes": [%j(,){ControlTypeArray}],"InspectionControlCategories": [%j(,){InspectionControlCategories}],"Actions": [%j(,){Actions}],"Severities": [%j(,){SeveritiesArray}],"Descriptions": [%j(,){DescriptiveExplanationsArray}]}\n
```

Sample Response: 
```json
{"version":"v1","sourcetype":"zscaler_zpa.app_protection","LogTimestamp": "Mon Nov  2 15:32:26 2026","Customer": "Example Corp","ConnectionID": "q7Rk2LmXw9TfB4vNe1Hs,Zp3YdG8uKc+Wj0aQxE5n","UserID": "10000001","AssistantID": "Example Connector-1700000000001","ExchangeSequenceIndex": 0,"TimestampRequestReceiveStart": 1793633546400202,"TimestampRequestReceiveHeaderFinish": 1793633546400227,"TimestampRequestReceiveFinish": 1793633546401233,"TimestampRequestTransmitStart": 0,"TimestampRequestTransmitFinish": 0,"TimestampResponseReceiveStart": 1793633546404520,"TimestampResponseReceiveFinish": 1793633546404612,"TimestampResponseTransmitStart": 0,"TimestampResponseTransmitFinish": 1793633546404684,"TotalTimeRequestReceive": 0,"TotalTimeRequestTransmit": 0,"TotalTimeResponseReceive": 92,"TotalTimeResponseTransmit": 0,"Domain": "dvwa.example.com","Method": "GET","Protocol": "HTTP","ProtocolVersion": "1.1","ContentType": "","ContentEncoding": "","TransferEncoding": "","Host": "dvwa.example.com","Destination": "dvwa.example.com","OriginDomain": "","URL": "/","UserAgent": "Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36","HTTPError": "success","ClientPublicIp": "203.0.113.11","ClientPort": 80,"UpgradeHeaderPresent": 0,"StatusCode": 302,"RequestHdrSize": 364,"ResponseHdrSize": 405,"RequestBodySize": 0,"ResponseBodySize": 0,"Application": 216172782113784001,"ApplicationGroup": 216172782113783942,"InspectionPolicy": 216172782113784010,"InspectionProfile": 216172782113784008,"ParanoiaLevel": 4,"InspectionControlsHitCount": 0,"InspectionRuleProcessingTime": 2798,"InspectionReqHeadersProcessingTime": 964,"InspectionReqBodyProcessingTime": 1758,"InspectionRespHeadersProcessingTime": 34,"InspectionRespBodyProcessingTime": 42,"CertificateId": 0,"DoubleEncryption": 0,"SSLInspection": 0,"TotalBytesProcessed": 0,"InspectionControls": [],"InspectionControlTypes": [],"InspectionControlCategories": [],"Actions": [],"Severities": [],"Descriptions": []}
```

**Note: AppProtection logs are only produced when the ZPA AppProtection add-on is in use. Records where AppProtection controls were hit are indexed with `event.kind: alert`. This data stream is enabled by default, so upgrading adds a listener on port 9020.**

### Microsegmentation Flow Logs

Default port: _9021_

Vendor documentation: https://help.zscaler.com/zpa/understanding-microsegmentation-flow-log-fields

Zscaler Microsegmentation Flow response format (v1):  
```
{"version":"v1","sourcetype":"zscaler_zpa.microsegmentation_flow","LogTimestamp": %j{LogTimestamp:time},"Customer": %j{Customer},"AgentID": %j{AgentID},"AgentName": %j{AgentName},"ResourceID": %j{ResourceID},"ResourceName": %j{ResourceName},"AppZoneID": %j{AppZoneID},"AppZoneName": %j{AppZoneName},"ConnectionStartTime": %j{ConnectionStartTime:iso8601},"SourceIP": %j{SourceIP},"DestinationIP": %j{DestinationIP},"SourcePorts": [%d(,){SourcePorts}],"DestinationPort": %d{DestinationPort},"Protocol": %d{Protocol},"AppName": [%j(,){AppName}],"AppExecutablePath": [%j(,){AppExecutablePath}],"Direction": %j{Direction},"PolicyID": %j{PolicyID},"PolicyName": %j{PolicyName},"EnforcementReason": %j{EnforcementReason},"EnforcementAction": %j{EnforcementAction},"EnforcementDisposition": %j{EnforcementDisposition}}\n
```

Sample Response: 
```json
{"version":"v1","sourcetype":"zscaler_zpa.microsegmentation_flow","LogTimestamp": "Mon Nov  2 15:40:18 2026","Customer": "Example Corp","AgentID": "71234567890123456-98032e15dee3d704713d9a8368a2c50f","AgentName": "srv-app-01.example.com-98032e15dee3d704713d9a8368a2c50f","ResourceID": "71234567890123456-8fe5a00c3ad21356fc301228968e970c","ResourceName": "srv-app-01.example.com","AppZoneID": "71234567890123456-6547eeb570535a78db73d4b2c59cdc01","AppZoneName": "example-zone-app","ConnectionStartTime": "2026-11-02T15:40:13.463Z","SourceIP": "192.0.2.10","DestinationIP": "192.0.2.20","SourcePorts": [45566,45568,45582,45584,45586],"DestinationPort": 1443,"Protocol": 6,"AppName": ["ncat"],"AppExecutablePath": ["/usr/bin/ncat"],"Direction": "OUTBOUND","PolicyID": "71234567890123456-b435222fdcaa2795a9ff0032c27e9181","PolicyName": "example_app_to_api_allow","EnforcementReason": "RULE","EnforcementAction": "ALLOW","EnforcementDisposition": "CONNECTED"}
```

**Note: Microsegmentation Flow logs are only produced when Zscaler Microsegmentation is provisioned for the tenant. This data stream is enabled by default, so upgrading adds a listener on port 9021.**

### Private Service Edge Status Logs

Default port: _9022_

Vendor documentation: https://help.zscaler.com/zpa/understanding-private-service-edge-status-log-fields

Zscaler Private Service Edge Status response format (v1):  
```
{"version":"v1","sourcetype":"zscaler_zpa.private_service_edge_status","LogTimestamp": %j{LogTimestamp:time},"Customer": %j{Customer},"SessionID": %j{SessionID},"SessionType": %j{SessionType},"SessionStatus": %j{SessionStatus},"Version": %j{Version},"PackageVersion": %j{PackageVersion},"Platform": %j{Platform},"ZEN": %j{ZEN},"ServiceEdge": %j{ServiceEdge},"ServiceEdgeGroup": %j{ServiceEdgeGroup},"PrivateIP": %j{PrivateIP},"PublicIP": %j{PublicIP},"Latitude": %f{Latitude},"Longitude": %f{Longitude},"CountryCode": %j{CountryCode},"TimestampAuthentication": %j{TimestampAuthentication:iso8601},"TimestampUnAuthentication": %j{TimestampUnAuthentication:iso8601},"CPUUtilization": %d{CPUUtilization},"MemUtilization": %d{MemUtilization},"InterfaceDefRoute": %j{InterfaceDefRoute},"DefRouteGW": %j{DefRouteGW},"PrimaryDNSResolver": %j{PrimaryDNSResolver},"HostUpTime": %j{HostUpTime},"ServiceEdgeStartTime": %j{ServiceEdgeStartTime},"NumOfInterfaces": %d{NumOfInterfaces},"BytesRxInterface": %d{BytesRxInterface},"PacketsRxInterface": %d{PacketsRxInterface},"ErrorsRxInterface": %d{ErrorsRxInterface},"DiscardsRxInterface": %d{DiscardsRxInterface},"BytesTxInterface": %d{BytesTxInterface},"PacketsTxInterface": %d{PacketsTxInterface},"ErrorsTxInterface": %d{ErrorsTxInterface},"DiscardsTxInterface": %d{DiscardsTxInterface},"TotalBytesRx": %d{TotalBytesRx},"TotalBytesTx": %d{TotalBytesTx},"MicroTenantID": %j{MicroTenantID}}\n
```

Sample Response: 
```json
{"version":"v1","sourcetype":"zscaler_zpa.private_service_edge_status","LogTimestamp": "Wed Dec  1 10:38:41 2021","Customer": "Example Corp","SessionID": "Xk3pQ9vLm2Rt7bNc4WzA","SessionType": "ZPN_TUNNEL_CONTROL","SessionStatus": "ZPN_STATUS_AUTHENTICATED","Version": "21.268.1-341-g71d6f30","PackageVersion": "","Platform": "el7","ZEN": "US-CA-1001","ServiceEdge": "Example PSE-1700000000001","ServiceEdgeGroup": "Example PSE Group","PrivateIP": "10.10.20.15","PublicIP": "198.51.100.40","Latitude": 0.000000,"Longitude": 0.000000,"CountryCode": "","TimestampAuthentication": "2021-12-01T10:34:42.067Z","TimestampUnAuthentication": "","CPUUtilization": 0,"MemUtilization": 3,"InterfaceDefRoute": "","DefRouteGW": "10.10.20.1","PrimaryDNSResolver": "10.10.0.2","HostUpTime": "1636416451","ServiceEdgeStartTime": "1638354879","NumOfInterfaces": 2,"BytesRxInterface": 15435341381,"PacketsRxInterface": 144152768,"ErrorsRxInterface": 0,"DiscardsRxInterface": 2058,"BytesTxInterface": 22304497040,"PacketsTxInterface": 149703945,"ErrorsTxInterface": 0,"DiscardsTxInterface": 0,"TotalBytesRx": 5257,"TotalBytesTx": 7543,"MicroTenantID": "216172782113784200"}
```

**Note: Private Service Edge Status logs are only produced for Private Service Edges deployed in your environment. This data stream is enabled by default, so upgrading adds a listener on port 9022.**

### Private Cloud Controller Status Logs

Default port: _9023_

Vendor documentation: https://help.zscaler.com/zpa/understanding-private-cloud-controller-status-log-fields

Zscaler Private Cloud Controller Status response format (v1):  
```
{"version":"v1","sourcetype":"zscaler_zpa.private_cloud_controller_status","LogTimestamp": %j{LogTimestamp:time},"Customer": %j{Customer},"SessionID": %j{SessionID},"SessionType": %j{SessionType},"SessionStatus": %j{SessionStatus},"Version": %j{Version},"PackageVersion": %j{PackageVersion},"Platform": %j{Platform},"ZEN": %j{ZEN},"PrivateCloudController": %j{SiteController},"PrivateCloudControllerGroup": %j{SiteControllerGroup},"PrivateIP": %j{PrivateIP},"PublicIP": %j{PublicIP},"Latitude": %f{Latitude},"Longitude": %f{Longitude},"CountryCode": %j{CountryCode},"TimestampAuthentication": %j{TimestampAuthentication:iso8601},"TimestampUnAuthentication": %j{TimestampUnAuthentication:iso8601},"CPUUtilization": %d{CPUUtilization},"MemUtilization": %d{MemUtilization},"InterfaceDefRoute": %j{InterfaceDefRoute},"DefRouteGW": %j{DefRouteGW},"PrimaryDNSResolver": %j{PrimaryDNSResolver},"HostUpTime": %j{HostUpTime},"PrivateCloudControllerStartTime": %j{SiteControllerStartTime},"NumOfInterfaces": %d{NumOfInterfaces},"BytesRxInterface": %d{BytesRxInterface},"PacketsRxInterface": %d{PacketsRxInterface},"ErrorsRxInterface": %d{ErrorsRxInterface},"DiscardsRxInterface": %d{DiscardsRxInterface},"BytesTxInterface": %d{BytesTxInterface},"PacketsTxInterface": %d{PacketsTxInterface},"ErrorsTxInterface": %d{ErrorsTxInterface},"DiscardsTxInterface": %d{DiscardsTxInterface},"TotalBytesRx": %d{TotalBytesRx},"TotalBytesTx": %d{TotalBytesTx},"MicroTenantID": %j{MicroTenantID}}\n
```

Sample Response: 
```json
{"version":"v1","sourcetype":"zscaler_zpa.private_cloud_controller_status","LogTimestamp": "Wed Aug 21 09:23:34 2024","Customer": "Example Corp","SessionID": "Qm8sTz2Lw5Yc1Hn6Ve0B","SessionType": "ZPN_TUNNEL_CONTROL","SessionStatus": "ZPN_STATUS_AUTHENTICATED","Version": "24.353.4-230-g1d191f1abe","PackageVersion": "","Platform": "el7","ZEN": "unset","PrivateCloudController": "Example PCC-1","PrivateCloudControllerGroup": "Example PCC Group","PrivateIP": "10.18.11.214","PublicIP": "10.18.11.214","Latitude": 12.971599,"Longitude": 77.594563,"CountryCode": "IN","TimestampAuthentication": "2024-08-21T09:23:34.903Z","TimestampUnAuthentication": "","CPUUtilization": 7,"MemUtilization": 4,"InterfaceDefRoute": "eth0","DefRouteGW": "10.18.0.1","PrimaryDNSResolver": "10.18.0.2","HostUpTime": "1718277251","PrivateCloudControllerStartTime": "1724232211","NumOfInterfaces": 5,"BytesRxInterface": 65413384825,"PacketsRxInterface": 654880671,"ErrorsRxInterface": 0,"DiscardsRxInterface": 0,"BytesTxInterface": 59824288939,"PacketsTxInterface": 652135932,"ErrorsTxInterface": 0,"DiscardsTxInterface": 0,"TotalBytesRx": 1835,"TotalBytesTx": 0,"MicroTenantID": "0"}
```

**Note: Private Cloud Controller Status logs are only produced when Private Cloud Controllers are deployed for ZPA Business Continuity. This data stream is enabled by default, so upgrading adds a listener on port 9023.**

### App Connector Metrics

Default port: _9024_

Vendor documentation: https://help.zscaler.com/zpa/understanding-app-connector-metrics-log-fields

Zscaler App Connector Metrics response format (v1):  
```
{"version":"v1","sourcetype":"zscaler_zpa.app_connector_metrics","log_timestamp":%j{LogTimestamp:time},"connector":%j{Connector},"cpu_utilization":%j{CPUUtilization},"system_memory_utilization":%j{SystemMemoryUtilization},"process_memory_utilization":%j{ProcessMemoryUtilization},"app_count":%j{AppCount},"service_count":%j{ServiceCount},"target_count":%j{TargetCount},"alive_target_count":%j{AliveTargetCount},"active_connections_to_public_se":%j{ActiveConnectionsToPublicSE},"disconnected_connections_to_public_se":%j{DisconnectedConnectionsToPublicSE},"active_connections_to_private_se":%j{ActiveConnectionsToPrivateSE},"disconnected_connections_to_private_se":%j{DisconnectedConnectionsToPrivateSE},"transmitted_bytes_to_public_se":%j{TransmittedBytesToPublicSE},"received_bytes_from_public_se":%j{ReceivedBytesFromPublicSE},"transmitted_bytes_to_private_se":%j{TransmittedBytesToPrivateSE},"received_bytes_from_private_se":%j{ReceivedBytesFromPrivateSE},"app_connections_created":%j{AppConnectionsCreated},"app_connections_cleared":%j{AppConnectionsCleared},"app_connections_active":%j{AppConnectionsActive},"used_tcp_ports_ipv4":%j{UsedTCPPortsIPv4},"used_udp_ports_ipv4":%j{UsedUDPPortsIPv4},"used_tcp_ports_ipv6":%j{UsedTCPPortsIPv6},"used_udp_ports_ipv6":%j{UsedUDPPortsIPv6},"available_ports":%j{AvailablePorts},"system_maximum_file_descriptors":%j{SystemMaximumFileDescriptors},"system_used_file_descriptors":%j{SystemUsedFileDescriptors},"process_maximum_file_descriptors":%j{ProcessMaximumFileDescriptors},"process_used_file_descriptors":%j{ProcessUsedFileDescriptors},"available_disk_bytes":%j{AvailableDiskBytes},"micro_tenant_id": %j{MicroTenantID}}\n
```

Sample Response: 
```json
{"version":"v1","sourcetype":"zscaler_zpa.app_connector_metrics","log_timestamp":"Thu Oct  7 10:40:00 2021","connector":"Example Connector-1700000000001","cpu_utilization":"1","system_memory_utilization":"9","process_memory_utilization":"4","app_count":"129","service_count":"67","target_count":"67","alive_target_count":"62","active_connections_to_public_se":"1","disconnected_connections_to_public_se":"0","active_connections_to_private_se":"0","disconnected_connections_to_private_se":"0","transmitted_bytes_to_public_se":"121350","received_bytes_from_public_se":"27150","transmitted_bytes_to_private_se":"0","received_bytes_from_private_se":"0","app_connections_created":"300","app_connections_cleared":"300","app_connections_active":"0","used_tcp_ports_ipv4":"11","used_udp_ports_ipv4":"4","used_tcp_ports_ipv6":"1","used_udp_ports_ipv6":"5","available_ports":"28232","system_maximum_file_descriptors":"960344","system_used_file_descriptors":"1280","process_maximum_file_descriptors":"512000","process_used_file_descriptors":"152","available_disk_bytes":"261886394368","micro_tenant_id": "216172782113784200"}
```

The keys in this format are named like the data stream's fields, so they differ from Zscaler's default format for this log type. Use this format as given.

**Note: This data stream is enabled by default, so upgrading adds a listener on port 9024.**

### Private Service Edge Metrics

Default port: _9025_

Vendor documentation: https://help.zscaler.com/zpa/understanding-private-service-edge-metrics-log-fields

Zscaler Private Service Edge Metrics response format (v1):  
```
{"version":"v1","sourcetype":"zscaler_zpa.private_service_edge_metrics","log_timestamp":%j{LogTimestamp:time},"private_se":%j{PrivateSE},"cpu_utilization":%j{CPUUtilization},"system_memory_utilization":%j{SystemMemoryUtilization},"process_memory_utilization":%j{ProcessMemoryUtilization},"used_tcp_ports_ipv4":%j{UsedTCPPortsIPv4},"used_udp_ports_ipv4":%j{UsedUDPPortsIPv4},"used_tcp_ports_ipv6":%j{UsedTCPPortsIPv6},"used_udp_ports_ipv6":%j{UsedUDPPortsIPv6},"available_ports":%j{AvailablePorts},"system_maximum_file_descriptors":%j{SystemMaximumFileDescriptors},"system_used_file_descriptors":%j{SystemUsedFileDescriptors},"process_maximum_file_descriptors":%j{ProcessMaximumFileDescriptors},"process_used_file_descriptors":%j{ProcessUsedFileDescriptors},"available_disk_bytes":%j{AvailableDiskBytes},"micro_tenant_id":%j{MicroTenantID}}\n
```

Sample Response: 
```json
{"version":"v1","sourcetype":"zscaler_zpa.private_service_edge_metrics","log_timestamp":"Fri May  6 11:40:00 2022","private_se":"Example PSE-1700000000001","cpu_utilization":"1","system_memory_utilization":"9","process_memory_utilization":"4","used_tcp_ports_ipv4":"1","used_udp_ports_ipv4":"4","used_tcp_ports_ipv6":"1","used_udp_ports_ipv6":"5","available_ports":"28223","system_maximum_file_descriptors":"960344","system_used_file_descriptors":"1211","process_maximum_file_descriptors":"421000","process_used_file_descriptors":"122","available_disk_bytes":"261886394368","micro_tenant_id":"216172782113784200"}
```

The keys in this format are named like the data stream's fields, so they differ from Zscaler's default format for this log type. Use this format as given.

**Note: Private Service Edge Metrics records are only produced for Private Service Edges deployed in your environment. This data stream is enabled by default, so upgrading adds a listener on port 9025.**

### Private Cloud Controller Metrics

Default port: _9026_

Vendor documentation: https://help.zscaler.com/zpa/understanding-private-cloud-controller-metrics-log-fields

Zscaler Private Cloud Controller Metrics response format (v1):  
```
{"version":"v1","sourcetype":"zscaler_zpa.private_cloud_controller_metrics","log_timestamp":%j{LogTimestamp:time},"private_cloud_controller":%j{SiteController},"cpu_utilization":%j{CPUUtilization},"system_memory_utilization":%j{SystemMemoryUtilization},"process_memory_utilization":%j{ProcessMemoryUtilization},"used_tcp_ports_ipv4":%j{UsedTCPPortsIPv4},"used_udp_ports_ipv4":%j{UsedUDPPortsIPv4},"used_tcp_ports_ipv6":%j{UsedTCPPortsIPv6},"used_udp_ports_ipv6":%j{UsedUDPPortsIPv6},"available_ports":%j{AvailablePorts},"system_maximum_file_descriptors":%j{SystemMaximumFileDescriptors},"system_used_file_descriptors":%j{SystemUsedFileDescriptors},"process_maximum_file_descriptors":%j{ProcessMaximumFileDescriptors},"process_used_file_descriptors":%j{ProcessUsedFileDescriptors},"available_disk_bytes":%j{AvailableDiskBytes}}\n
```

Sample Response: 
```json
{"version":"v1","sourcetype":"zscaler_zpa.private_cloud_controller_metrics","log_timestamp":"Wed Aug 21 17:25:00 2024","private_cloud_controller":"Example PCC-1","cpu_utilization":"1","system_memory_utilization":"3","process_memory_utilization":"1","used_tcp_ports_ipv4":"34","used_udp_ports_ipv4":"4","used_tcp_ports_ipv6":"5","used_udp_ports_ipv6":"5","available_ports":"28232","system_maximum_file_descriptors":"6492083","system_used_file_descriptors":"3008","process_maximum_file_descriptors":"102400","process_used_file_descriptors":"374","available_disk_bytes":"200186118144"}
```

The keys in this format are named like the data stream's fields, so they differ from Zscaler's default format for this log type. Use this format as given.

**Note: Private Cloud Controller Metrics records are only produced when Private Cloud Controllers are deployed for ZPA Business Continuity. This data stream is enabled by default, so upgrading adds a listener on port 9026.**

### KRB Inspection Logs

Default port: _9027_

Vendor documentation: https://help.zscaler.com/zpa/understanding-krb-inspection-log-fields

Zscaler KRB Inspection response format (v1):  
```
{"version":"v1","sourcetype":"zscaler_zpa.krb_inspection","log_timestamp":%j{LogTimestamp:time},"customer":%j{Customer},"connection_id":%j{ConnectionID},"user_id":%j{UserID},"assistant_id":%j{AssistantID},"domain":%j{Domain},"server_port":%d{ServerPort},"transport":%j{Transport},"inspection_protocol_config":%j{InspectionProtocolConfig},"traffic_classification":%j{TrafficClassfication},"protocol_classification":%j{ProtocolClassification},"protocol_inspection_error":%j{ProtocolInspectionError},"protocol_version":%j{ProtocolVersion},"protocol_activity_type":%j{ProtocolActivityType},"realm":%j{KRBRealm},"client_realm":%j{KRBClientRealm},"user_principal":%j{KRBUserPrincipal},"service_principal":%j{KRBServicePrincipal},"encryption":%j{KRBEncryption},"ticket_encryption":%j{KRBTicketEncryption},"error_code":%j{KRBErrorCode},"application":%d{Application},"application_group":%j{ApplicationGroup},"inspection_policy":%d{InspectionPolicy},"inspection_profile":%d{InspectionProfile},"paranoia_level":%j{ParanoiaLevel},"inspection_controls_hit_count":%d{InspectionControlsHitCount},"processing_time":%d{ProcessingTime},"request_processing_time":%d{RequestProcessingTime},"response_processing_time":%d{ResponseProcessingTime},"total_bytes_processed":%d{TotalBytesProcessed},"request_bytes":%d{RequestBytes},"response_bytes":%d{ResponseBytes},"double_encryption":%d{DoubleEncryption},"inspection_controls":[%j(,){InspectionControlArray}],"inspection_control_types":[%j(,){ControlTypeArray}],"inspection_control_categories":[%j(,){InspectionControlCategories}],"actions":[%j(,){Actions}],"severities":[%j(,){SeveritiesArray}],"descriptions":[%j(,){DescriptiveExplanationsArray}]}\n
```

Sample Response: 
```json
{"version":"v1","sourcetype":"zscaler_zpa.krb_inspection","log_timestamp":"Mon Nov 30 09:15:02 2026","customer":"Example Corp","connection_id":"q7Rk2LmXw9TfB4vNe1Hs,Zp3YdG8uKc+Wj0aQxE5n","user_id":"jdoe@example.com","assistant_id":"72058340004151810","domain":"dc1.example.com","server_port":88,"transport":"TCP","inspection_protocol_config":"KERBEROS","traffic_classification":"Classified","protocol_classification":"KRB","protocol_inspection_error":"","protocol_version":"5","protocol_activity_type":"AS_REQ","realm":"EXAMPLE.COM","client_realm":"EXAMPLE.COM","user_principal":"jdoe","service_principal":"krbtgt/EXAMPLE.COM","encryption":"aes256-cts-hmac-sha1-96","ticket_encryption":"aes256-cts-hmac-sha1-96","error_code":"0","application":216197915188658190,"application_group":"216197915188658180","inspection_policy":216197915188658200,"inspection_profile":216197915188658210,"paranoia_level":"1","inspection_controls_hit_count":0,"processing_time":120,"request_processing_time":70,"response_processing_time":50,"total_bytes_processed":3418,"request_bytes":1709,"response_bytes":1709,"double_encryption":0,"inspection_controls":[],"inspection_control_types":[],"inspection_control_categories":[],"actions":[],"severities":[],"descriptions":[]}
```

The keys in this format are named like the data stream's fields, so they differ from Zscaler's default format for this log type. Use this format as given.

**Note: KRB Inspection logs are only produced when Active Directory inspection is enabled on application segments with the ZPA AppProtection add-on. Records where AppProtection controls were hit are indexed with `event.kind: alert`. This data stream is enabled by default, so upgrading adds a listener on port 9027.**

### LDAP Inspection Logs

Default port: _9028_

Vendor documentation: https://help.zscaler.com/zpa/understanding-ldap-inspection-log-fields

Zscaler LDAP Inspection response format (v1):  
```
{"version":"v1","sourcetype":"zscaler_zpa.ldap_inspection","log_timestamp":%j{LogTimestamp:time},"customer":%j{Customer},"connection_id":%j{ConnectionID},"user_id":%j{UserID},"assistant_id":%j{AssistantID},"domain":%j{Domain},"server_port":%d{ServerPort},"transport":%j{Transport},"inspection_protocol_config":%j{InspectionProtocolConfig},"traffic_classification":%j{TrafficClassfication},"protocol_classification":%j{ProtocolClassification},"protocol_inspection_error":%j{ProtocolInspectionError},"protocol_version":%j{ProtocolVersion},"protocol_activity_type":%j{ProtocolActivityType},"null_bind_requests":%d{LDAPNullBindRequests},"bind_requests":%d{LDAPBindRequests},"general_requests":%d{LDAPGeneralRequests},"modify_requests":%d{LDAPModifyRequests},"search_requests":%d{LDAPSearchRequests},"group_query_requests":%d{LDAPGroupQueryRequests},"acl_query_requests":%d{LDAPACLQueryRequests},"object_property_requests":%d{LDAPObjectPropertyRequests},"base_object_queries":%d{LDAPBaseObjectQueries},"single_level_queries":%d{LDAPSingleLevelQueries},"whole_sub_tree_queries":%d{LDAPWholeSubTreeQueries},"application":%d{Application},"application_group":%j{ApplicationGroup},"inspection_policy":%d{InspectionPolicy},"inspection_profile":%d{InspectionProfile},"paranoia_level":%j{ParanoiaLevel},"inspection_controls_hit_count":%d{InspectionControlsHitCount},"processing_time":%d{ProcessingTime},"request_processing_time":%d{RequestProcessingTime},"response_processing_time":%d{ResponseProcessingTime},"total_bytes_processed":%d{TotalBytesProcessed},"request_bytes":%d{RequestBytes},"response_bytes":%d{ResponseBytes},"double_encryption":%d{DoubleEncryption},"inspection_controls":[%j(,){InspectionControlArray}],"inspection_control_types":[%j(,){ControlTypeArray}],"inspection_control_categories":[%j(,){InspectionControlCategories}],"actions":[%j(,){Actions}],"severities":[%j(,){SeveritiesArray}],"descriptions":[%j(,){DescriptiveExplanationsArray}]}\n
```

Sample Response: 
```json
{"version":"v1","sourcetype":"zscaler_zpa.ldap_inspection","log_timestamp":"Mon Nov 30 09:15:02 2026","customer":"Example Corp","connection_id":"q7Rk2LmXw9TfB4vNe1Hs,Zp3YdG8uKc+Wj0aQxE5n","user_id":"jdoe@example.com","assistant_id":"72058340004151810","domain":"dc1.example.com","server_port":389,"transport":"TCP","inspection_protocol_config":"LDAP","traffic_classification":"Classified","protocol_classification":"LDAP","protocol_inspection_error":"","protocol_version":"3","protocol_activity_type":"SEARCH","null_bind_requests":0,"bind_requests":1,"general_requests":13,"modify_requests":0,"search_requests":12,"group_query_requests":0,"acl_query_requests":0,"object_property_requests":0,"base_object_queries":2,"single_level_queries":4,"whole_sub_tree_queries":6,"application":216197915188658190,"application_group":"216197915188658180","inspection_policy":216197915188658200,"inspection_profile":216197915188658210,"paranoia_level":"1","inspection_controls_hit_count":0,"processing_time":120,"request_processing_time":70,"response_processing_time":50,"total_bytes_processed":3418,"request_bytes":1709,"response_bytes":1709,"double_encryption":0,"inspection_controls":[],"inspection_control_types":[],"inspection_control_categories":[],"actions":[],"severities":[],"descriptions":[]}
```

The keys in this format are named like the data stream's fields, so they differ from Zscaler's default format for this log type. Use this format as given.

**Note: LDAP Inspection logs are only produced when Active Directory inspection is enabled on application segments with the ZPA AppProtection add-on. Records where AppProtection controls were hit are indexed with `event.kind: alert`. This data stream is enabled by default, so upgrading adds a listener on port 9028.**

### SMB Inspection Logs

Default port: _9029_

Vendor documentation: https://help.zscaler.com/zpa/understanding-smb-inspection-log-fields

Zscaler SMB Inspection response format (v1):  
```
{"version":"v1","sourcetype":"zscaler_zpa.smb_inspection","log_timestamp":%j{LogTimestamp:time},"customer":%j{Customer},"connection_id":%j{ConnectionID},"user_id":%j{UserID},"assistant_id":%j{AssistantID},"domain":%j{Domain},"server_port":%d{ServerPort},"transport":%j{Transport},"inspection_protocol_config":%j{InspectionProtocolConfig},"traffic_classification":%j{TrafficClassfication},"protocol_classification":%j{ProtocolClassification},"protocol_inspection_error":%j{ProtocolInspectionError},"protocol_version":%j{ProtocolVersion},"protocol_activity_type":%j{ProtocolActivityType},"session_control_requests":%d{SMBSessionControlRequests},"file_operation_requests":%d{SMBFileOperationRequests},"general_message_requests":%d{SMBGeneralMessageRequests},"rpc":%d{SMBRPC},"enumeration":%d{SMBEnumeration},"session_enumeration":%d{SMBSessionEnumeration},"user_list_enum":%d{SMBUserListEnum},"application":%d{Application},"application_group":%j{ApplicationGroup},"inspection_policy":%d{InspectionPolicy},"inspection_profile":%d{InspectionProfile},"paranoia_level":%j{ParanoiaLevel},"inspection_controls_hit_count":%d{InspectionControlsHitCount},"processing_time":%d{ProcessingTime},"request_processing_time":%d{RequestProcessingTime},"response_processing_time":%d{ResponseProcessingTime},"total_bytes_processed":%d{TotalBytesProcessed},"request_bytes":%d{RequestBytes},"response_bytes":%d{ResponseBytes},"double_encryption":%d{DoubleEncryption},"inspection_controls":[%j(,){InspectionControlArray}],"inspection_control_types":[%j(,){ControlTypeArray}],"inspection_control_categories":[%j(,){InspectionControlCategories}],"actions":[%j(,){Actions}],"severities":[%j(,){SeveritiesArray}],"descriptions":[%j(,){DescriptiveExplanationsArray}]}\n
```

Sample Response: 
```json
{"version":"v1","sourcetype":"zscaler_zpa.smb_inspection","log_timestamp":"Mon Nov 30 09:15:02 2026","customer":"Example Corp","connection_id":"q7Rk2LmXw9TfB4vNe1Hs,Zp3YdG8uKc+Wj0aQxE5n","user_id":"jdoe@example.com","assistant_id":"72058340004151810","domain":"dc1.example.com","server_port":445,"transport":"TCP","inspection_protocol_config":"SMB","traffic_classification":"Classified","protocol_classification":"SMB","protocol_inspection_error":"","protocol_version":"3.1.1","protocol_activity_type":"FILE_OPERATION","session_control_requests":3,"file_operation_requests":27,"general_message_requests":4,"rpc":2,"enumeration":0,"session_enumeration":0,"user_list_enum":0,"application":216197915188658190,"application_group":"216197915188658180","inspection_policy":216197915188658200,"inspection_profile":216197915188658210,"paranoia_level":"1","inspection_controls_hit_count":0,"processing_time":120,"request_processing_time":70,"response_processing_time":50,"total_bytes_processed":3418,"request_bytes":1709,"response_bytes":1709,"double_encryption":0,"inspection_controls":[],"inspection_control_types":[],"inspection_control_categories":[],"actions":[],"severities":[],"descriptions":[]}
```

The keys in this format are named like the data stream's fields, so they differ from Zscaler's default format for this log type. Use this format as given.

**Note: SMB Inspection logs are only produced when Active Directory inspection is enabled on application segments with the ZPA AppProtection add-on. Records where AppProtection controls were hit are indexed with `event.kind: alert`. This data stream is enabled by default, so upgrading adds a listener on port 9029.**

## Fields and Sample Event

### App Connector Status Logs

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset | constant_keyword |
| event.module | Event module | constant_keyword |
| input.type | Type of filebeat input. | keyword |
| log.source.address | Source address from which the log event was read / sent from. | keyword |
| zscaler_zpa.app_connector_status.connector.group | The App Connector group name. | keyword |
| zscaler_zpa.app_connector_status.connector.name | The App Connector name. | keyword |
| zscaler_zpa.app_connector_status.connector_start_time | Time in seconds at which App Connector was started. | date |
| zscaler_zpa.app_connector_status.def_route_gw | The IP address of the gateway to default route. | ip |
| zscaler_zpa.app_connector_status.host_start_time | Time in seconds at which host was started. | date |
| zscaler_zpa.app_connector_status.interface.name | The name of the interface to default route. | keyword |
| zscaler_zpa.app_connector_status.interface.received.bytes | The bytes received on the interface. | double |
| zscaler_zpa.app_connector_status.interface.received.discards | The discards received on the interface. | double |
| zscaler_zpa.app_connector_status.interface.received.errors | The errors received on the interface. | double |
| zscaler_zpa.app_connector_status.interface.received.packets | The packets received on the interface. | double |
| zscaler_zpa.app_connector_status.interface.transmitted.bytes | The bytes transmitted on the interface. | double |
| zscaler_zpa.app_connector_status.interface.transmitted.discards | The discards transmitted on the interface. | double |
| zscaler_zpa.app_connector_status.interface.transmitted.errors | The errors transmitted on the interface. | double |
| zscaler_zpa.app_connector_status.interface.transmitted.packets | The packets transmitted on the interface. | double |
| zscaler_zpa.app_connector_status.memory.utilization | The memory utilization in %. | double |
| zscaler_zpa.app_connector_status.micro_tenant_id | The Microtenant ID of the App Connector. | keyword |
| zscaler_zpa.app_connector_status.num_of_interfaces | The number of interfaces on the App Connector host. | double |
| zscaler_zpa.app_connector_status.primary_dns_resolver | The IP address of the primary DNS resolver. | ip |
| zscaler_zpa.app_connector_status.private_ip | The private IP address of the App Connector. | ip |
| zscaler_zpa.app_connector_status.service.count | The number of services (combinations of domains/IP addresses and TCP/UDP ports) being monitored by the App Connector. | double |
| zscaler_zpa.app_connector_status.session.id | The TLS session ID. | keyword |
| zscaler_zpa.app_connector_status.session.status | The status of the session. | keyword |
| zscaler_zpa.app_connector_status.session.type | The type of session. | keyword |
| zscaler_zpa.app_connector_status.timestamp.authentication | Timestamp in microseconds when the App Connector was authenticated. | date |
| zscaler_zpa.app_connector_status.timestamp.unauthentication | Timestamp in microseconds when the App Connector was unauthenticated. | date |
| zscaler_zpa.app_connector_status.total_bytes_rx | The total bytes received. | long |
| zscaler_zpa.app_connector_status.total_bytes_tx | The total bytes transmitted. | long |
| zscaler_zpa.app_connector_status.zen | The TLS session ID. | keyword |


An example event for `app_connector_status` looks as following:

```json
{
    "@timestamp": "2019-07-03T05:17:22.000Z",
    "agent": {
        "ephemeral_id": "468ef3a9-4ef5-455b-978a-821ae99d2fbe",
        "id": "bd7db64f-92f1-4e80-a4b5-d9fa5809b5e0",
        "name": "elastic-agent-19106",
        "type": "filebeat",
        "version": "8.13.0"
    },
    "data_stream": {
        "dataset": "zscaler_zpa.app_connector_status",
        "namespace": "44753",
        "type": "logs"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "bd7db64f-92f1-4e80-a4b5-d9fa5809b5e0",
        "snapshot": false,
        "version": "8.13.0"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "package"
        ],
        "dataset": "zscaler_zpa.app_connector_status",
        "ingested": "2026-12-24T11:44:12Z",
        "kind": "event",
        "original": "{\"version\":\"v3\",\"sourcetype\":\"zscaler_zpa.app_connector_status\",\"LogTimestamp\":\"Wed Jul 3 05:17:22 2019\",\"Customer\":\"Customer Name\",\"SessionID\":\"8A64Qwj9zCkfYDGJVoUZ\",\"SessionType\":\"ZPN_ASSISTANT_BROKER_CONTROL\",\"SessionStatus\":\"ZPN_STATUS_AUTHENTICATED\",\"Version\":\"19.20.3\",\"Platform\":\"el7\",\"ZEN\":\"US-NY-8179\",\"Connector\":\"Some App Connector\",\"ConnectorGroup\":\"Some App Connector Group\",\"PrivateIP\":\"10.0.0.4\",\"PublicIP\":\"0.0.0.0\",\"Latitude\":47,\"Longitude\":-122,\"CountryCode\":\"\",\"TimestampAuthentication\":\"2019-06-27T05:05:23.348Z\",\"TimestampUnAuthentication\":\"\",\"CPUUtilization\":1,\"MemUtilization\":20,\"ServiceCount\":2,\"InterfaceDefRoute\":\"eth0\",\"DefRouteGW\":\"10.0.0.1\",\"PrimaryDNSResolver\":\"168.63.129.16\",\"HostStartTime\":\"1513229995\",\"ConnectorStartTime\":\"1555920005\",\"NumOfInterfaces\":2,\"BytesRxInterface\":319831966346,\"PacketsRxInterface\":1617569938,\"ErrorsRxInterface\":0,\"DiscardsRxInterface\":0,\"BytesTxInterface\":192958782635,\"PacketsTxInterface\":1797471190,\"ErrorsTxInterface\":0,\"DiscardsTxInterface\":0,\"TotalBytesRx\":10902554,\"TotalBytesTx\":48931771,\"MicroTenantID\":\"0\"}",
        "type": [
            "info"
        ]
    },
    "host": {
        "cpu": {
            "usage": 0.01
        }
    },
    "input": {
        "type": "tcp"
    },
    "log": {
        "source": {
            "address": "172.16.24.3:36266"
        }
    },
    "observer": {
        "geo": {
            "location": {
                "lat": 47,
                "lon": -122
            }
        },
        "ip": [
            "0.0.0.0"
        ],
        "os": {
            "platform": "el7"
        },
        "type": "forwarder",
        "version": "19.20.3"
    },
    "organization": {
        "name": "Customer Name"
    },
    "related": {
        "ip": [
            "10.0.0.1",
            "0.0.0.0",
            "10.0.0.4",
            "168.63.129.16"
        ]
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "zscaler_zpa-app_connectors_status"
    ],
    "zscaler_zpa": {
        "app_connector_status": {
            "connector": {
                "group": "Some App Connector Group",
                "name": "Some App Connector"
            },
            "connector_start_time": "2019-04-22T08:00:05.000Z",
            "def_route_gw": "10.0.0.1",
            "host_start_time": "2017-12-14T05:39:55.000Z",
            "interface": {
                "name": "eth0",
                "received": {
                    "bytes": 319831966346,
                    "discards": 0,
                    "errors": 0,
                    "packets": 1617569938
                },
                "transmitted": {
                    "bytes": 192958782635,
                    "discards": 0,
                    "errors": 0,
                    "packets": 1797471190
                }
            },
            "memory": {
                "utilization": 20
            },
            "micro_tenant_id": "0",
            "num_of_interfaces": 2,
            "primary_dns_resolver": "168.63.129.16",
            "private_ip": "10.0.0.4",
            "service": {
                "count": 2
            },
            "session": {
                "id": "8A64Qwj9zCkfYDGJVoUZ",
                "status": "ZPN_STATUS_AUTHENTICATED",
                "type": "ZPN_ASSISTANT_BROKER_CONTROL"
            },
            "timestamp": {
                "authentication": "2019-06-27T05:05:23.348Z"
            },
            "total_bytes_rx": 10902554,
            "total_bytes_tx": 48931771,
            "zen": "US-NY-8179"
        }
    }
}
```

### Audit Logs

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset | constant_keyword |
| event.module | Event module | constant_keyword |
| input.type | Type of filebeat input. | keyword |
| log.source.address | Source address from which the log event was read / sent from. | keyword |
| zscaler_zpa.audit.client_audit_update | The flag to represent if the event is a client Audit log. | long |
| zscaler_zpa.audit.object.id | The ID associated with the object name. | keyword |
| zscaler_zpa.audit.object.name | The name of the object. This corresponds to the Resource Name in the Audit Log page. | keyword |
| zscaler_zpa.audit.object.type | The location within the ZPA Admin Portal where the Action was performed. | keyword |
| zscaler_zpa.audit.operation_type | The type of action performed. | keyword |
| zscaler_zpa.audit.session.id | The ID for the administrator's session in the ZPA Admin Portal. This corresponds to a successful sign in action occurring. | keyword |
| zscaler_zpa.audit.value.new | The new value that was changed if the action type is create, sign in, or update. | flattened |
| zscaler_zpa.audit.value.old | The previous value that was changed if the action type is delete, sign out, or update. | flattened |


An example event for `audit` looks as following:

```json
{
    "@timestamp": "2021-11-17T04:29:38.000Z",
    "agent": {
        "ephemeral_id": "44b51929-01cc-40e0-9f61-1cd201dfb5f1",
        "id": "2a639f99-de36-4f57-92a5-c693d32d599d",
        "name": "elastic-agent-52871",
        "type": "filebeat",
        "version": "8.13.0"
    },
    "data_stream": {
        "dataset": "zscaler_zpa.audit",
        "namespace": "69804",
        "type": "logs"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "2a639f99-de36-4f57-92a5-c693d32d599d",
        "snapshot": false,
        "version": "8.13.0"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "iam"
        ],
        "created": "2021-11-17T04:29:38.000Z",
        "dataset": "zscaler_zpa.audit",
        "id": "11111111-1111-1111-1111-111111111111",
        "ingested": "2025-09-16T07:33:42Z",
        "kind": "event",
        "original": "{\"ModifiedTime\":\"2021-11-17T04:29:38.000Z\",\"CreationTime\":\"2021-11-17T04:29:38.000Z\",\"ModifiedBy\":12345678901234567,\"RequestID\":\"11111111-1111-1111-1111-111111111111\",\"SessionID\":\"1idn23nlfm2q1txa5h3r4mep6\",\"AuditOldValue\":\"\",\"AuditNewValue\":\"{\\\"id\\\":\\\"72058340288495701\\\",\\\"name\\\":\\\"Some-Name\\\",\\\"domainOrIpAddress\\\":\\\"1.0.0.1\\\",\\\"description\\\":\\\"This is a description field\\\",\\\"enabled\\\":\\\"true\\\"}\",\"AuditOperationType\":\"Create\",\"ObjectType\":\"Server\",\"ObjectName\":\"Some-Name\",\"ObjectID\":12345678901234567,\"CustomerID\":98765432109876543,\"User\":\"zpaadmin@xxxxxxxxxxxxxxxxx.zpa-customer.com\",\"ClientAuditUpdate\":0}",
        "outcome": "success",
        "type": [
            "creation"
        ]
    },
    "input": {
        "type": "tcp"
    },
    "log": {
        "source": {
            "address": "172.21.0.3:49510"
        }
    },
    "organization": {
        "id": "98765432109876543"
    },
    "related": {
        "ip": [
            "1.0.0.1"
        ],
        "user": [
            "12345678901234567",
            "zpaadmin",
            "zpaadmin@xxxxxxxxxxxxxxxxx.zpa-customer.com"
        ]
    },
    "server": {
        "address": "1.0.0.1",
        "ip": "1.0.0.1"
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "zscaler_zpa-audit"
    ],
    "user": {
        "domain": "xxxxxxxxxxxxxxxxx.zpa-customer.com",
        "email": "zpaadmin@xxxxxxxxxxxxxxxxx.zpa-customer.com",
        "id": "12345678901234567",
        "name": "zpaadmin"
    },
    "zscaler_zpa": {
        "audit": {
            "client_audit_update": 0,
            "object": {
                "id": "12345678901234567",
                "name": "Some-Name",
                "type": "Server"
            },
            "operation_type": "Create",
            "session": {
                "id": "1idn23nlfm2q1txa5h3r4mep6"
            },
            "value": {
                "new": {
                    "description": "This is a description field",
                    "domainOrIpAddress": "1.0.0.1",
                    "enabled": "true",
                    "id": "72058340288495701",
                    "name": "Some-Name"
                }
            }
        }
    }
}
```

### Browser Access Logs

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset | constant_keyword |
| event.module | Event module | constant_keyword |
| input.type | Type of filebeat input. | keyword |
| log.source.address | Source address from which the log event was read / sent from. | keyword |
| zscaler_zpa.browser_access.client_private_ip | The private IP address of the user's device. | ip |
| zscaler_zpa.browser_access.connection.id | The application connection ID. | keyword |
| zscaler_zpa.browser_access.connection.status | The status of the connection. | keyword |
| zscaler_zpa.browser_access.cors_token | The token from the CORS request. | keyword |
| zscaler_zpa.browser_access.exporter | The Browser Access Service instance to ZPA Public Service Edge or ZPA Private Service Edge instance. | keyword |
| zscaler_zpa.browser_access.origin | The Browser Access domain that led to the origination of the CORS request. | keyword |
| zscaler_zpa.browser_access.timestamp.request.receive.finish | Timestamp in microseconds when Browser Access Service received the last byte of the HTTP request from web browser. | date |
| zscaler_zpa.browser_access.timestamp.request.receive.header_finish | Timestamp in microseconds when Browser Access Service received the last byte of the HTTP header corresponding to the request from web browser. | date |
| zscaler_zpa.browser_access.timestamp.request.receive.start | Timestamp in microseconds when Browser Access Service received the first byte of the HTTP request from web browser. | date |
| zscaler_zpa.browser_access.timestamp.request.transmit.finish | Timestamp in microseconds when Browser Access Service sent the last byte of the HTTP request to the web server. | date |
| zscaler_zpa.browser_access.timestamp.request.transmit.start | Timestamp in microseconds when Browser Access Service sent the first byte of the HTTP request to the web server. | date |
| zscaler_zpa.browser_access.timestamp.response.receive.finish | Timestamp in microseconds when Browser Access Service received the last byte of the HTTP response from the web server. | date |
| zscaler_zpa.browser_access.timestamp.response.receive.start | Timestamp in microseconds when Browser Access Service received the first byte of the HTTP response from the web server. | date |
| zscaler_zpa.browser_access.timestamp.response.transmit.finish | Timestamp in microseconds when Browser Access Service sent the last byte of the HTTP response to the web browser. | date |
| zscaler_zpa.browser_access.timestamp.response.transmit.start | Timestamp in microseconds when Browser Access Service sent the first byte of the HTTP response to the web browser. | date |
| zscaler_zpa.browser_access.total_time.connection.setup | Time difference between reception of the first byte of the HTTP request from web browser and transmission of the first byte towards the web server, as seen by the Browser Access Service. | long |
| zscaler_zpa.browser_access.total_time.request.receive | Time difference between reception of the first and last byte of the HTTP request from the web browser as seen by the Browser Access Service. | long |
| zscaler_zpa.browser_access.total_time.request.transmit | Time difference between transmission of the first and last byte of the HTTP request towards the web server as seen by the Browser Access Service. | long |
| zscaler_zpa.browser_access.total_time.response.receive | Time difference between reception of the first and last byte of the HTTP response from the web server as seen by the Browser Access Service. | long |
| zscaler_zpa.browser_access.total_time.response.transmit | Time difference between transmission of the first and last byte of the HTTP request towards the web server as seen by the Browser Access Service. | long |
| zscaler_zpa.browser_access.total_time.server.response | Time difference between transmission of the last byte of the HTTP request towards the web server and reception of the first byte of the HTTP response from web server, as seen by the Browser Access Service. | long |
| zscaler_zpa.browser_access.xff | The X-Forwarded-For (XFF) HTTP header. | keyword |


An example event for `browser_access` looks as following:

```json
{
    "@timestamp": "2019-07-03T05:12:25.000Z",
    "agent": {
        "ephemeral_id": "4f05f964-ac22-415a-b61a-751c5dd904dc",
        "id": "da5dbc19-3716-438a-84f1-667080bf03f1",
        "name": "elastic-agent-72091",
        "type": "filebeat",
        "version": "8.13.0"
    },
    "client": {
        "geo": {
            "city_name": "London",
            "continent_name": "Europe",
            "country_iso_code": "GB",
            "country_name": "United Kingdom",
            "location": {
                "lat": 51.5142,
                "lon": -0.0931
            },
            "region_iso_code": "GB-ENG",
            "region_name": "England"
        },
        "ip": "81.2.69.144",
        "port": 60006
    },
    "data_stream": {
        "dataset": "zscaler_zpa.browser_access",
        "namespace": "88779",
        "type": "logs"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "da5dbc19-3716-438a-84f1-667080bf03f1",
        "snapshot": false,
        "version": "8.13.0"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "network",
            "session"
        ],
        "dataset": "zscaler_zpa.browser_access",
        "ingested": "2025-09-16T07:34:33Z",
        "kind": "event",
        "original": "{\"LogTimestamp\":\"Wed Jul 3 05:12:25 2019\",\"ConnectionID\":\"\",\"Exporter\":\"unset\",\"TimestampRequestReceiveStart\":\"2019-07-03T05:12:25.723Z\",\"TimestampRequestReceiveHeaderFinish\":\"2019-07-03T05:12:25.723Z\",\"TimestampRequestReceiveFinish\":\"2019-07-03T05:12:25.723Z\",\"TimestampRequestTransmitStart\":\"2019-07-03T05:12:25.790Z\",\"TimestampRequestTransmitFinish\":\"2019-07-03T05:12:25.790Z\",\"TimestampResponseReceiveStart\":\"2019-07-03T05:12:25.791Z\",\"TimestampResponseReceiveFinish\":\"2019-07-03T05:12:25.791Z\",\"TimestampResponseTransmitStart\":\"2019-07-03T05:12:25.791Z\",\"TimestampResponseTransmitFinish\":\"2019-07-03T05:12:25.791Z\",\"TotalTimeRequestReceive\":127,\"TotalTimeRequestTransmit\":21,\"TotalTimeResponseReceive\":73,\"TotalTimeResponseTransmit\":13,\"TotalTimeConnectionSetup\":66995,\"TotalTimeServerResponse\":1349,\"Method\":\"GET\",\"Protocol\":\"HTTPS\",\"Host\":\"portal.beta.zdemo.net\",\"URL\":\"/media/Regular.woff\",\"UserAgent\":\"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/12.1.1 Safari/605.1.15\",\"XFF\":\"\",\"NameID\":\"admin@zdemo.net\",\"StatusCode\":304,\"RequestSize\":615,\"ResponseSize\":331,\"ApplicationPort\":443,\"ClientPublicIp\":\"81.2.69.144\",\"ClientPublicPort\":60006,\"ClientPrivateIp\":\"81.2.69.193\",\"Customer\":\"ANZ Team/zdemo in beta\",\"ConnectionStatus\":\"\",\"ConnectionReason\":\"\"}",
        "type": [
            "connection"
        ]
    },
    "http": {
        "request": {
            "body": {
                "bytes": 615
            },
            "method": "GET"
        },
        "response": {
            "body": {
                "bytes": 331
            },
            "status_code": 304
        }
    },
    "input": {
        "type": "tcp"
    },
    "log": {
        "source": {
            "address": "172.21.0.3:51684"
        }
    },
    "organization": {
        "name": "ANZ Team/zdemo in beta"
    },
    "related": {
        "ip": [
            "81.2.69.144",
            "81.2.69.193"
        ],
        "user": [
            "admin",
            "admin@zdemo.net"
        ]
    },
    "server": {
        "address": "portal.beta.zdemo.net",
        "port": 443
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "zscaler_zpa-browser_access"
    ],
    "url": {
        "domain": "portal.beta.zdemo.net",
        "extension": "woff",
        "original": "https://portal.beta.zdemo.net/media/regular.woff",
        "path": "/media/regular.woff",
        "scheme": "https"
    },
    "user": {
        "domain": "zdemo.net",
        "email": "admin@zdemo.net",
        "name": "admin"
    },
    "user_agent": {
        "device": {
            "name": "Mac"
        },
        "name": "Safari",
        "original": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/12.1.1 Safari/605.1.15",
        "os": {
            "full": "Mac OS X 10.14.5",
            "name": "Mac OS X",
            "version": "10.14.5"
        },
        "version": "12.1.1"
    },
    "zscaler_zpa": {
        "browser_access": {
            "client_private_ip": "81.2.69.193",
            "exporter": "unset",
            "timestamp": {
                "request": {
                    "receive": {
                        "finish": "2019-07-03T05:12:25.723Z",
                        "header_finish": "2019-07-03T05:12:25.723Z",
                        "start": "2019-07-03T05:12:25.723Z"
                    },
                    "transmit": {
                        "finish": "2019-07-03T05:12:25.790Z",
                        "start": "2019-07-03T05:12:25.790Z"
                    }
                },
                "response": {
                    "receive": {
                        "finish": "2019-07-03T05:12:25.791Z",
                        "start": "2019-07-03T05:12:25.791Z"
                    },
                    "transmit": {
                        "finish": "2019-07-03T05:12:25.791Z",
                        "start": "2019-07-03T05:12:25.791Z"
                    }
                }
            },
            "total_time": {
                "connection": {
                    "setup": 66995
                },
                "request": {
                    "receive": 127,
                    "transmit": 21
                },
                "response": {
                    "receive": 73,
                    "transmit": 13
                },
                "server": {
                    "response": 1349
                }
            }
        }
    }
}
```

### User Activity Logs

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset | constant_keyword |
| event.module | Event module | constant_keyword |
| input.type | Type of filebeat input. | keyword |
| log.source.address | Source address from which the log event was read / sent from. | keyword |
| zscaler_zpa.user_activity.app_group | The application group name. | keyword |
| zscaler_zpa.user_activity.app_learn_time | Time in microseconds taken for App Connectors to learn about the requested application and report the learned information to the central authority. | long |
| zscaler_zpa.user_activity.app_micro_tenant_id | The Microtenant ID of the application. | keyword |
| zscaler_zpa.user_activity.application | The application name. | keyword |
| zscaler_zpa.user_activity.ca_processing_time | Time in microseconds taken for processing in the central authority. | long |
| zscaler_zpa.user_activity.client_private_ip | The private IP address of the Zscaler Client Connector. | ip |
| zscaler_zpa.user_activity.client_to_client | The status of the client-to-client connection. | keyword |
| zscaler_zpa.user_activity.connection.id | The application connection ID. | keyword |
| zscaler_zpa.user_activity.connection.setup_time | Time taken by the App Connector to process a notification from the App Connector selection microservice and set up the connection to the application server. | long |
| zscaler_zpa.user_activity.connection.status | The status of the connection. The expected values for this field are: [ Open, Close, Active ]. | keyword |
| zscaler_zpa.user_activity.connector.ip | The source IP address of the App Connector. | ip |
| zscaler_zpa.user_activity.connector.name | The App Connector name. | keyword |
| zscaler_zpa.user_activity.connector.port | The source port of the App Connector. | integer |
| zscaler_zpa.user_activity.connector_zen_setup_time | Time in microseconds taken for setting up connection between App Connector and ZPA Public Service Edge or ZPA Private Service Edge. | long |
| zscaler_zpa.user_activity.double_encryption | The double encryption status. | integer |
| zscaler_zpa.user_activity.idp | The name of the identity provider (IdP) as configured in the ZPA Admin Portal. | keyword |
| zscaler_zpa.user_activity.internal_reason | The internal reason for the status of the transaction. | keyword |
| zscaler_zpa.user_activity.micro_tenant_id | The Microtenant ID of the user accessing the application. | keyword |
| zscaler_zpa.user_activity.policy.name | The access policy or timeout policy rule name. | keyword |
| zscaler_zpa.user_activity.policy.processing_time | Time in microseconds taken for processing the access policy associated with the application. | long |
| zscaler_zpa.user_activity.pra.approval_id | The privileged approval ID. | keyword |
| zscaler_zpa.user_activity.pra.capability_policy_id | The privileged capabilities policy ID. | keyword |
| zscaler_zpa.user_activity.pra.connection_id | The Privileged Remote Access (PRA) connection ID. | keyword |
| zscaler_zpa.user_activity.pra.console_type | The privileged console type, such as RDP, SSH or VNC. | keyword |
| zscaler_zpa.user_activity.pra.credential_login_type | The login type of the privileged credential. | keyword |
| zscaler_zpa.user_activity.pra.credential_policy_id | The privileged credential policy ID. | keyword |
| zscaler_zpa.user_activity.pra.credential_user_name | The name of the user that is logged in to the target privileged console. | keyword |
| zscaler_zpa.user_activity.pra.error_status | The PRA session error status, if available. | keyword |
| zscaler_zpa.user_activity.pra.file_transfer_list | The files transferred during the PRA session, parsed from the JSON value of PRAFileTransferList. | flattened |
| zscaler_zpa.user_activity.pra.recording_status | The recording status of the PRA session. | keyword |
| zscaler_zpa.user_activity.pra.session_type | The PRA session type. | keyword |
| zscaler_zpa.user_activity.pra.shared_mode | The PRA shared mode, such as monitor or control. | keyword |
| zscaler_zpa.user_activity.pra.shared_users | The names of the users that the PRA session was shared with, from PRASharedUsersList. | keyword |
| zscaler_zpa.user_activity.server | The server ID name. The server ID must be set to zero if dynamic server discovery is enabled. | keyword |
| zscaler_zpa.user_activity.server_setup_time | Time in microseconds taken for setting up connection at server. | long |
| zscaler_zpa.user_activity.service_port | The destination port of the server. | integer |
| zscaler_zpa.user_activity.session_id | The TLS session ID. | keyword |
| zscaler_zpa.user_activity.timestamp.app_learn_start | Time in microseconds taken for App Connectors to learn about the requested application and report the learned information to the central authority. | keyword |
| zscaler_zpa.user_activity.timestamp.ca.rx | Timestamp in microseconds when the central authority received request from ZPA Public Service Edge or ZPA Private Service Edge. | date |
| zscaler_zpa.user_activity.timestamp.ca.tx | Timestamp in microseconds when the central authority sent request to ZPA Public Service Edge or ZPA Private Service Edge. | date |
| zscaler_zpa.user_activity.timestamp.connection.end | Timestamp in microseconds when the ZPA Public Service Edge or ZPA Private Service Edge terminated the connection. | date |
| zscaler_zpa.user_activity.timestamp.connection.start | Timestamp in microseconds when the ZPA Public Service Edge or ZPA Private Service Edge received the initial request from Zscaler Client Connector to start the connection. | date |
| zscaler_zpa.user_activity.timestamp.connector_zen.setup_complete | Timestamp in microseconds when the ZPA Public Service Edge or ZPA Private Service Edge received request from App Connector to set up data connection. The request from the App Connector is triggered by the initial request for a specific application from the Zscaler Client Connector. | date |
| zscaler_zpa.user_activity.timestamp.zen.client.rx.first | Timestamp in microseconds when the ZPA Public Service Edge or ZPA Private Service Edge received the first byte from the Zscaler Client Connector. | date |
| zscaler_zpa.user_activity.timestamp.zen.client.rx.last | Timestamp in microseconds when the ZPA Public Service Edge or ZPA Private Service Edge received the last byte from the Zscaler Client Connector. | date |
| zscaler_zpa.user_activity.timestamp.zen.client.tx.first | Timestamp in microseconds when the ZPA Public Service Edge or ZPA Private Service Edge sent the first byte to the Zscaler Client Connector. | date |
| zscaler_zpa.user_activity.timestamp.zen.client.tx.last | Timestamp in microseconds when the ZPA Public Service Edge or ZPA Private Service Edge sent the last byte to the Zscaler Client Connector. | date |
| zscaler_zpa.user_activity.timestamp.zen.connector.rx.first | Timestamp in microseconds when the ZPA Public Service Edge or ZPA Private Service Edge received the first byte from the App Connector. | date |
| zscaler_zpa.user_activity.timestamp.zen.connector.rx.last | Timestamp in microseconds when the ZPA Public Service Edge or ZPA Private Service Edge received the last byte from the App Connector. | date |
| zscaler_zpa.user_activity.timestamp.zen.connector.tx.first | Timestamp in microseconds when the ZPA Public Service Edge or ZPA Private Service Edge sent the first byte to the App Connector. | date |
| zscaler_zpa.user_activity.timestamp.zen.connector.tx.last | Timestamp in microseconds when the ZPA Public Service Edge or ZPA Private Service Edge sent the last byte to the App Connector. | date |
| zscaler_zpa.user_activity.zen.client.bytes_rx | The additional bytes received from the Zscaler Client Connector since the last transaction log. | long |
| zscaler_zpa.user_activity.zen.client.bytes_tx | The additional bytes transmitted to the Zscaler Client Connector since the last transaction log. | long |
| zscaler_zpa.user_activity.zen.client.domain | The ZPA Public Service Edge (formerly Zscaler Enforcement Node or ZEN) or ZPA Private Service Edge that received the request from the Zscaler Client Connector. | keyword |
| zscaler_zpa.user_activity.zen.client.total.bytes_rx | The total bytes received from the Zscaler Client Connector by the ZPA Public Service Edge or ZPA Private Service Edge. | long |
| zscaler_zpa.user_activity.zen.client.total.bytes_tx | The total bytes transmitted to the Zscaler Client Connector from the ZPA Public Service Edge or ZPA Private Service Edge. | long |
| zscaler_zpa.user_activity.zen.connector.bytes_rx | The additional bytes received from the App Connector since the last transaction log. | long |
| zscaler_zpa.user_activity.zen.connector.bytes_tx | The additional bytes transmitted by the App Connector since the last transaction log. | long |
| zscaler_zpa.user_activity.zen.connector.domain | The ZPA Public Service Edge or ZPA Private Service Edge that sent the request from the App Connector. | keyword |
| zscaler_zpa.user_activity.zen.connector.total.bytes_rx | The total bytes received from the App Connector by the ZPA Public Service Edge or ZPA Private Service Edge. | long |
| zscaler_zpa.user_activity.zen.connector.total.bytes_tx | The total bytes transmitted to the App Connector from the ZPA Public Service Edge or ZPA Private Service Edge. | long |


An example event for `user_activity` looks as following:

```json
{
    "@timestamp": "2019-05-31T17:35:42.000Z",
    "agent": {
        "ephemeral_id": "0bedbaf2-84d1-4bac-a3a7-24bddee11689",
        "id": "8a9b6a8a-3918-46bd-89c8-df686854d4fe",
        "name": "elastic-agent-69944",
        "type": "filebeat",
        "version": "8.13.0"
    },
    "client": {
        "geo": {
            "city_name": "Portland",
            "country_iso_code": "US",
            "location": {
                "lat": 45,
                "lon": -119
            }
        },
        "ip": "81.2.69.193"
    },
    "data_stream": {
        "dataset": "zscaler_zpa.user_activity",
        "namespace": "10137",
        "type": "logs"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "8a9b6a8a-3918-46bd-89c8-df686854d4fe",
        "snapshot": false,
        "version": "8.13.0"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "iam"
        ],
        "dataset": "zscaler_zpa.user_activity",
        "ingested": "2026-12-24T12:13:51Z",
        "kind": "event",
        "original": "{\"version\":\"v3\",\"sourcetype\":\"zscaler_zpa.user_activity\",\"LogTimestamp\": \"Fri May 31 17:35:42 2019\",\"Customer\": \"Customer XYZ\",\"SessionID\": \"LHJdkjmNDf12nclBsvwA\",\"ConnectionID\": \"SqyZIMkg0JTj7EABsvwA,Q+EjXGdrvbF2lPiBbedm\",\"InternalReason\": \"\",\"ConnectionStatus\": \"active\",\"IPProtocol\": 6,\"DoubleEncryption\": 0,\"Username\": \"ZPA LSS Client\",\"ServicePort\": 10011,\"ClientPublicIP\": \"81.2.69.193\",\"ClientLatitude\": 45.000000,\"ClientLongitude\": -119.000000,\"ClientCountryCode\": \"US\",\"ClientZEN\": \"broker2b.pdx\",\"Policy\": \"ABC Lab Apps\",\"Connector\": \"ZDEMO ABC\",\"ConnectorZEN\": \"broker2b.pdx\",\"ConnectorIP\": \"67.43.156.12\",\"ConnectorPort\": 60266,\"Host\": \"175.16.199.1\",\"Application\": \"ABC Lab Apps\",\"AppGroup\": \"ABC Lab Apps\",\"Server\": \"0\",\"ServerIP\": \"175.16.199.1\",\"ServerPort\": 10011,\"PolicyProcessingTime\": 28,\"CAProcessingTime\": 1330,\"ConnectorZENSetupTime\": 191017,\"ConnectionSetupTime\": 192397,\"ServerSetupTime\": 465,\"AppLearnTime\": 0,\"TimestampConnectionStart\": \"2019-05-30T08:20:42.230Z\",\"TimestampConnectionEnd\": \"\",\"TimestampCATx\": \"2019-05-30T08:20:42.230Z\",\"TimestampCARx\": \"2019-05-30T08:20:42.231Z\",\"TimestampAppLearnStart\": \"\",\"TimestampZENFirstRxClient\": \"2019-05-30T08:20:42.424Z\",\"TimestampZENFirstTxClient\": \"\",\"TimestampZENLastRxClient\": \"2019-05-31T17:34:27.348Z\",\"TimestampZENLastTxClient\": \"\",\"TimestampConnectorZENSetupComplete\": \"2019-05-30T08:20:42.422Z\",\"TimestampZENFirstRxConnector\": \"\",\"TimestampZENFirstTxConnector\": \"2019-05-30T08:20:42.424Z\",\"TimestampZENLastRxConnector\": \"\",\"TimestampZENLastTxConnector\": \"2019-05-31T17:34:27.348Z\",\"ZENTotalBytesRxClient\": 2406926,\"ZENBytesRxClient\": 7115,\"ZENTotalBytesTxClient\": 0,\"ZENBytesTxClient\": 0,\"ZENTotalBytesRxConnector\": 0,\"ZENBytesRxConnector\": 0,\"ZENTotalBytesTxConnector\": 2406926,\"ZENBytesTxConnector\": 7115,\"Idp\": \"Example IDP Config\",\"ClientCity\": \"Portland\",\"MicroTenantID\": \"0\",\"AppMicroTenantID\": \"0\",\"PRAConnectionID\": \"\",\"PRAConsoleType\": \"\",\"PRAApprovalID\": 0,\"PRACapabilityPolicyID\": 0,\"PRACredentialPolicyID\": 0,\"PRACredentialUserName\": \"\",\"PRACredentialLoginType\": \"\",\"PRAErrorStatus\": \"\",\"PRAFileTransferList\": \"\",\"PRARecordingStatus\": \"\",\"PRASharedUsersList\": \"\",\"PRASessionType\": \"\",\"PRASharedMode\": \"\",\"ClientToClient\": \"0\"}",
        "type": [
            "info",
            "user"
        ]
    },
    "host": {
        "ip": [
            "175.16.199.1"
        ]
    },
    "input": {
        "type": "tcp"
    },
    "log": {
        "source": {
            "address": "172.16.24.3:36040"
        }
    },
    "network": {
        "transport": "tcp"
    },
    "organization": {
        "name": "Customer XYZ"
    },
    "related": {
        "hosts": [
            "broker2b.pdx"
        ],
        "ip": [
            "81.2.69.193",
            "175.16.199.1",
            "67.43.156.12"
        ],
        "user": [
            "ZPA LSS Client"
        ]
    },
    "server": {
        "ip": "175.16.199.1",
        "port": 10011
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "zscaler_zpa-user_activity"
    ],
    "user": {
        "name": "ZPA LSS Client"
    },
    "zscaler_zpa": {
        "user_activity": {
            "app_group": "ABC Lab Apps",
            "app_learn_time": 0,
            "app_micro_tenant_id": "0",
            "application": "ABC Lab Apps",
            "ca_processing_time": 1330,
            "client_to_client": "0",
            "connection": {
                "id": "SqyZIMkg0JTj7EABsvwA,Q+EjXGdrvbF2lPiBbedm",
                "setup_time": 192397,
                "status": "active"
            },
            "connector": {
                "ip": "67.43.156.12",
                "name": "ZDEMO ABC",
                "port": 60266
            },
            "connector_zen_setup_time": 191017,
            "double_encryption": 0,
            "idp": "Example IDP Config",
            "micro_tenant_id": "0",
            "policy": {
                "name": "ABC Lab Apps",
                "processing_time": 28
            },
            "server": "0",
            "server_setup_time": 465,
            "service_port": 10011,
            "session_id": "LHJdkjmNDf12nclBsvwA",
            "timestamp": {
                "ca": {
                    "rx": "2019-05-30T08:20:42.231Z",
                    "tx": "2019-05-30T08:20:42.230Z"
                },
                "connection": {
                    "start": "2019-05-30T08:20:42.230Z"
                },
                "connector_zen": {
                    "setup_complete": "2019-05-30T08:20:42.422Z"
                },
                "zen": {
                    "client": {
                        "rx": {
                            "first": "2019-05-30T08:20:42.424Z",
                            "last": "2019-05-31T17:34:27.348Z"
                        }
                    },
                    "connector": {
                        "tx": {
                            "first": "2019-05-30T08:20:42.424Z",
                            "last": "2019-05-31T17:34:27.348Z"
                        }
                    }
                }
            },
            "zen": {
                "client": {
                    "bytes_rx": 7115,
                    "bytes_tx": 0,
                    "domain": "broker2b.pdx",
                    "total": {
                        "bytes_rx": 2406926,
                        "bytes_tx": 0
                    }
                },
                "connector": {
                    "bytes_rx": 0,
                    "bytes_tx": 7115,
                    "domain": "broker2b.pdx",
                    "total": {
                        "bytes_rx": 0,
                        "bytes_tx": 2406926
                    }
                }
            }
        }
    }
}
```

### User Status Logs

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| event.dataset | Event dataset | constant_keyword |
| event.module | Event module | constant_keyword |
| input.type | Type of filebeat input. | keyword |
| log.source.address | Source address from which the log event was read / sent from. | keyword |
| zscaler_zpa.user_status.client.type | The client type for the request (i.e., Zscaler Client Connector, ZPA LSS, or Web Browser). | keyword |
| zscaler_zpa.user_status.fqdn.registered | The status of the hostname for the client-to-client connection. The expected values for this field are true or false. | boolean |
| zscaler_zpa.user_status.fqdn.registered_error | The status of the registered hostname. | keyword |
| zscaler_zpa.user_status.idp | The name of the identity provider (IdP) as configured in the ZPA Admin Portal. | keyword |
| zscaler_zpa.user_status.micro_tenant_id | The Microtenant ID of the user's session. | keyword |
| zscaler_zpa.user_status.postures.hit | The posture profiles that the Zscaler Client Connector verified for this device. | keyword |
| zscaler_zpa.user_status.postures.miss | The posture profiles that the Zscaler Client Connector failed to verified for this device. | keyword |
| zscaler_zpa.user_status.private_ip | The private IP address of the Zscaler Client Connector. | ip |
| zscaler_zpa.user_status.saml_attributes | The list of SAML attributes reported by the IdP. | keyword |
| zscaler_zpa.user_status.session.id | The TLS session ID. | keyword |
| zscaler_zpa.user_status.session.status | The status of the session. | keyword |
| zscaler_zpa.user_status.timestamp.authentication | Timestamp in microseconds when the Zscaler Client Connector was authenticated. | date |
| zscaler_zpa.user_status.timestamp.unauthentication | Timestamp in microseconds when the Zscaler Client Connector was unauthenticated. | date |
| zscaler_zpa.user_status.total.bytes_rx | The total bytes received. | long |
| zscaler_zpa.user_status.total.bytes_tx | The total bytes transmitted. | long |
| zscaler_zpa.user_status.trusted_networks | The unique IDs for the trusted networks that the Zscaler Client Connector has determined for this device. | keyword |
| zscaler_zpa.user_status.trusted_networks_names | The names for the trusted networks that the Zscaler Client Connector has determined for this device. | keyword |
| zscaler_zpa.user_status.version | The Zscaler Client Connector version. | keyword |
| zscaler_zpa.user_status.zen.domain | The Public Service Edge (formerly Zscaler Enforcement Node or ZEN) or ZPA Private Service Edge that was selected for the connection | keyword |


An example event for `user_status` looks as following:

```json
{
    "@timestamp": "2019-05-31T17:34:48.000Z",
    "agent": {
        "ephemeral_id": "e90dd266-7dde-4c1f-91a3-97c68c29c81a",
        "id": "e1fafa2d-6728-4179-b8be-6def027e6599",
        "name": "elastic-agent-82668",
        "type": "filebeat",
        "version": "8.13.0"
    },
    "client": {
        "geo": {
            "city_name": "Portland",
            "country_iso_code": "US",
            "location": {
                "lat": 45,
                "lon": -119
            }
        },
        "ip": "81.2.69.144"
    },
    "data_stream": {
        "dataset": "zscaler_zpa.user_status",
        "namespace": "27140",
        "type": "logs"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "e1fafa2d-6728-4179-b8be-6def027e6599",
        "snapshot": false,
        "version": "8.13.0"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "iam"
        ],
        "dataset": "zscaler_zpa.user_status",
        "ingested": "2026-12-23T09:02:09Z",
        "kind": "state",
        "original": "{\"version\":\"v3\",\"sourcetype\":\"zscaler_zpa.user_status\",\"LogTimestamp\":\"Fri May 31 17:34:48 2019\",\"Customer\":\"Customer XYZ\",\"Username\":\"ZPA LSS Client\",\"SessionID\":\"vkczUERSLl88Y+ytH8v5\",\"SessionStatus\":\"ZPN_STATUS_AUTHENTICATED\",\"Version\":\"19.12.0-36-g87dad18\",\"ZEN\":\"broker2b.pdx\",\"CertificateCN\":\"loggerz2x.pde.zpabeta.net\",\"PublicIP\":\"81.2.69.144\",\"Latitude\":45,\"Longitude\":-119,\"CountryCode\":\"US\",\"TimestampAuthentication\":\"2019-05-29T21:18:38.000Z\",\"TimestampUnAuthentication\":\"\",\"TotalBytesRx\":31274866,\"TotalBytesTx\":25424152,\"Idp\":\"IDP Config\",\"Hostname\":\"DESKTOP-99HCSJ1\",\"Platform\":\"windows\",\"ClientType\":\"zpn_client_type_zapp\",\"TrustedNetworks\":\"TN1_stc1\",\"TrustedNetworksNames\":\"145248739466696953\",\"SAMLAttributes\":\"myname:user,myemail:user@zscaler.com\",\"PosturesHit\":\"sm-posture1,sm-posture2\",\"PosturesMiss\":\"sm-posture11,sm-posture12\",\"ZENLatitude\":47,\"ZENLongitude\":-122,\"ZENCountryCode\":\"\",\"FQDNRegistered\": \"0\",\"FQDNRegisteredError\": \"CUSTOMER_NOT_ENABLED\",\"City\":\"Portland\",\"MicroTenantID\":\"0\"}",
        "type": [
            "info",
            "user"
        ]
    },
    "host": {
        "hostname": "DESKTOP-99HCSJ1",
        "os": {
            "platform": "windows"
        }
    },
    "input": {
        "type": "tcp"
    },
    "log": {
        "source": {
            "address": "172.16.24.3:44922"
        }
    },
    "organization": {
        "name": "Customer XYZ"
    },
    "related": {
        "ip": [
            "81.2.69.144"
        ],
        "user": [
            "ZPA LSS Client"
        ]
    },
    "server": {
        "geo": {
            "location": {
                "lat": 47,
                "lon": -122
            }
        }
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "zscaler_zpa-user_status"
    ],
    "user": {
        "name": "ZPA LSS Client"
    },
    "x509": {
        "issuer": {
            "common_name": [
                "loggerz2x.pde.zpabeta.net"
            ]
        }
    },
    "zscaler_zpa": {
        "user_status": {
            "client": {
                "type": "zpn_client_type_zapp"
            },
            "fqdn": {
                "registered": false,
                "registered_error": "CUSTOMER_NOT_ENABLED"
            },
            "idp": "IDP Config",
            "micro_tenant_id": "0",
            "postures": {
                "hit": [
                    "sm-posture1",
                    "sm-posture2"
                ],
                "miss": [
                    "sm-posture11",
                    "sm-posture12"
                ]
            },
            "saml_attributes": [
                "myname:user",
                "myemail:user@zscaler.com"
            ],
            "session": {
                "id": "vkczUERSLl88Y+ytH8v5",
                "status": "ZPN_STATUS_AUTHENTICATED"
            },
            "timestamp": {
                "authentication": "2019-05-29T21:18:38.000Z"
            },
            "total": {
                "bytes_rx": 31274866,
                "bytes_tx": 25424152
            },
            "trusted_networks": "TN1_stc1",
            "trusted_networks_names": "145248739466696953",
            "version": "19.12.0-36-g87dad18",
            "zen": {
                "domain": "broker2b.pdx"
            }
        }
    }
}
```

### AppProtection Logs

**Exported fields**

| Field | Description | Type | Unit |
|---|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |  |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |  |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |  |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |  |
| input.type | Type of filebeat input. | keyword |  |
| log.source.address | Source address from which the log event was read / sent from. | keyword |  |
| zscaler_zpa.app_protection.actions | The inspection control actions. | keyword |  |
| zscaler_zpa.app_protection.application | The application. | keyword |  |
| zscaler_zpa.app_protection.application_group | The application group. | keyword |  |
| zscaler_zpa.app_protection.assistant_id | The App Connector ID. | keyword |  |
| zscaler_zpa.app_protection.certificate_id | The certificate ID. | keyword |  |
| zscaler_zpa.app_protection.client_port | The port of the client. | long |  |
| zscaler_zpa.app_protection.connection_id | The application connection ID. | keyword |  |
| zscaler_zpa.app_protection.content_encoding | The value of the content encoding within the HTTP header. | keyword |  |
| zscaler_zpa.app_protection.content_type | The content type. | keyword |  |
| zscaler_zpa.app_protection.double_encryption | The double encryption status. | boolean |  |
| zscaler_zpa.app_protection.exchange_sequence_index | The HTTP exchange sequence index within the TCP connection. | long |  |
| zscaler_zpa.app_protection.http_error | The HTTP error. | keyword |  |
| zscaler_zpa.app_protection.inspection_control_types | The inspection control types. | keyword |  |
| zscaler_zpa.app_protection.inspection_controls_hit_count | The number of AppProtection control hits. | long |  |
| zscaler_zpa.app_protection.inspection_policy | The AppProtection policy. | keyword |  |
| zscaler_zpa.app_protection.inspection_profile | The AppProtection profile. | keyword |  |
| zscaler_zpa.app_protection.inspection_req_body_processing_time | The time in microseconds taken for processing the AppProtection request body. | long | micros |
| zscaler_zpa.app_protection.inspection_req_headers_processing_time | The time in microseconds taken for processing the AppProtection request headers. | long | micros |
| zscaler_zpa.app_protection.inspection_resp_body_processing_time | The time in microseconds taken for processing the AppProtection response body. | long | micros |
| zscaler_zpa.app_protection.inspection_resp_headers_processing_time | The time in microseconds taken for processing the AppProtection response headers. | long | micros |
| zscaler_zpa.app_protection.inspection_rule_processing_time | The time in microseconds taken for processing the AppProtection rule. | long | micros |
| zscaler_zpa.app_protection.origin_domain | The value of the origin header in the cross-origin HTTP header. | keyword |  |
| zscaler_zpa.app_protection.paranoia_level | The OWASP predefined paranoia level. | long |  |
| zscaler_zpa.app_protection.protocol | The protocol. | keyword |  |
| zscaler_zpa.app_protection.request_hdr_size | The size of the request header. | long | byte |
| zscaler_zpa.app_protection.response_hdr_size | The size of the response header. | long | byte |
| zscaler_zpa.app_protection.severities | The inspection control severities. | keyword |  |
| zscaler_zpa.app_protection.ssl_inspection | Whether the HTTPS traffic inspected was terminated. | boolean |  |
| zscaler_zpa.app_protection.timestamp_request_receive_finish | The timestamp when the received request was finished. | date_nanos |  |
| zscaler_zpa.app_protection.timestamp_request_receive_header_finish | The timestamp when the received request header was finished. | date_nanos |  |
| zscaler_zpa.app_protection.timestamp_request_receive_start | The timestamp when the received request was started. | date_nanos |  |
| zscaler_zpa.app_protection.timestamp_request_transmit_finish | The timestamp when the transmitted request was finished. | date_nanos |  |
| zscaler_zpa.app_protection.timestamp_request_transmit_start | The timestamp when the transmitted request was started. | date_nanos |  |
| zscaler_zpa.app_protection.timestamp_response_receive_finish | The timestamp when the received response was finished. | date_nanos |  |
| zscaler_zpa.app_protection.timestamp_response_receive_start | The timestamp when the received response was started. | date_nanos |  |
| zscaler_zpa.app_protection.timestamp_response_transmit_finish | The timestamp when the transmitted response was finished. | date_nanos |  |
| zscaler_zpa.app_protection.timestamp_response_transmit_start | The timestamp when the transmitted response was started. | date_nanos |  |
| zscaler_zpa.app_protection.total_bytes_processed | The total bytes processed. | long | byte |
| zscaler_zpa.app_protection.total_time_request_receive | The total time taken in microseconds for the request to be received. | long | micros |
| zscaler_zpa.app_protection.total_time_request_transmit | The total time taken in microseconds for the request to be transmitted. | long | micros |
| zscaler_zpa.app_protection.total_time_response_receive | The total time taken in microseconds for the response to be received. | long | micros |
| zscaler_zpa.app_protection.total_time_response_transmit | The total time taken in microseconds for the response to be transmitted. | long | micros |
| zscaler_zpa.app_protection.transfer_encoding | The value of the transfer encoding within the HTTP header. | keyword |  |
| zscaler_zpa.app_protection.upgrade_header_present | Whether the upgrade header is present. | boolean |  |


An example event for `app_protection` looks as following:

```json
{
    "@timestamp": "2026-11-02T15:32:26.000Z",
    "agent": {
        "ephemeral_id": "879dfe66-8ca1-4210-bf58-029f95d8cf91",
        "id": "ea7af754-2cee-4f10-9d6b-fe8ad7502ce7",
        "name": "elastic-agent-65958",
        "type": "filebeat",
        "version": "8.13.0"
    },
    "client": {
        "as": {
            "number": 64502,
            "organization": {
                "name": "Documentation ASN"
            }
        },
        "geo": {
            "city_name": "Madrid",
            "continent_name": "Europe",
            "country_iso_code": "ES",
            "country_name": "Spain",
            "location": {
                "lat": 40.41639,
                "lon": -3.7025
            },
            "region_iso_code": "ES-M",
            "region_name": "Madrid"
        },
        "ip": "203.0.113.11"
    },
    "data_stream": {
        "dataset": "zscaler_zpa.app_protection",
        "namespace": "71296",
        "type": "logs"
    },
    "destination": {
        "address": "dvwa.example.com",
        "domain": "dvwa.example.com"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "ea7af754-2cee-4f10-9d6b-fe8ad7502ce7",
        "snapshot": false,
        "version": "8.13.0"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "web"
        ],
        "dataset": "zscaler_zpa.app_protection",
        "duration": 4482000,
        "end": "2026-11-02T15:32:26.404684Z",
        "ingested": "2026-11-18T11:43:03Z",
        "kind": "event",
        "original": "{\"version\":\"v1\",\"sourcetype\":\"zscaler_zpa.app_protection\",\"LogTimestamp\": \"Mon Nov  2 15:32:26 2026\",\"Customer\": \"Example Corp\",\"ConnectionID\": \"q7Rk2LmXw9TfB4vNe1Hs,Zp3YdG8uKc+Wj0aQxE5n\",\"UserID\": \"10000001\",\"AssistantID\": \"Example Connector-1700000000001\",\"ExchangeSequenceIndex\": 0,\"TimestampRequestReceiveStart\": 1793633546400202,\"TimestampRequestReceiveHeaderFinish\": 1793633546400227,\"TimestampRequestReceiveFinish\": 1793633546401233,\"TimestampRequestTransmitStart\": 0,\"TimestampRequestTransmitFinish\": 0,\"TimestampResponseReceiveStart\": 1793633546404520,\"TimestampResponseReceiveFinish\": 1793633546404612,\"TimestampResponseTransmitStart\": 0,\"TimestampResponseTransmitFinish\": 1793633546404684,\"TotalTimeRequestReceive\": 0,\"TotalTimeRequestTransmit\": 0,\"TotalTimeResponseReceive\": 92,\"TotalTimeResponseTransmit\": 0,\"Domain\": \"dvwa.example.com\",\"Method\": \"GET\",\"Protocol\": \"HTTP\",\"ProtocolVersion\": \"1.1\",\"ContentType\": \"\",\"ContentEncoding\": \"\",\"TransferEncoding\": \"\",\"Host\": \"dvwa.example.com\",\"Destination\": \"dvwa.example.com\",\"OriginDomain\": \"\",\"URL\": \"/\",\"UserAgent\": \"Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36\",\"HTTPError\": \"success\",\"ClientPublicIp\": \"203.0.113.11\",\"ClientPort\": 80,\"UpgradeHeaderPresent\": 0,\"StatusCode\": 302,\"RequestHdrSize\": 364,\"ResponseHdrSize\": 405,\"RequestBodySize\": 0,\"ResponseBodySize\": 0,\"Application\": 216172782113784001,\"ApplicationGroup\": 216172782113783942,\"InspectionPolicy\": 216172782113784010,\"InspectionProfile\": 216172782113784008,\"ParanoiaLevel\": 4,\"InspectionControlsHitCount\": 0,\"InspectionRuleProcessingTime\": 2798,\"InspectionReqHeadersProcessingTime\": 964,\"InspectionReqBodyProcessingTime\": 1758,\"InspectionRespHeadersProcessingTime\": 34,\"InspectionRespBodyProcessingTime\": 42,\"CertificateId\": 0,\"DoubleEncryption\": 0,\"SSLInspection\": 0,\"TotalBytesProcessed\": 0,\"InspectionControls\": [],\"InspectionControlTypes\": [],\"InspectionControlCategories\": [],\"Actions\": [],\"Severities\": [],\"Descriptions\": []}",
        "start": "2026-11-02T15:32:26.400202Z",
        "type": [
            "access"
        ]
    },
    "http": {
        "request": {
            "body": {
                "bytes": 0
            },
            "method": "GET"
        },
        "response": {
            "body": {
                "bytes": 0
            },
            "status_code": 302
        },
        "version": "1.1"
    },
    "input": {
        "type": "tcp"
    },
    "log": {
        "source": {
            "address": "172.16.6.3:56904"
        }
    },
    "network": {
        "protocol": "http"
    },
    "organization": {
        "name": "Example Corp"
    },
    "related": {
        "hosts": [
            "dvwa.example.com"
        ],
        "ip": [
            "203.0.113.11"
        ],
        "user": [
            "10000001"
        ]
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "zscaler_zpa-app_protection"
    ],
    "url": {
        "domain": "dvwa.example.com",
        "original": "/",
        "path": "/"
    },
    "user": {
        "name": "10000001"
    },
    "user_agent": {
        "device": {
            "name": "Other"
        },
        "name": "Chrome",
        "original": "Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        "os": {
            "full": "Windows 10",
            "name": "Windows",
            "version": "10"
        },
        "version": "126.0.0.0"
    },
    "zscaler_zpa": {
        "app_protection": {
            "application": "216172782113784001",
            "application_group": "216172782113783942",
            "assistant_id": "Example Connector-1700000000001",
            "certificate_id": "0",
            "client_port": 80,
            "connection_id": "q7Rk2LmXw9TfB4vNe1Hs,Zp3YdG8uKc+Wj0aQxE5n",
            "double_encryption": false,
            "exchange_sequence_index": 0,
            "http_error": "success",
            "inspection_controls_hit_count": 0,
            "inspection_policy": "216172782113784010",
            "inspection_profile": "216172782113784008",
            "inspection_req_body_processing_time": 1758,
            "inspection_req_headers_processing_time": 964,
            "inspection_resp_body_processing_time": 42,
            "inspection_resp_headers_processing_time": 34,
            "inspection_rule_processing_time": 2798,
            "paranoia_level": 4,
            "protocol": "HTTP",
            "request_hdr_size": 364,
            "response_hdr_size": 405,
            "ssl_inspection": false,
            "timestamp_request_receive_finish": "2026-11-02T15:32:26.401233Z",
            "timestamp_request_receive_header_finish": "2026-11-02T15:32:26.400227Z",
            "timestamp_request_receive_start": "2026-11-02T15:32:26.400202Z",
            "timestamp_response_receive_finish": "2026-11-02T15:32:26.404612Z",
            "timestamp_response_receive_start": "2026-11-02T15:32:26.404520Z",
            "timestamp_response_transmit_finish": "2026-11-02T15:32:26.404684Z",
            "total_bytes_processed": 0,
            "total_time_request_receive": 0,
            "total_time_request_transmit": 0,
            "total_time_response_receive": 92,
            "total_time_response_transmit": 0,
            "upgrade_header_present": false
        }
    }
}
```

### Microsegmentation Flow Logs

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |
| log.source.address | Source address from which the log event was read / sent from. | keyword |
| zscaler_zpa.microsegmentation_flow.agent_id | The Microsegmentation agent ID. | keyword |
| zscaler_zpa.microsegmentation_flow.agent_name | The Microsegmentation agent name. | keyword |
| zscaler_zpa.microsegmentation_flow.app_zone_id | The AppZone identifier the agent generating the flow log belongs to. | keyword |
| zscaler_zpa.microsegmentation_flow.app_zone_name | The AppZone name the agent generating the flow log belongs to or is a member of. | keyword |
| zscaler_zpa.microsegmentation_flow.direction | The connection direction. | keyword |
| zscaler_zpa.microsegmentation_flow.enforcement_action | The policy enforcement action configured on the connection (`ALLOW`, `BLOCK` or `SIMBLOCK`). | keyword |
| zscaler_zpa.microsegmentation_flow.enforcement_disposition | The policy enforcement decision on the connection (`UNKNOWN`, `CONNECTED`, `REJECTED` or `DROPPED`). | keyword |
| zscaler_zpa.microsegmentation_flow.source_ports | The source port used in the connection. In the case of multiple connections between the same endpoints (same source, destination address, protocol and destination port), this becomes an aggregated source port list. | long |


An example event for `microsegmentation_flow` looks as following:

```json
{
    "@timestamp": "2026-11-02T15:40:18.000Z",
    "agent": {
        "ephemeral_id": "615bc3ab-4cca-4500-983f-41b5ad1654c7",
        "id": "e19566e9-c5e0-470e-b81b-b6fbe3e1dc1d",
        "name": "elastic-agent-39008",
        "type": "filebeat",
        "version": "8.13.0"
    },
    "data_stream": {
        "dataset": "zscaler_zpa.microsegmentation_flow",
        "namespace": "57742",
        "type": "logs"
    },
    "destination": {
        "ip": "192.0.2.20",
        "port": 1443
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "e19566e9-c5e0-470e-b81b-b6fbe3e1dc1d",
        "snapshot": false,
        "version": "8.13.0"
    },
    "event": {
        "action": "allow",
        "agent_id_status": "verified",
        "category": [
            "network"
        ],
        "dataset": "zscaler_zpa.microsegmentation_flow",
        "ingested": "2026-11-18T11:44:55Z",
        "kind": "event",
        "original": "{\"version\":\"v1\",\"sourcetype\":\"zscaler_zpa.microsegmentation_flow\",\"LogTimestamp\": \"Mon Nov  2 15:40:18 2026\",\"Customer\": \"Example Corp\",\"AgentID\": \"71234567890123456-98032e15dee3d704713d9a8368a2c50f\",\"AgentName\": \"srv-app-01.example.com-98032e15dee3d704713d9a8368a2c50f\",\"ResourceID\": \"71234567890123456-8fe5a00c3ad21356fc301228968e970c\",\"ResourceName\": \"srv-app-01.example.com\",\"AppZoneID\": \"71234567890123456-6547eeb570535a78db73d4b2c59cdc01\",\"AppZoneName\": \"example-zone-app\",\"ConnectionStartTime\": \"2026-11-02T15:40:13.463Z\",\"SourceIP\": \"192.0.2.10\",\"DestinationIP\": \"192.0.2.20\",\"SourcePorts\": [45566,45568,45582,45584,45586],\"DestinationPort\": 1443,\"Protocol\": 6,\"AppName\": [\"ncat\"],\"AppExecutablePath\": [\"/usr/bin/ncat\"],\"Direction\": \"OUTBOUND\",\"PolicyID\": \"71234567890123456-b435222fdcaa2795a9ff0032c27e9181\",\"PolicyName\": \"example_app_to_api_allow\",\"EnforcementReason\": \"RULE\",\"EnforcementAction\": \"ALLOW\",\"EnforcementDisposition\": \"CONNECTED\"}",
        "outcome": "success",
        "reason": "RULE",
        "start": "2026-11-02T15:40:13.463Z",
        "type": [
            "connection",
            "allowed"
        ]
    },
    "host": {
        "id": "71234567890123456-8fe5a00c3ad21356fc301228968e970c",
        "name": "srv-app-01.example.com"
    },
    "input": {
        "type": "tcp"
    },
    "log": {
        "source": {
            "address": "172.16.6.3:56016"
        }
    },
    "network": {
        "direction": "egress",
        "iana_number": "6",
        "transport": "tcp"
    },
    "organization": {
        "name": "Example Corp"
    },
    "process": {
        "executable": [
            "/usr/bin/ncat"
        ],
        "name": [
            "ncat"
        ]
    },
    "related": {
        "hosts": [
            "srv-app-01.example.com"
        ],
        "ip": [
            "192.0.2.10",
            "192.0.2.20"
        ]
    },
    "rule": {
        "id": "71234567890123456-b435222fdcaa2795a9ff0032c27e9181",
        "name": "example_app_to_api_allow"
    },
    "source": {
        "ip": "192.0.2.10"
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "zscaler_zpa-microsegmentation_flow"
    ],
    "zscaler_zpa": {
        "microsegmentation_flow": {
            "agent_id": "71234567890123456-98032e15dee3d704713d9a8368a2c50f",
            "agent_name": "srv-app-01.example.com-98032e15dee3d704713d9a8368a2c50f",
            "app_zone_id": "71234567890123456-6547eeb570535a78db73d4b2c59cdc01",
            "app_zone_name": "example-zone-app",
            "enforcement_action": "ALLOW",
            "enforcement_disposition": "CONNECTED",
            "source_ports": [
                45566,
                45568,
                45582,
                45584,
                45586
            ]
        }
    }
}
```

### Private Service Edge Status Logs

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |
| log.source.address | Source address from which the log event was read / sent from. | keyword |
| zscaler_zpa.private_service_edge_status.bytes_rx_interface | The bytes received on the interface. | long |
| zscaler_zpa.private_service_edge_status.bytes_tx_interface | The bytes transmitted on the interface. | long |
| zscaler_zpa.private_service_edge_status.def_route_gw | The IP address of the gateway to default route. | ip |
| zscaler_zpa.private_service_edge_status.discards_rx_interface | The discards received on the interface. | long |
| zscaler_zpa.private_service_edge_status.discards_tx_interface | The discards transmitted on the interface. | long |
| zscaler_zpa.private_service_edge_status.errors_rx_interface | The errors received on the interface. | long |
| zscaler_zpa.private_service_edge_status.errors_tx_interface | The errors transmitted on the interface. | long |
| zscaler_zpa.private_service_edge_status.host_up_time | The time at which the host was started. | date |
| zscaler_zpa.private_service_edge_status.interface_def_route | The name of the interface to default route. | keyword |
| zscaler_zpa.private_service_edge_status.mem_utilization | The memory utilization in %. | long |
| zscaler_zpa.private_service_edge_status.micro_tenant_id | The Microtenant ID of the Private Service Edge. | keyword |
| zscaler_zpa.private_service_edge_status.num_of_interfaces | The number of interfaces on the Private Service Edge host. | long |
| zscaler_zpa.private_service_edge_status.package_version | The Private Service Edge package version. | keyword |
| zscaler_zpa.private_service_edge_status.packets_rx_interface | The packets received on the interface. | long |
| zscaler_zpa.private_service_edge_status.packets_tx_interface | The packets transmitted on the interface. | long |
| zscaler_zpa.private_service_edge_status.primary_dns_resolver | The IP address of the primary DNS resolver. | ip |
| zscaler_zpa.private_service_edge_status.private_ip | The private IP address of the Private Service Edge. | ip |
| zscaler_zpa.private_service_edge_status.public_ip | The public IP address of the Private Service Edge. | ip |
| zscaler_zpa.private_service_edge_status.service_edge_group | The Service Edge group name. | keyword |
| zscaler_zpa.private_service_edge_status.service_edge_start_time | The time at which the Private Service Edge was started. | date |
| zscaler_zpa.private_service_edge_status.session_id | The TLS session ID. | keyword |
| zscaler_zpa.private_service_edge_status.session_status | The status of the session: `ZPN_STATUS_AUTHENTICATED` (the Private Service Edge successfully authenticated), `ZPN_STATUS_AUTH_FAILED` (the Private Service Edge failed to authenticate) or `ZPN_STATUS_DISCONNECTED` (the Private Service Edge disconnected from a Service Edge). | keyword |
| zscaler_zpa.private_service_edge_status.session_type | The type of session, such as `ZPN_TUNNEL_CONTROL` for the session from the Private Service Edge toward the closest Public Service Edge. | keyword |
| zscaler_zpa.private_service_edge_status.timestamp_authentication | The timestamp when the Private Service Edge was authenticated. | date |
| zscaler_zpa.private_service_edge_status.timestamp_un_authentication | The timestamp when the Private Service Edge was unauthenticated. | date |
| zscaler_zpa.private_service_edge_status.total_bytes_rx | The total bytes received. | long |
| zscaler_zpa.private_service_edge_status.total_bytes_tx | The total bytes transmitted. | long |
| zscaler_zpa.private_service_edge_status.zen | The Public Service Edge that was selected for the connection. | keyword |


An example event for `private_service_edge_status` looks as following:

```json
{
    "@timestamp": "2021-12-01T10:38:41.000Z",
    "agent": {
        "ephemeral_id": "ca04ebb8-1205-4da7-930f-dd7e0aaf0be8",
        "id": "c71d92d5-bdb7-4676-935e-107b542fac99",
        "name": "elastic-agent-74174",
        "type": "filebeat",
        "version": "8.13.0"
    },
    "data_stream": {
        "dataset": "zscaler_zpa.private_service_edge_status",
        "namespace": "50893",
        "type": "logs"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "c71d92d5-bdb7-4676-935e-107b542fac99",
        "snapshot": false,
        "version": "8.13.0"
    },
    "event": {
        "action": "zpn_status_authenticated",
        "agent_id_status": "verified",
        "category": [
            "host"
        ],
        "dataset": "zscaler_zpa.private_service_edge_status",
        "ingested": "2026-11-30T15:48:52Z",
        "kind": "event",
        "original": "{\"version\":\"v1\",\"sourcetype\":\"zscaler_zpa.private_service_edge_status\",\"LogTimestamp\": \"Wed Dec  1 10:38:41 2021\",\"Customer\": \"Example Corp\",\"SessionID\": \"Xk3pQ9vLm2Rt7bNc4WzA\",\"SessionType\": \"ZPN_TUNNEL_CONTROL\",\"SessionStatus\": \"ZPN_STATUS_AUTHENTICATED\",\"Version\": \"21.268.1-341-g71d6f30\",\"PackageVersion\": \"\",\"Platform\": \"el7\",\"ZEN\": \"US-CA-1001\",\"ServiceEdge\": \"Example PSE-1700000000001\",\"ServiceEdgeGroup\": \"Example PSE Group\",\"PrivateIP\": \"10.10.20.15\",\"PublicIP\": \"198.51.100.40\",\"Latitude\": 0.000000,\"Longitude\": 0.000000,\"CountryCode\": \"\",\"TimestampAuthentication\": \"2021-12-01T10:34:42.067Z\",\"TimestampUnAuthentication\": \"\",\"CPUUtilization\": 0,\"MemUtilization\": 3,\"InterfaceDefRoute\": \"\",\"DefRouteGW\": \"10.10.20.1\",\"PrimaryDNSResolver\": \"10.10.0.2\",\"HostUpTime\": \"1636416451\",\"ServiceEdgeStartTime\": \"1638354879\",\"NumOfInterfaces\": 2,\"BytesRxInterface\": 15435341381,\"PacketsRxInterface\": 144152768,\"ErrorsRxInterface\": 0,\"DiscardsRxInterface\": 2058,\"BytesTxInterface\": 22304497040,\"PacketsTxInterface\": 149703945,\"ErrorsTxInterface\": 0,\"DiscardsTxInterface\": 0,\"TotalBytesRx\": 5257,\"TotalBytesTx\": 7543,\"MicroTenantID\": \"216172782113784200\"}",
        "outcome": "success",
        "type": [
            "info"
        ]
    },
    "host": {
        "cpu": {
            "usage": 0
        }
    },
    "input": {
        "type": "tcp"
    },
    "log": {
        "source": {
            "address": "172.16.6.3:55782"
        }
    },
    "observer": {
        "ip": [
            "10.10.20.15",
            "198.51.100.40"
        ],
        "name": "Example PSE-1700000000001",
        "os": {
            "platform": "el7"
        },
        "product": "Private Service Edge",
        "vendor": "Zscaler",
        "version": "21.268.1-341-g71d6f30"
    },
    "organization": {
        "name": "Example Corp"
    },
    "related": {
        "ip": [
            "10.10.20.15",
            "198.51.100.40",
            "10.10.20.1",
            "10.10.0.2"
        ]
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "zscaler_zpa-private_service_edge_status"
    ],
    "zscaler_zpa": {
        "private_service_edge_status": {
            "bytes_rx_interface": 15435341381,
            "bytes_tx_interface": 22304497040,
            "def_route_gw": "10.10.20.1",
            "discards_rx_interface": 2058,
            "discards_tx_interface": 0,
            "errors_rx_interface": 0,
            "errors_tx_interface": 0,
            "host_up_time": "2021-11-09T00:07:31.000Z",
            "mem_utilization": 3,
            "micro_tenant_id": "216172782113784200",
            "num_of_interfaces": 2,
            "packets_rx_interface": 144152768,
            "packets_tx_interface": 149703945,
            "primary_dns_resolver": "10.10.0.2",
            "private_ip": "10.10.20.15",
            "public_ip": "198.51.100.40",
            "service_edge_group": "Example PSE Group",
            "service_edge_start_time": "2021-12-01T10:34:39.000Z",
            "session_id": "Xk3pQ9vLm2Rt7bNc4WzA",
            "session_status": "ZPN_STATUS_AUTHENTICATED",
            "session_type": "ZPN_TUNNEL_CONTROL",
            "timestamp_authentication": "2021-12-01T10:34:42.067Z",
            "total_bytes_rx": 5257,
            "total_bytes_tx": 7543,
            "zen": "US-CA-1001"
        }
    }
}
```

### Private Cloud Controller Status Logs

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |
| input.type | Type of filebeat input. | keyword |
| log.source.address | Source address from which the log event was read / sent from. | keyword |
| zscaler_zpa.private_cloud_controller_status.bytes_rx_interface | The bytes received on the interface. | long |
| zscaler_zpa.private_cloud_controller_status.bytes_tx_interface | The bytes transmitted on the interface. | long |
| zscaler_zpa.private_cloud_controller_status.def_route_gw | The IP address of the gateway to default route. | ip |
| zscaler_zpa.private_cloud_controller_status.discards_rx_interface | The discards received on the interface. | long |
| zscaler_zpa.private_cloud_controller_status.discards_tx_interface | The discards transmitted on the interface. | long |
| zscaler_zpa.private_cloud_controller_status.errors_rx_interface | The errors received on the interface. | long |
| zscaler_zpa.private_cloud_controller_status.errors_tx_interface | The errors transmitted on the interface. | long |
| zscaler_zpa.private_cloud_controller_status.host_up_time | The time at which the host was started. | date |
| zscaler_zpa.private_cloud_controller_status.interface_def_route | The name of the interface to default route. | keyword |
| zscaler_zpa.private_cloud_controller_status.mem_utilization | The memory utilization in %. | long |
| zscaler_zpa.private_cloud_controller_status.micro_tenant_id | The Microtenant ID of the Private Cloud Controller. | keyword |
| zscaler_zpa.private_cloud_controller_status.num_of_interfaces | The number of interfaces on the Private Cloud Controller host. | long |
| zscaler_zpa.private_cloud_controller_status.package_version | The package version. | keyword |
| zscaler_zpa.private_cloud_controller_status.packets_rx_interface | The packets received on the interface. | long |
| zscaler_zpa.private_cloud_controller_status.packets_tx_interface | The packets transmitted on the interface. | long |
| zscaler_zpa.private_cloud_controller_status.primary_dns_resolver | The IP address of the primary DNS resolver. | ip |
| zscaler_zpa.private_cloud_controller_status.private_cloud_controller_group | The Private Cloud Controller group name. | keyword |
| zscaler_zpa.private_cloud_controller_status.private_cloud_controller_start_time | The time at which the Private Cloud Controller was started. | date |
| zscaler_zpa.private_cloud_controller_status.private_ip | The private IP address of the Private Cloud Controller. | ip |
| zscaler_zpa.private_cloud_controller_status.public_ip | The public IP address of the Private Cloud Controller. | ip |
| zscaler_zpa.private_cloud_controller_status.session_id | The TLS session ID. | keyword |
| zscaler_zpa.private_cloud_controller_status.session_status | The status of the session: `ZPN_STATUS_AUTHENTICATED` (the Private Cloud Controller successfully authenticated), `ZPN_STATUS_AUTH_FAILED` (the Private Cloud Controller failed to authenticate) or `ZPN_STATUS_DISCONNECTED` (the Private Cloud Controller disconnected from a Service Edge). | keyword |
| zscaler_zpa.private_cloud_controller_status.session_type | The type of session, such as `ZPN_TUNNEL_CONTROL` for the session from the Private Cloud Controller toward the closest Public Service Edge. | keyword |
| zscaler_zpa.private_cloud_controller_status.timestamp_authentication | The timestamp when the Private Cloud Controller was authenticated. | date |
| zscaler_zpa.private_cloud_controller_status.timestamp_un_authentication | The timestamp when the Private Cloud Controller was unauthenticated. | date |
| zscaler_zpa.private_cloud_controller_status.total_bytes_rx | The total bytes received. | long |
| zscaler_zpa.private_cloud_controller_status.total_bytes_tx | The total bytes transmitted. | long |
| zscaler_zpa.private_cloud_controller_status.zen | The Public Service Edge that was selected for the connection. | keyword |


An example event for `private_cloud_controller_status` looks as following:

```json
{
    "@timestamp": "2024-08-21T09:23:34.000Z",
    "agent": {
        "ephemeral_id": "2f2f9286-1fc7-46ea-a4e8-a25e5c6d423b",
        "id": "dfad2b91-4808-437a-9434-52dcc396eda6",
        "name": "elastic-agent-78337",
        "type": "filebeat",
        "version": "8.13.0"
    },
    "data_stream": {
        "dataset": "zscaler_zpa.private_cloud_controller_status",
        "namespace": "63026",
        "type": "logs"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "dfad2b91-4808-437a-9434-52dcc396eda6",
        "snapshot": false,
        "version": "8.13.0"
    },
    "event": {
        "action": "zpn_status_authenticated",
        "agent_id_status": "verified",
        "category": [
            "host"
        ],
        "dataset": "zscaler_zpa.private_cloud_controller_status",
        "ingested": "2026-11-30T15:46:54Z",
        "kind": "event",
        "original": "{\"version\":\"v1\",\"sourcetype\":\"zscaler_zpa.private_cloud_controller_status\",\"LogTimestamp\": \"Wed Aug 21 09:23:34 2024\",\"Customer\": \"Example Corp\",\"SessionID\": \"Qm8sTz2Lw5Yc1Hn6Ve0B\",\"SessionType\": \"ZPN_TUNNEL_CONTROL\",\"SessionStatus\": \"ZPN_STATUS_AUTHENTICATED\",\"Version\": \"24.353.4-230-g1d191f1abe\",\"PackageVersion\": \"\",\"Platform\": \"el7\",\"ZEN\": \"unset\",\"PrivateCloudController\": \"Example PCC-1\",\"PrivateCloudControllerGroup\": \"Example PCC Group\",\"PrivateIP\": \"10.18.11.214\",\"PublicIP\": \"10.18.11.214\",\"Latitude\": 12.971599,\"Longitude\": 77.594563,\"CountryCode\": \"IN\",\"TimestampAuthentication\": \"2024-08-21T09:23:34.903Z\",\"TimestampUnAuthentication\": \"\",\"CPUUtilization\": 7,\"MemUtilization\": 4,\"InterfaceDefRoute\": \"eth0\",\"DefRouteGW\": \"10.18.0.1\",\"PrimaryDNSResolver\": \"10.18.0.2\",\"HostUpTime\": \"1718277251\",\"PrivateCloudControllerStartTime\": \"1724232211\",\"NumOfInterfaces\": 5,\"BytesRxInterface\": 65413384825,\"PacketsRxInterface\": 654880671,\"ErrorsRxInterface\": 0,\"DiscardsRxInterface\": 0,\"BytesTxInterface\": 59824288939,\"PacketsTxInterface\": 652135932,\"ErrorsTxInterface\": 0,\"DiscardsTxInterface\": 0,\"TotalBytesRx\": 1835,\"TotalBytesTx\": 0,\"MicroTenantID\": \"0\"}",
        "outcome": "success",
        "type": [
            "info"
        ]
    },
    "host": {
        "cpu": {
            "usage": 0.07
        }
    },
    "input": {
        "type": "tcp"
    },
    "log": {
        "source": {
            "address": "172.16.6.3:44486"
        }
    },
    "observer": {
        "geo": {
            "country_iso_code": "IN",
            "location": {
                "lat": 12.971599,
                "lon": 77.594563
            }
        },
        "ip": [
            "10.18.11.214"
        ],
        "name": "Example PCC-1",
        "os": {
            "platform": "el7"
        },
        "product": "Private Cloud Controller",
        "vendor": "Zscaler",
        "version": "24.353.4-230-g1d191f1abe"
    },
    "organization": {
        "name": "Example Corp"
    },
    "related": {
        "ip": [
            "10.18.11.214",
            "10.18.0.1",
            "10.18.0.2"
        ]
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "zscaler_zpa-private_cloud_controller_status"
    ],
    "zscaler_zpa": {
        "private_cloud_controller_status": {
            "bytes_rx_interface": 65413384825,
            "bytes_tx_interface": 59824288939,
            "def_route_gw": "10.18.0.1",
            "discards_rx_interface": 0,
            "discards_tx_interface": 0,
            "errors_rx_interface": 0,
            "errors_tx_interface": 0,
            "host_up_time": "2024-06-13T11:14:11.000Z",
            "interface_def_route": "eth0",
            "mem_utilization": 4,
            "micro_tenant_id": "0",
            "num_of_interfaces": 5,
            "packets_rx_interface": 654880671,
            "packets_tx_interface": 652135932,
            "primary_dns_resolver": "10.18.0.2",
            "private_cloud_controller_group": "Example PCC Group",
            "private_cloud_controller_start_time": "2024-08-21T09:23:31.000Z",
            "private_ip": "10.18.11.214",
            "public_ip": "10.18.11.214",
            "session_id": "Qm8sTz2Lw5Yc1Hn6Ve0B",
            "session_status": "ZPN_STATUS_AUTHENTICATED",
            "session_type": "ZPN_TUNNEL_CONTROL",
            "timestamp_authentication": "2024-08-21T09:23:34.903Z",
            "total_bytes_rx": 1835,
            "total_bytes_tx": 0,
            "zen": "unset"
        }
    }
}
```

### App Connector Metrics

**Exported fields**

| Field | Description | Type | Unit | Metric Type |
|---|---|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |  |  |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |  |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |  |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |  |  |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |  |  |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |  |  |
| input.type | Type of filebeat input. | keyword |  |  |
| log.source.address | Source address from which the log event was read / sent from. | keyword |  |  |
| zscaler_zpa.app_connector_metrics.active_connections_to_private_se | The number of active M-Tunnel connections to Private Service Edges. | long |  | gauge |
| zscaler_zpa.app_connector_metrics.active_connections_to_public_se | The number of active M-Tunnel connections to Public Service Edges. | long |  | gauge |
| zscaler_zpa.app_connector_metrics.alive_target_count | The number of targets that are alive. | long |  | gauge |
| zscaler_zpa.app_connector_metrics.app_connections_active | The number of active application M-Tunnel connections. | long |  | gauge |
| zscaler_zpa.app_connector_metrics.app_connections_cleared | The number of application M-Tunnel connections cleared. | long |  | counter |
| zscaler_zpa.app_connector_metrics.app_connections_created | The number of application M-Tunnel connections created. | long |  | counter |
| zscaler_zpa.app_connector_metrics.app_count | The number of applications configured for access via this App Connector. | long |  | gauge |
| zscaler_zpa.app_connector_metrics.available_disk_bytes | The free disk space available. | long | byte | gauge |
| zscaler_zpa.app_connector_metrics.available_ports | The number of usable ports. | long |  | gauge |
| zscaler_zpa.app_connector_metrics.cpu_utilization | The maximum CPU usage in the past 5 minutes. | long |  | gauge |
| zscaler_zpa.app_connector_metrics.disconnected_connections_to_private_se | The number of disconnected M-Tunnel connections to Private Service Edges. | long |  |  |
| zscaler_zpa.app_connector_metrics.disconnected_connections_to_public_se | The number of disconnected M-Tunnel connections to Public Service Edges. | long |  |  |
| zscaler_zpa.app_connector_metrics.micro_tenant_id | The Microtenant ID of the App Connector. | keyword |  |  |
| zscaler_zpa.app_connector_metrics.process_maximum_file_descriptors | The total number of process file descriptors. | long |  | gauge |
| zscaler_zpa.app_connector_metrics.process_memory_utilization | The memory utilization of the App Connector process. | long |  | gauge |
| zscaler_zpa.app_connector_metrics.process_used_file_descriptors | The number of used process file descriptors. | long |  | gauge |
| zscaler_zpa.app_connector_metrics.received_bytes_from_private_se | The bytes received by the App Connector from Private Service Edges. | long | byte |  |
| zscaler_zpa.app_connector_metrics.received_bytes_from_public_se | The bytes received by the App Connector from Public Service Edges. | long | byte |  |
| zscaler_zpa.app_connector_metrics.service_count | The number of services configured for access via this App Connector. | long |  | gauge |
| zscaler_zpa.app_connector_metrics.system_maximum_file_descriptors | The total number of system file descriptors. | long |  | gauge |
| zscaler_zpa.app_connector_metrics.system_memory_utilization | The memory utilization of the entire VM. | long |  | gauge |
| zscaler_zpa.app_connector_metrics.system_used_file_descriptors | The number of used system file descriptors. | long |  | gauge |
| zscaler_zpa.app_connector_metrics.target_count | The number of targets configured for access via this App Connector. | long |  | gauge |
| zscaler_zpa.app_connector_metrics.transmitted_bytes_to_private_se | The bytes transmitted by the App Connector to Private Service Edges. | long | byte |  |
| zscaler_zpa.app_connector_metrics.transmitted_bytes_to_public_se | The bytes transmitted by the App Connector to Public Service Edges. | long | byte |  |
| zscaler_zpa.app_connector_metrics.used_tcp_ports_ipv4 | The number of used IPv4 TCP ports. | long |  | gauge |
| zscaler_zpa.app_connector_metrics.used_tcp_ports_ipv6 | The number of used IPv6 TCP ports. | long |  | gauge |
| zscaler_zpa.app_connector_metrics.used_udp_ports_ipv4 | The number of used IPv4 UDP ports. | long |  | gauge |
| zscaler_zpa.app_connector_metrics.used_udp_ports_ipv6 | The number of used IPv6 UDP ports. | long |  | gauge |


An example event for `app_connector` looks as following:

```json
{
    "@timestamp": "2021-10-07T10:40:00.000Z",
    "agent": {
        "ephemeral_id": "4744ee7c-409c-4834-8d2f-7e7d63b503f9",
        "id": "4b97f016-0c79-439b-b315-30f78375d618",
        "name": "elastic-agent-98418",
        "type": "filebeat",
        "version": "8.13.0"
    },
    "data_stream": {
        "dataset": "zscaler_zpa.app_connector_metrics",
        "namespace": "97652",
        "type": "metrics"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "4b97f016-0c79-439b-b315-30f78375d618",
        "snapshot": false,
        "version": "8.13.0"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "host"
        ],
        "dataset": "zscaler_zpa.app_connector_metrics",
        "ingested": "2026-12-03T16:45:03Z",
        "kind": "metric",
        "original": "{\"version\":\"v1\",\"sourcetype\":\"zscaler_zpa.app_connector_metrics\",\"log_timestamp\":\"Thu Oct  7 10:40:00 2021\",\"connector\":\"Example Connector-1700000000001\",\"cpu_utilization\":\"1\",\"system_memory_utilization\":\"9\",\"process_memory_utilization\":\"4\",\"app_count\":\"129\",\"service_count\":\"67\",\"target_count\":\"67\",\"alive_target_count\":\"62\",\"active_connections_to_public_se\":\"1\",\"disconnected_connections_to_public_se\":\"0\",\"active_connections_to_private_se\":\"0\",\"disconnected_connections_to_private_se\":\"0\",\"transmitted_bytes_to_public_se\":\"121350\",\"received_bytes_from_public_se\":\"27150\",\"transmitted_bytes_to_private_se\":\"0\",\"received_bytes_from_private_se\":\"0\",\"app_connections_created\":\"300\",\"app_connections_cleared\":\"300\",\"app_connections_active\":\"0\",\"used_tcp_ports_ipv4\":\"11\",\"used_udp_ports_ipv4\":\"4\",\"used_tcp_ports_ipv6\":\"1\",\"used_udp_ports_ipv6\":\"5\",\"available_ports\":\"28232\",\"system_maximum_file_descriptors\":\"960344\",\"system_used_file_descriptors\":\"1280\",\"process_maximum_file_descriptors\":\"512000\",\"process_used_file_descriptors\":\"152\",\"available_disk_bytes\":\"261886394368\",\"micro_tenant_id\": \"216172782113784200\"}",
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "tcp"
    },
    "log": {
        "source": {
            "address": "172.16.15.3:59748"
        }
    },
    "observer": {
        "name": "Example Connector-1700000000001",
        "product": "App Connector",
        "vendor": "Zscaler"
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "zscaler_zpa-app_connector_metrics"
    ],
    "zscaler_zpa": {
        "app_connector_metrics": {
            "active_connections_to_private_se": 0,
            "active_connections_to_public_se": 1,
            "alive_target_count": 62,
            "app_connections_active": 0,
            "app_connections_cleared": 300,
            "app_connections_created": 300,
            "app_count": 129,
            "available_disk_bytes": 261886394368,
            "available_ports": 28232,
            "cpu_utilization": 1,
            "disconnected_connections_to_private_se": 0,
            "disconnected_connections_to_public_se": 0,
            "micro_tenant_id": "216172782113784200",
            "process_maximum_file_descriptors": 512000,
            "process_memory_utilization": 4,
            "process_used_file_descriptors": 152,
            "received_bytes_from_private_se": 0,
            "received_bytes_from_public_se": 27150,
            "service_count": 67,
            "system_maximum_file_descriptors": 960344,
            "system_memory_utilization": 9,
            "system_used_file_descriptors": 1280,
            "target_count": 67,
            "transmitted_bytes_to_private_se": 0,
            "transmitted_bytes_to_public_se": 121350,
            "used_tcp_ports_ipv4": 11,
            "used_tcp_ports_ipv6": 1,
            "used_udp_ports_ipv4": 4,
            "used_udp_ports_ipv6": 5
        }
    }
}
```

### Private Service Edge Metrics

**Exported fields**

| Field | Description | Type | Unit | Metric Type |
|---|---|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |  |  |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |  |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |  |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |  |  |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |  |  |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |  |  |
| input.type | Type of filebeat input. | keyword |  |  |
| log.source.address | Source address from which the log event was read / sent from. | keyword |  |  |
| zscaler_zpa.private_service_edge_metrics.available_disk_bytes | The free disk space available. | long | byte | gauge |
| zscaler_zpa.private_service_edge_metrics.available_ports | The number of usable ports. | long |  | gauge |
| zscaler_zpa.private_service_edge_metrics.cpu_utilization | The maximum CPU usage in the past 5 minutes. | long |  | gauge |
| zscaler_zpa.private_service_edge_metrics.micro_tenant_id | The Microtenant ID of the Private Service Edge. | keyword |  |  |
| zscaler_zpa.private_service_edge_metrics.process_maximum_file_descriptors | The total number of process file descriptors. | long |  | gauge |
| zscaler_zpa.private_service_edge_metrics.process_memory_utilization | The memory utilization of the Private Service Edge process. | long |  | gauge |
| zscaler_zpa.private_service_edge_metrics.process_used_file_descriptors | The number of used process file descriptors. | long |  | gauge |
| zscaler_zpa.private_service_edge_metrics.system_maximum_file_descriptors | The total number of system file descriptors. | long |  | gauge |
| zscaler_zpa.private_service_edge_metrics.system_memory_utilization | The memory utilization of the entire VM. | long |  | gauge |
| zscaler_zpa.private_service_edge_metrics.system_used_file_descriptors | The number of used system file descriptors. | long |  | gauge |
| zscaler_zpa.private_service_edge_metrics.used_tcp_ports_ipv4 | The number of used IPv4 TCP ports. | long |  | gauge |
| zscaler_zpa.private_service_edge_metrics.used_tcp_ports_ipv6 | The number of used IPv6 TCP ports. | long |  | gauge |
| zscaler_zpa.private_service_edge_metrics.used_udp_ports_ipv4 | The number of used IPv4 UDP ports. | long |  | gauge |
| zscaler_zpa.private_service_edge_metrics.used_udp_ports_ipv6 | The number of used IPv6 UDP ports. | long |  | gauge |


An example event for `private_service_edge` looks as following:

```json
{
    "@timestamp": "2022-05-06T11:40:00.000Z",
    "agent": {
        "ephemeral_id": "2b044bee-90c7-4cfe-9f11-9778a6053532",
        "id": "fd118423-7886-44ac-a5b6-7db4bfc3d367",
        "name": "elastic-agent-79992",
        "type": "filebeat",
        "version": "8.13.0"
    },
    "data_stream": {
        "dataset": "zscaler_zpa.private_service_edge_metrics",
        "namespace": "63669",
        "type": "metrics"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "fd118423-7886-44ac-a5b6-7db4bfc3d367",
        "snapshot": false,
        "version": "8.13.0"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "host"
        ],
        "dataset": "zscaler_zpa.private_service_edge_metrics",
        "ingested": "2026-12-03T16:47:01Z",
        "kind": "metric",
        "original": "{\"version\":\"v1\",\"sourcetype\":\"zscaler_zpa.private_service_edge_metrics\",\"log_timestamp\":\"Fri May  6 11:40:00 2022\",\"private_se\":\"Example PSE-1700000000001\",\"cpu_utilization\":\"1\",\"system_memory_utilization\":\"9\",\"process_memory_utilization\":\"4\",\"used_tcp_ports_ipv4\":\"1\",\"used_udp_ports_ipv4\":\"4\",\"used_tcp_ports_ipv6\":\"1\",\"used_udp_ports_ipv6\":\"5\",\"available_ports\":\"28223\",\"system_maximum_file_descriptors\":\"960344\",\"system_used_file_descriptors\":\"1211\",\"process_maximum_file_descriptors\":\"421000\",\"process_used_file_descriptors\":\"122\",\"available_disk_bytes\":\"261886394368\",\"micro_tenant_id\":\"216172782113784200\"}",
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "tcp"
    },
    "log": {
        "source": {
            "address": "172.16.15.3:60748"
        }
    },
    "observer": {
        "name": "Example PSE-1700000000001",
        "product": "Private Service Edge",
        "vendor": "Zscaler"
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "zscaler_zpa-private_service_edge_metrics"
    ],
    "zscaler_zpa": {
        "private_service_edge_metrics": {
            "available_disk_bytes": 261886394368,
            "available_ports": 28223,
            "cpu_utilization": 1,
            "micro_tenant_id": "216172782113784200",
            "process_maximum_file_descriptors": 421000,
            "process_memory_utilization": 4,
            "process_used_file_descriptors": 122,
            "system_maximum_file_descriptors": 960344,
            "system_memory_utilization": 9,
            "system_used_file_descriptors": 1211,
            "used_tcp_ports_ipv4": 1,
            "used_tcp_ports_ipv6": 1,
            "used_udp_ports_ipv4": 4,
            "used_udp_ports_ipv6": 5
        }
    }
}
```

### Private Cloud Controller Metrics

**Exported fields**

| Field | Description | Type | Unit | Metric Type |
|---|---|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |  |  |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |  |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |  |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |  |  |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |  |  |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |  |  |
| input.type | Type of filebeat input. | keyword |  |  |
| log.source.address | Source address from which the log event was read / sent from. | keyword |  |  |
| zscaler_zpa.private_cloud_controller_metrics.available_disk_bytes | The free disk space available. | long | byte | gauge |
| zscaler_zpa.private_cloud_controller_metrics.available_ports | The number of usable ports. | long |  | gauge |
| zscaler_zpa.private_cloud_controller_metrics.cpu_utilization | The maximum CPU usage in the past 5 minutes. | long |  | gauge |
| zscaler_zpa.private_cloud_controller_metrics.process_maximum_file_descriptors | The total number of process file descriptors. | long |  | gauge |
| zscaler_zpa.private_cloud_controller_metrics.process_memory_utilization | The memory utilization of the Private Cloud Controller process. | long |  | gauge |
| zscaler_zpa.private_cloud_controller_metrics.process_used_file_descriptors | The number of used process file descriptors. | long |  | gauge |
| zscaler_zpa.private_cloud_controller_metrics.system_maximum_file_descriptors | The total number of system file descriptors. | long |  | gauge |
| zscaler_zpa.private_cloud_controller_metrics.system_memory_utilization | The memory utilization of the entire VM. | long |  | gauge |
| zscaler_zpa.private_cloud_controller_metrics.system_used_file_descriptors | The number of used system file descriptors. | long |  | gauge |
| zscaler_zpa.private_cloud_controller_metrics.used_tcp_ports_ipv4 | The number of used IPv4 TCP ports. | long |  | gauge |
| zscaler_zpa.private_cloud_controller_metrics.used_tcp_ports_ipv6 | The number of used IPv6 TCP ports. | long |  | gauge |
| zscaler_zpa.private_cloud_controller_metrics.used_udp_ports_ipv4 | The number of used IPv4 UDP ports. | long |  | gauge |
| zscaler_zpa.private_cloud_controller_metrics.used_udp_ports_ipv6 | The number of used IPv6 UDP ports. | long |  | gauge |


An example event for `private_cloud_controller` looks as following:

```json
{
    "@timestamp": "2024-08-21T17:25:00.000Z",
    "agent": {
        "ephemeral_id": "a99582ac-a784-4df9-982c-31c4bb4e8fa4",
        "id": "37f6e0d6-121a-4c0a-a13e-7ebed23f540d",
        "name": "elastic-agent-28315",
        "type": "filebeat",
        "version": "8.13.0"
    },
    "data_stream": {
        "dataset": "zscaler_zpa.private_cloud_controller_metrics",
        "namespace": "77185",
        "type": "metrics"
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "37f6e0d6-121a-4c0a-a13e-7ebed23f540d",
        "snapshot": false,
        "version": "8.13.0"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "host"
        ],
        "dataset": "zscaler_zpa.private_cloud_controller_metrics",
        "ingested": "2026-12-03T16:46:00Z",
        "kind": "metric",
        "original": "{\"version\":\"v1\",\"sourcetype\":\"zscaler_zpa.private_cloud_controller_metrics\",\"log_timestamp\":\"Wed Aug 21 17:25:00 2024\",\"private_cloud_controller\":\"Example PCC-1\",\"cpu_utilization\":\"1\",\"system_memory_utilization\":\"3\",\"process_memory_utilization\":\"1\",\"used_tcp_ports_ipv4\":\"34\",\"used_udp_ports_ipv4\":\"4\",\"used_tcp_ports_ipv6\":\"5\",\"used_udp_ports_ipv6\":\"5\",\"available_ports\":\"28232\",\"system_maximum_file_descriptors\":\"6492083\",\"system_used_file_descriptors\":\"3008\",\"process_maximum_file_descriptors\":\"102400\",\"process_used_file_descriptors\":\"374\",\"available_disk_bytes\":\"200186118144\"}",
        "type": [
            "info"
        ]
    },
    "input": {
        "type": "tcp"
    },
    "log": {
        "source": {
            "address": "172.16.15.3:40866"
        }
    },
    "observer": {
        "name": "Example PCC-1",
        "product": "Private Cloud Controller",
        "vendor": "Zscaler"
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "zscaler_zpa-private_cloud_controller_metrics"
    ],
    "zscaler_zpa": {
        "private_cloud_controller_metrics": {
            "available_disk_bytes": 200186118144,
            "available_ports": 28232,
            "cpu_utilization": 1,
            "process_maximum_file_descriptors": 102400,
            "process_memory_utilization": 1,
            "process_used_file_descriptors": 374,
            "system_maximum_file_descriptors": 6492083,
            "system_memory_utilization": 3,
            "system_used_file_descriptors": 3008,
            "used_tcp_ports_ipv4": 34,
            "used_tcp_ports_ipv6": 5,
            "used_udp_ports_ipv4": 4,
            "used_udp_ports_ipv6": 5
        }
    }
}
```

### KRB Inspection Logs

**Exported fields**

| Field | Description | Type | Unit |
|---|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |  |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |  |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |  |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |  |
| input.type | Type of filebeat input. | keyword |  |
| log.source.address | Source address from which the log event was read / sent from. | keyword |  |
| zscaler_zpa.krb_inspection.actions | The inspection control actions. | keyword |  |
| zscaler_zpa.krb_inspection.application | The application. | keyword |  |
| zscaler_zpa.krb_inspection.application_group | The application group. | keyword |  |
| zscaler_zpa.krb_inspection.assistant_id | The App Connector ID. | keyword |  |
| zscaler_zpa.krb_inspection.client_realm | The Kerberos client realm. | keyword |  |
| zscaler_zpa.krb_inspection.connection_id | The application connection ID. | keyword |  |
| zscaler_zpa.krb_inspection.double_encryption | The double encryption status. | boolean |  |
| zscaler_zpa.krb_inspection.encryption | The Kerberos encryption type. | keyword |  |
| zscaler_zpa.krb_inspection.error_code | The Kerberos error code. | keyword |  |
| zscaler_zpa.krb_inspection.inspection_control_types | The inspection control types. | keyword |  |
| zscaler_zpa.krb_inspection.inspection_controls_hit_count | The number of AppProtection control hits. | long |  |
| zscaler_zpa.krb_inspection.inspection_policy | The AppProtection policy. | keyword |  |
| zscaler_zpa.krb_inspection.inspection_profile | The AppProtection profile. | keyword |  |
| zscaler_zpa.krb_inspection.inspection_protocol_config | The protocol inspection configuration. | keyword |  |
| zscaler_zpa.krb_inspection.paranoia_level | The OWASP predefined paranoia level. | long |  |
| zscaler_zpa.krb_inspection.processing_time | The total inspection processing time. | long |  |
| zscaler_zpa.krb_inspection.protocol_activity_type | The protocol activity type. | keyword |  |
| zscaler_zpa.krb_inspection.protocol_classification | The protocol classification. | keyword |  |
| zscaler_zpa.krb_inspection.protocol_inspection_error | The protocol inspection error. | keyword |  |
| zscaler_zpa.krb_inspection.protocol_version | The protocol version. | keyword |  |
| zscaler_zpa.krb_inspection.realm | The Kerberos realm. | keyword |  |
| zscaler_zpa.krb_inspection.request_processing_time | The request inspection processing time. | long |  |
| zscaler_zpa.krb_inspection.response_processing_time | The response inspection processing time. | long |  |
| zscaler_zpa.krb_inspection.service_principal | The Kerberos service principal name. | keyword |  |
| zscaler_zpa.krb_inspection.severities | The inspection control severities. | keyword |  |
| zscaler_zpa.krb_inspection.ticket_encryption | The Kerberos ticket encryption type. | keyword |  |
| zscaler_zpa.krb_inspection.total_bytes_processed | The total bytes processed. | long | byte |
| zscaler_zpa.krb_inspection.traffic_classification | The traffic classification. | keyword |  |
| zscaler_zpa.krb_inspection.user_principal | The Kerberos user principal name. | keyword |  |


An example event for `krb_inspection` looks as following:

```json
{
    "@timestamp": "2026-11-30T09:15:02.000Z",
    "agent": {
        "ephemeral_id": "2a4aba93-6c73-4548-befe-a58b291e8824",
        "id": "545171a7-99ce-4b10-ada9-167ba8060175",
        "name": "elastic-agent-72316",
        "type": "filebeat",
        "version": "8.13.0"
    },
    "data_stream": {
        "dataset": "zscaler_zpa.krb_inspection",
        "namespace": "73506",
        "type": "logs"
    },
    "destination": {
        "bytes": 1709,
        "domain": "dc1.example.com",
        "port": 88
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "545171a7-99ce-4b10-ada9-167ba8060175",
        "snapshot": false,
        "version": "8.13.0"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "network",
            "authentication"
        ],
        "dataset": "zscaler_zpa.krb_inspection",
        "ingested": "2026-12-03T16:55:00Z",
        "kind": "event",
        "original": "{\"version\":\"v1\",\"sourcetype\":\"zscaler_zpa.krb_inspection\",\"log_timestamp\":\"Mon Nov 30 09:15:02 2026\",\"customer\":\"Example Corp\",\"connection_id\":\"q7Rk2LmXw9TfB4vNe1Hs,Zp3YdG8uKc+Wj0aQxE5n\",\"user_id\":\"jdoe@example.com\",\"assistant_id\":\"72058340004151810\",\"domain\":\"dc1.example.com\",\"server_port\":88,\"transport\":\"TCP\",\"inspection_protocol_config\":\"KERBEROS\",\"traffic_classification\":\"Classified\",\"protocol_classification\":\"KRB\",\"protocol_inspection_error\":\"\",\"protocol_version\":\"5\",\"protocol_activity_type\":\"AS_REQ\",\"realm\":\"EXAMPLE.COM\",\"client_realm\":\"EXAMPLE.COM\",\"user_principal\":\"jdoe\",\"service_principal\":\"krbtgt/EXAMPLE.COM\",\"encryption\":\"aes256-cts-hmac-sha1-96\",\"ticket_encryption\":\"aes256-cts-hmac-sha1-96\",\"error_code\":\"0\",\"application\":216197915188658190,\"application_group\":\"216197915188658180\",\"inspection_policy\":216197915188658200,\"inspection_profile\":216197915188658210,\"paranoia_level\":\"1\",\"inspection_controls_hit_count\":0,\"processing_time\":120,\"request_processing_time\":70,\"response_processing_time\":50,\"total_bytes_processed\":3418,\"request_bytes\":1709,\"response_bytes\":1709,\"double_encryption\":0,\"inspection_controls\":[],\"inspection_control_types\":[],\"inspection_control_categories\":[],\"actions\":[],\"severities\":[],\"descriptions\":[]}",
        "type": [
            "protocol",
            "info"
        ]
    },
    "input": {
        "type": "tcp"
    },
    "log": {
        "source": {
            "address": "172.16.6.3:52572"
        }
    },
    "network": {
        "protocol": "kerberos",
        "transport": "tcp"
    },
    "organization": {
        "name": "Example Corp"
    },
    "related": {
        "hosts": [
            "dc1.example.com"
        ],
        "user": [
            "jdoe",
            "jdoe@example.com"
        ]
    },
    "source": {
        "bytes": 1709
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "zscaler_zpa-krb_inspection"
    ],
    "user": {
        "domain": "example.com",
        "email": "jdoe@example.com",
        "name": "jdoe"
    },
    "zscaler_zpa": {
        "krb_inspection": {
            "application": "216197915188658190",
            "application_group": "216197915188658180",
            "assistant_id": "72058340004151810",
            "client_realm": "EXAMPLE.COM",
            "connection_id": "q7Rk2LmXw9TfB4vNe1Hs,Zp3YdG8uKc+Wj0aQxE5n",
            "double_encryption": false,
            "encryption": "aes256-cts-hmac-sha1-96",
            "error_code": "0",
            "inspection_controls_hit_count": 0,
            "inspection_policy": "216197915188658200",
            "inspection_profile": "216197915188658210",
            "inspection_protocol_config": "KERBEROS",
            "paranoia_level": 1,
            "processing_time": 120,
            "protocol_activity_type": "AS_REQ",
            "protocol_classification": "KRB",
            "protocol_version": "5",
            "realm": "EXAMPLE.COM",
            "request_processing_time": 70,
            "response_processing_time": 50,
            "service_principal": "krbtgt/EXAMPLE.COM",
            "ticket_encryption": "aes256-cts-hmac-sha1-96",
            "total_bytes_processed": 3418,
            "traffic_classification": "Classified",
            "user_principal": "jdoe"
        }
    }
}
```

### LDAP Inspection Logs

**Exported fields**

| Field | Description | Type | Unit |
|---|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |  |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |  |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |  |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |  |
| input.type | Type of filebeat input. | keyword |  |
| log.source.address | Source address from which the log event was read / sent from. | keyword |  |
| zscaler_zpa.ldap_inspection.acl_query_requests | The number of LDAP ACL query requests. | long |  |
| zscaler_zpa.ldap_inspection.actions | The inspection control actions. | keyword |  |
| zscaler_zpa.ldap_inspection.application | The application. | keyword |  |
| zscaler_zpa.ldap_inspection.application_group | The application group. | keyword |  |
| zscaler_zpa.ldap_inspection.assistant_id | The App Connector ID. | keyword |  |
| zscaler_zpa.ldap_inspection.base_object_queries | The number of LDAP base object queries. | long |  |
| zscaler_zpa.ldap_inspection.bind_requests | The number of LDAP bind requests. | long |  |
| zscaler_zpa.ldap_inspection.connection_id | The application connection ID. | keyword |  |
| zscaler_zpa.ldap_inspection.double_encryption | The double encryption status. | boolean |  |
| zscaler_zpa.ldap_inspection.general_requests | The number of general LDAP requests. | long |  |
| zscaler_zpa.ldap_inspection.group_query_requests | The number of LDAP group query requests. | long |  |
| zscaler_zpa.ldap_inspection.inspection_control_types | The inspection control types. | keyword |  |
| zscaler_zpa.ldap_inspection.inspection_controls_hit_count | The number of AppProtection control hits. | long |  |
| zscaler_zpa.ldap_inspection.inspection_policy | The AppProtection policy. | keyword |  |
| zscaler_zpa.ldap_inspection.inspection_profile | The AppProtection profile. | keyword |  |
| zscaler_zpa.ldap_inspection.inspection_protocol_config | The protocol inspection configuration. | keyword |  |
| zscaler_zpa.ldap_inspection.modify_requests | The number of LDAP modify requests. | long |  |
| zscaler_zpa.ldap_inspection.null_bind_requests | The number of LDAP null bind requests. | long |  |
| zscaler_zpa.ldap_inspection.object_property_requests | The number of LDAP object property requests. | long |  |
| zscaler_zpa.ldap_inspection.paranoia_level | The OWASP predefined paranoia level. | long |  |
| zscaler_zpa.ldap_inspection.processing_time | The total inspection processing time. | long |  |
| zscaler_zpa.ldap_inspection.protocol_activity_type | The protocol activity type. | keyword |  |
| zscaler_zpa.ldap_inspection.protocol_classification | The protocol classification. | keyword |  |
| zscaler_zpa.ldap_inspection.protocol_inspection_error | The protocol inspection error. | keyword |  |
| zscaler_zpa.ldap_inspection.protocol_version | The protocol version. | keyword |  |
| zscaler_zpa.ldap_inspection.request_processing_time | The request inspection processing time. | long |  |
| zscaler_zpa.ldap_inspection.response_processing_time | The response inspection processing time. | long |  |
| zscaler_zpa.ldap_inspection.search_requests | The number of LDAP search requests. | long |  |
| zscaler_zpa.ldap_inspection.severities | The inspection control severities. | keyword |  |
| zscaler_zpa.ldap_inspection.single_level_queries | The number of LDAP single level queries. | long |  |
| zscaler_zpa.ldap_inspection.total_bytes_processed | The total bytes processed. | long | byte |
| zscaler_zpa.ldap_inspection.traffic_classification | The traffic classification. | keyword |  |
| zscaler_zpa.ldap_inspection.whole_sub_tree_queries | The number of LDAP whole subtree queries. | long |  |


An example event for `ldap_inspection` looks as following:

```json
{
    "@timestamp": "2026-11-30T09:15:02.000Z",
    "agent": {
        "ephemeral_id": "b6df27bf-f5f2-494f-a59a-3a8a9d858a4d",
        "id": "0cf1673c-75bd-4d71-bbe3-e571ae1492f5",
        "name": "elastic-agent-74210",
        "type": "filebeat",
        "version": "8.13.0"
    },
    "data_stream": {
        "dataset": "zscaler_zpa.ldap_inspection",
        "namespace": "11717",
        "type": "logs"
    },
    "destination": {
        "bytes": 1709,
        "domain": "dc1.example.com",
        "port": 389
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "0cf1673c-75bd-4d71-bbe3-e571ae1492f5",
        "snapshot": false,
        "version": "8.13.0"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "network"
        ],
        "dataset": "zscaler_zpa.ldap_inspection",
        "ingested": "2026-12-03T16:56:00Z",
        "kind": "event",
        "original": "{\"version\":\"v1\",\"sourcetype\":\"zscaler_zpa.ldap_inspection\",\"log_timestamp\":\"Mon Nov 30 09:15:02 2026\",\"customer\":\"Example Corp\",\"connection_id\":\"q7Rk2LmXw9TfB4vNe1Hs,Zp3YdG8uKc+Wj0aQxE5n\",\"user_id\":\"jdoe@example.com\",\"assistant_id\":\"72058340004151810\",\"domain\":\"dc1.example.com\",\"server_port\":389,\"transport\":\"TCP\",\"inspection_protocol_config\":\"LDAP\",\"traffic_classification\":\"Classified\",\"protocol_classification\":\"LDAP\",\"protocol_inspection_error\":\"\",\"protocol_version\":\"3\",\"protocol_activity_type\":\"SEARCH\",\"null_bind_requests\":0,\"bind_requests\":1,\"general_requests\":13,\"modify_requests\":0,\"search_requests\":12,\"group_query_requests\":0,\"acl_query_requests\":0,\"object_property_requests\":0,\"base_object_queries\":2,\"single_level_queries\":4,\"whole_sub_tree_queries\":6,\"application\":216197915188658190,\"application_group\":\"216197915188658180\",\"inspection_policy\":216197915188658200,\"inspection_profile\":216197915188658210,\"paranoia_level\":\"1\",\"inspection_controls_hit_count\":0,\"processing_time\":120,\"request_processing_time\":70,\"response_processing_time\":50,\"total_bytes_processed\":3418,\"request_bytes\":1709,\"response_bytes\":1709,\"double_encryption\":0,\"inspection_controls\":[],\"inspection_control_types\":[],\"inspection_control_categories\":[],\"actions\":[],\"severities\":[],\"descriptions\":[]}",
        "type": [
            "protocol"
        ]
    },
    "input": {
        "type": "tcp"
    },
    "log": {
        "source": {
            "address": "172.16.6.3:52956"
        }
    },
    "network": {
        "protocol": "ldap",
        "transport": "tcp"
    },
    "organization": {
        "name": "Example Corp"
    },
    "related": {
        "hosts": [
            "dc1.example.com"
        ],
        "user": [
            "jdoe",
            "jdoe@example.com"
        ]
    },
    "source": {
        "bytes": 1709
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "zscaler_zpa-ldap_inspection"
    ],
    "user": {
        "domain": "example.com",
        "email": "jdoe@example.com",
        "name": "jdoe"
    },
    "zscaler_zpa": {
        "ldap_inspection": {
            "acl_query_requests": 0,
            "application": "216197915188658190",
            "application_group": "216197915188658180",
            "assistant_id": "72058340004151810",
            "base_object_queries": 2,
            "bind_requests": 1,
            "connection_id": "q7Rk2LmXw9TfB4vNe1Hs,Zp3YdG8uKc+Wj0aQxE5n",
            "double_encryption": false,
            "general_requests": 13,
            "group_query_requests": 0,
            "inspection_controls_hit_count": 0,
            "inspection_policy": "216197915188658200",
            "inspection_profile": "216197915188658210",
            "inspection_protocol_config": "LDAP",
            "modify_requests": 0,
            "null_bind_requests": 0,
            "object_property_requests": 0,
            "paranoia_level": 1,
            "processing_time": 120,
            "protocol_activity_type": "SEARCH",
            "protocol_classification": "LDAP",
            "protocol_version": "3",
            "request_processing_time": 70,
            "response_processing_time": 50,
            "search_requests": 12,
            "single_level_queries": 4,
            "total_bytes_processed": 3418,
            "traffic_classification": "Classified",
            "whole_sub_tree_queries": 6
        }
    }
}
```

### SMB Inspection Logs

**Exported fields**

| Field | Description | Type | Unit |
|---|---|---|---|
| @timestamp | Date/time when the event originated. This is the date/time extracted from the event, typically representing when the event was generated by the source. If the event source has no original timestamp, this value is typically populated by the first time the event was received by the pipeline. Required field for all events. | date |  |
| data_stream.dataset | The field can contain anything that makes sense to signify the source of the data. Examples include `nginx.access`, `prometheus`, `endpoint` etc. For data streams that otherwise fit, but that do not have dataset set we use the value "generic" for the dataset value. `event.dataset` should have the same value as `data_stream.dataset`. Beyond the Elasticsearch data stream naming criteria noted above, the `dataset` value has additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |
| data_stream.namespace | A user defined namespace. Namespaces are useful to allow grouping of data. Many users already organize their indices this way, and the data stream naming scheme now provides this best practice as a default. Many users will populate this field with `default`. If no value is used, it falls back to `default`. Beyond the Elasticsearch index naming criteria noted above, `namespace` value has the additional restrictions:   \* Must not contain `-`   \* No longer than 100 characters | constant_keyword |  |
| data_stream.type | An overarching type for the data stream. Currently allowed values are "logs" and "metrics". We expect to also add "traces" and "synthetics" in the near future. | constant_keyword |  |
| event.dataset | Name of the dataset. If an event source publishes more than one type of log or events (e.g. access log, error log), the dataset is used to specify which one the event comes from. It's recommended but not required to start the dataset name with the module name, followed by a dot, then the dataset name. | constant_keyword |  |
| event.module | Name of the module this data is coming from. If your monitoring agent supports the concept of modules or plugins to process events of a given source (e.g. Apache logs), `event.module` should contain the name of this module. | constant_keyword |  |
| input.type | Type of filebeat input. | keyword |  |
| log.source.address | Source address from which the log event was read / sent from. | keyword |  |
| zscaler_zpa.smb_inspection.actions | The inspection control actions. | keyword |  |
| zscaler_zpa.smb_inspection.application | The application. | keyword |  |
| zscaler_zpa.smb_inspection.application_group | The application group. | keyword |  |
| zscaler_zpa.smb_inspection.assistant_id | The App Connector ID. | keyword |  |
| zscaler_zpa.smb_inspection.connection_id | The application connection ID. | keyword |  |
| zscaler_zpa.smb_inspection.double_encryption | The double encryption status. | boolean |  |
| zscaler_zpa.smb_inspection.enumeration | The number of SMB enumeration requests. | long |  |
| zscaler_zpa.smb_inspection.file_operation_requests | The number of SMB file operation requests. | long |  |
| zscaler_zpa.smb_inspection.general_message_requests | The number of general SMB message requests. | long |  |
| zscaler_zpa.smb_inspection.inspection_control_types | The inspection control types. | keyword |  |
| zscaler_zpa.smb_inspection.inspection_controls_hit_count | The number of AppProtection control hits. | long |  |
| zscaler_zpa.smb_inspection.inspection_policy | The AppProtection policy. | keyword |  |
| zscaler_zpa.smb_inspection.inspection_profile | The AppProtection profile. | keyword |  |
| zscaler_zpa.smb_inspection.inspection_protocol_config | The protocol inspection configuration. | keyword |  |
| zscaler_zpa.smb_inspection.paranoia_level | The OWASP predefined paranoia level. | long |  |
| zscaler_zpa.smb_inspection.processing_time | The total inspection processing time. | long |  |
| zscaler_zpa.smb_inspection.protocol_activity_type | The protocol activity type. | keyword |  |
| zscaler_zpa.smb_inspection.protocol_classification | The protocol classification. | keyword |  |
| zscaler_zpa.smb_inspection.protocol_inspection_error | The protocol inspection error. | keyword |  |
| zscaler_zpa.smb_inspection.protocol_version | The protocol version. | keyword |  |
| zscaler_zpa.smb_inspection.request_processing_time | The request inspection processing time. | long |  |
| zscaler_zpa.smb_inspection.response_processing_time | The response inspection processing time. | long |  |
| zscaler_zpa.smb_inspection.rpc | The number of SMB RPC requests. | long |  |
| zscaler_zpa.smb_inspection.session_control_requests | The number of SMB session control requests. | long |  |
| zscaler_zpa.smb_inspection.session_enumeration | The number of SMB session enumeration requests. | long |  |
| zscaler_zpa.smb_inspection.severities | The inspection control severities. | keyword |  |
| zscaler_zpa.smb_inspection.total_bytes_processed | The total bytes processed. | long | byte |
| zscaler_zpa.smb_inspection.traffic_classification | The traffic classification. | keyword |  |
| zscaler_zpa.smb_inspection.user_list_enum | The number of SMB user list enumeration requests. | long |  |


An example event for `smb_inspection` looks as following:

```json
{
    "@timestamp": "2026-11-30T09:15:02.000Z",
    "agent": {
        "ephemeral_id": "808a2238-3443-4002-9ee1-11df2667eff1",
        "id": "b4b39584-9895-44ff-9f11-e067abf6ff7e",
        "name": "elastic-agent-94428",
        "type": "filebeat",
        "version": "8.13.0"
    },
    "data_stream": {
        "dataset": "zscaler_zpa.smb_inspection",
        "namespace": "68700",
        "type": "logs"
    },
    "destination": {
        "bytes": 1709,
        "domain": "dc1.example.com",
        "port": 445
    },
    "ecs": {
        "version": "8.11.0"
    },
    "elastic_agent": {
        "id": "b4b39584-9895-44ff-9f11-e067abf6ff7e",
        "snapshot": false,
        "version": "8.13.0"
    },
    "event": {
        "agent_id_status": "verified",
        "category": [
            "network"
        ],
        "dataset": "zscaler_zpa.smb_inspection",
        "ingested": "2026-12-03T16:56:52Z",
        "kind": "event",
        "original": "{\"version\":\"v1\",\"sourcetype\":\"zscaler_zpa.smb_inspection\",\"log_timestamp\":\"Mon Nov 30 09:15:02 2026\",\"customer\":\"Example Corp\",\"connection_id\":\"q7Rk2LmXw9TfB4vNe1Hs,Zp3YdG8uKc+Wj0aQxE5n\",\"user_id\":\"jdoe@example.com\",\"assistant_id\":\"72058340004151810\",\"domain\":\"dc1.example.com\",\"server_port\":445,\"transport\":\"TCP\",\"inspection_protocol_config\":\"SMB\",\"traffic_classification\":\"Classified\",\"protocol_classification\":\"SMB\",\"protocol_inspection_error\":\"\",\"protocol_version\":\"3.1.1\",\"protocol_activity_type\":\"FILE_OPERATION\",\"session_control_requests\":3,\"file_operation_requests\":27,\"general_message_requests\":4,\"rpc\":2,\"enumeration\":0,\"session_enumeration\":0,\"user_list_enum\":0,\"application\":216197915188658190,\"application_group\":\"216197915188658180\",\"inspection_policy\":216197915188658200,\"inspection_profile\":216197915188658210,\"paranoia_level\":\"1\",\"inspection_controls_hit_count\":0,\"processing_time\":120,\"request_processing_time\":70,\"response_processing_time\":50,\"total_bytes_processed\":3418,\"request_bytes\":1709,\"response_bytes\":1709,\"double_encryption\":0,\"inspection_controls\":[],\"inspection_control_types\":[],\"inspection_control_categories\":[],\"actions\":[],\"severities\":[],\"descriptions\":[]}",
        "type": [
            "protocol"
        ]
    },
    "input": {
        "type": "tcp"
    },
    "log": {
        "source": {
            "address": "172.16.6.3:59246"
        }
    },
    "network": {
        "protocol": "smb",
        "transport": "tcp"
    },
    "organization": {
        "name": "Example Corp"
    },
    "related": {
        "hosts": [
            "dc1.example.com"
        ],
        "user": [
            "jdoe",
            "jdoe@example.com"
        ]
    },
    "source": {
        "bytes": 1709
    },
    "tags": [
        "preserve_original_event",
        "forwarded",
        "zscaler_zpa-smb_inspection"
    ],
    "user": {
        "domain": "example.com",
        "email": "jdoe@example.com",
        "name": "jdoe"
    },
    "zscaler_zpa": {
        "smb_inspection": {
            "application": "216197915188658190",
            "application_group": "216197915188658180",
            "assistant_id": "72058340004151810",
            "connection_id": "q7Rk2LmXw9TfB4vNe1Hs,Zp3YdG8uKc+Wj0aQxE5n",
            "double_encryption": false,
            "enumeration": 0,
            "file_operation_requests": 27,
            "general_message_requests": 4,
            "inspection_controls_hit_count": 0,
            "inspection_policy": "216197915188658200",
            "inspection_profile": "216197915188658210",
            "inspection_protocol_config": "SMB",
            "paranoia_level": 1,
            "processing_time": 120,
            "protocol_activity_type": "FILE_OPERATION",
            "protocol_classification": "SMB",
            "protocol_version": "3.1.1",
            "request_processing_time": 70,
            "response_processing_time": 50,
            "rpc": 2,
            "session_control_requests": 3,
            "session_enumeration": 0,
            "total_bytes_processed": 3418,
            "traffic_classification": "Classified",
            "user_list_enum": 0
        }
    }
}
```
