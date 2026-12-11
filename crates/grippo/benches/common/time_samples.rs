// Project:   grippo
// File:      crates/grippo/benches/common/time_samples.rs
// Purpose:   Real timestamps for each row of the time bench
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Distinct stamps, 24 a row and 20 for `HTTP_DATE`, taken round-robin across each row's offset
//! and fraction shapes so no source sets a row. Each comment names where a stamp came from: a
//! directory of `tests/corpus`, or `elastic/<package>` for a sample document of an Elastic Agent
//! integration's pipeline tests. A stamp marked `derived` is a real one with its zone swapped.
//! Years run 2000 to 2035, and hour 24 and `-00:00` are left out.

/// RFC 3339 with a numeric offset, 7 offsets, fractions of 0, 3, 6, 7 and 9 digits.
pub const ISO_OFFSET: &[&str] = &[
    "2026-12-02T02:36:46.393773+00:00",    // tests/corpus/own-syslog
    "2022-07-18T05:46:50-05:00",           // tests/corpus/azure-sentinel
    "2025-12-31T17:40:00.000000410+01:00", // tests/corpus/crowdsec-hub
    "2026-10-15T17:14:30-07:00",           // tests/corpus/crowdsec-hub
    "2026-12-02T02:37:32+00:00",           // tests/corpus/own-nginx
    "2024-01-15T14:32:00.000+00:00",       // tests/corpus/logtriage
    "2023-08-17T16:55:55.709713+02:00",    // tests/corpus/crowdsec-hub
    "2026-01-24T01:35:00.000000000+00:00", // tests/corpus/crowdsec-hub
    "2024-02-07T09:34:16.8294691+02:00",   // tests/corpus/crowdsec-hub
    "2023-09-02T12:41:05+02:00",           // elastic/miniflux
    "2023-03-14T06:11:26.182430512+02:00", // tests/corpus/crowdsec-hub
    "2023-05-24T02:48:33+09:30",           // elastic/cloudflare_logpush
    "2024-12-31T06:56:17.784598+01:00",    // tests/corpus/crowdsec-hub
    "2023-08-17T14:54:12.949180-07:00",    // elastic/proofpoint_on_demand
    "2026-09-17T22:00:00.123456789-05:00", // tests/corpus/otel-container
    "2024-04-13T07:59:37.505201169-10:00", // tests/corpus/otel-container
    "2001-02-06T15:16:17+01:00",           // tests/corpus/toml-test
    "2003-09-25T10:49:41+03:00",           // tests/corpus/dateutil-tests
    "2022-06-09T14:44:11-06:00",           // elastic/pfsense
    "2022-10-20T11:38:56-08:00",           // elastic/box_events
    "2021-01-02T03:04:05.5+00:00",         // tests/corpus/fluent-bit-cri
    "2022-05-06T12:31:03.503+08:00",       // tests/corpus/azure-sentinel
    "2021-11-23T01:03:05.498-08:00",       // elastic/panw
    "2022-11-04T09:57:19.786056-05:00",    // elastic/entityanalytics_entra_id
];

/// RFC 3339 ending in `Z`, fractions of 0 to 9 digits.
pub const ISO_Z: &[&str] = &[
    "2025-12-31T16:40:00.250Z",       // tests/corpus/crowdsec-hub
    "2026-06-07T03:00:19Z",           // tests/corpus/logtriage
    "2026-10-04T08:15:03.520000Z",    // tests/corpus/crowdsec-hub
    "2021-08-24T09:52:13.3302288Z",   // tests/corpus/crowdsec-hub
    "2024-01-15T14:30:03.000000000Z", // tests/corpus/logtriage
    "2021-05-25T22:04:07.22Z",        // elastic/azure
    "2023-08-24T08:54:21.44203Z",     // elastic/wiz
    "2023-11-01T10:22:23.10607613Z",  // elastic/ti_crowdstrike
    "2023-11-15T05:00:09.6Z",         // elastic/ti_eset
    "2022-10-05T18:21:48.248Z",       // elastic/forgerock
    "2026-06-07T02:10:19Z",           // tests/corpus/logtriage
    "2024-03-15T03:10:15.000000Z",    // tests/corpus/logtriage
    "2026-10-04T08:23:00.1000000Z",   // tests/corpus/crowdsec-hub
    "2025-05-01T01:16:31.591777597Z", // elastic/keycloak
    "2024-01-25T05:23:31.77Z",        // elastic/airlock_digital
    "2025-04-09T22:09:49.89364Z",     // elastic/swimlane
    "2021-08-24T09:52:13.20764059Z",  // tests/corpus/crowdsec-hub
    "2022-10-05T20:55:59.966Z",       // elastic/forgerock
    "2026-06-07T03:00:04Z",           // tests/corpus/logtriage
    "2024-01-15T14:32:15.789402Z",    // tests/corpus/logtriage
    "2026-10-04T08:22:03.4000000Z",   // tests/corpus/crowdsec-hub
    "2024-08-02T07:40:25.135939305Z", // elastic/sublime_security
    "2024-12-06T17:59:40.36Z",        // elastic/beyondinsight_password_safe
    "2022-02-13T10:42:17.813Z",       // tests/corpus/crowdsec-hub
];

/// `yyyy-MM-dd HH:mm:ss`, no zone. None falls in a Sydney or New York gap or fold.
pub const YMD_HMS: &[&str] = &[
    "2022-08-05 11:40:15", // elastic/ti_abusech
    "2021-01-14 06:14:05", // elastic/ti_abusech
    "2020-04-15 12:02:55", // elastic/postgresql
    "2024-03-21 07:09:03", // elastic/zoom
    "2025-12-12 08:13:15", // elastic/ti_flashpoint
    "2019-09-06 15:18:56", // elastic/symantec_endpoint
    "2017-03-16 12:56:01", // elastic/sophos
    "2018-11-19 22:17:57", // elastic/f5_bigip
    "2023-05-23 06:56:39", // elastic/digital_guardian
    "2000-01-01 00:00:01", // elastic/watchguard_firebox
    "2010-06-11 00:00:00", // elastic/ti_maltiverse
    "2014-03-12 10:02:56", // elastic/lastpass
    "2015-07-17 09:51:51", // elastic/lastpass
    "2026-06-03 14:19:27", // elastic/vsphere
    "2033-01-01 01:00:00", // elastic/ti_google_threat_intelligence
    "2022-02-10 11:51:33", // elastic/carbon_black_cloud
    "2021-10-05 13:57:05", // elastic/ti_abusech
    "2020-09-11 14:35:53", // elastic/ti_threatq
    "2024-08-05 11:24:00", // elastic/netskope
    "2025-10-06 12:00:00", // elastic/m365_defender, elastic/microsoft_defender_endpoint
    "2019-10-16 17:24:15", // elastic/mysql
    "2017-08-31 06:30:04", // elastic/gigamon
    "2018-01-01 08:09:10", // elastic/iis
    "2023-02-23 03:00:01", // elastic/fortinet_fortimanager
];

/// BSD syslog `MMM dd HH:mm:ss`, no year, the day space padded or zero padded.
pub const SYSLOG: &[&str] = &[
    "Dec  2 02:35:12", // tests/corpus/own-syslog
    "Aug  3 10:50:27", // tests/corpus/azure-sentinel
    "Mar  7 04:05:55", // tests/corpus/jc
    "Jul 14 13:43:41", // tests/corpus/azure-sentinel
    "Jan 15 14:30:03", // tests/corpus/logtriage
    "May  1 20:22:03", // elastic/citrix_adc
    "Oct 12 15:44:44", // tests/corpus/crowdsec-hub
    "Jun 29 14:34:58", // tests/corpus/crowdsec-hub
    "Apr 29 15:54:18", // tests/corpus/crowdsec-hub
    "Sep 06 23:08:09", // elastic/cisco_aironet
    "Nov 13 10:59:46", // tests/corpus/crowdsec-hub
    "Feb 23 04:55:57", // tests/corpus/crowdsec-hub
    "Dec  2 02:36:40", // tests/corpus/own-syslog
    "Aug  3 10:50:36", // tests/corpus/azure-sentinel
    "Mar 15 02:15:10", // tests/corpus/logtriage
    "Jul 29 08:28:24", // tests/corpus/azure-sentinel
    "Jan 15 09:00:01", // tests/corpus/logtriage
    "May 16 12:11:41", // tests/corpus/crowdsec-hub
    "Oct 12 15:44:47", // tests/corpus/crowdsec-hub
    "Jun 23 09:55:38", // elastic/juniper_srx
    "Apr  6 10:13:31", // elastic/infoblox_nios
    "Sep 25 08:49:23", // elastic/cisco_nexus
    "Nov 14 16:18:47", // elastic/cisco_ftd
    "Feb 12 14:10:21", // tests/corpus/crowdsec-hub
];

/// Common log format `dd/MMM/yyyy:HH:mm:ss Z`, 8 offsets.
pub const CLF: &[&str] = &[
    "07/Jun/2026:09:10:30 +0000", // tests/corpus/logtriage
    "29/Sep/2021:17:29:58 +0200", // tests/corpus/crowdsec-hub
    "01/Mar/2025:18:09:53 +1100", // tests/corpus/crowdsec-hub
    "12/Jul/2022:11:45:03 -0400", // tests/corpus/crowdsec-hub
    "28/Nov/2023:09:45:00 +0100", // tests/corpus/crowdsec-hub
    "29/Jul/2023:10:26:06 -0700", // tests/corpus/crowdsec-hub
    "26/Mar/2022:23:40:05 +0530", // elastic/oracle_weblogic
    "15/Apr/2025:15:04:50 +0800", // elastic/tencent_cloud
    "11/Oct/2021:06:40:52 +0000", // tests/corpus/crowdsec-hub
    "29/Sep/2021:17:30:12 +0200", // tests/corpus/crowdsec-hub
    "17/Oct/2023:05:57:56 +1100", // tests/corpus/crowdsec-hub
    "18/Jul/2025:12:09:08 -0400", // tests/corpus/crowdsec-hub
    "08/Dec/2021:17:23:24 +0100", // tests/corpus/crowdsec-hub
    "06/Jan/2008:15:04:05 -0700", // tests/corpus/dateparse-examples
    "02/Mar/2023:18:58:17 +0530", // elastic/apache_tomcat
    "07/Jun/2026:03:22:18 +0000", // tests/corpus/logtriage
    "21/Aug/2024:17:16:29 +0200", // tests/corpus/crowdsec-hub
    "01/Mar/2025:18:09:52 +1100", // tests/corpus/crowdsec-hub
    "12/Jul/2022:11:45:01 -0400", // tests/corpus/crowdsec-hub
    "06/Nov/2023:09:07:38 +0100", // tests/corpus/crowdsec-hub
    "29/Jul/2023:10:26:07 -0700", // tests/corpus/crowdsec-hub
    "07/Jun/2026:09:25:10 +0000", // tests/corpus/logtriage
    "10/Oct/2023:10:22:51 +0200", // tests/corpus/crowdsec-hub
    "17/Oct/2023:05:57:50 +1100", // tests/corpus/crowdsec-hub
];

/// RFC 2822 as an HTTP header writes it, ending in `GMT`.
pub const HTTP_DATE: &[&str] = &[
    "Sun, 11 Feb 2024 04:09:08 GMT", // tests/corpus/jc
    "Tue, 26 May 2026 00:01:49 GMT", // elastic/axonius
    "Thu, 17 Oct 2019 07:18:26 GMT", // tests/corpus/jc
    "Mon, 14 Apr 2025 13:38:49 GMT", // elastic/axonius
    "Sun, 04 Feb 2024 04:09:08 GMT", // tests/corpus/jc
    "Wed, 06 Mar 2019 20:35:19 GMT", // elastic/f5_bigip
    "Fri, 08 Dec 2023 00:28:15 GMT", // tests/corpus/crowdsec-hub
    "Sun, 07 Dec 2025 12:02:42 GMT", // elastic/axonius
    "Tue, 05 Mar 2024 22:48:38 GMT", // tests/corpus/jc
    "Thu, 04 Dec 2025 12:02:21 GMT", // elastic/axonius
    "Sun, 23 Feb 2025 00:25:17 GMT", // elastic/axonius
    "Sat, 08 Mar 2025 18:53:09 GMT", // elastic/axonius
    "Wed, 12 Nov 2025 00:02:19 GMT", // elastic/axonius
    "Sun, 04 Feb 2024 02:25:07 GMT", // tests/corpus/jc
    "Tue, 05 Mar 2024 04:09:18 GMT", // tests/corpus/jc
    "Thu, 13 Nov 2025 00:02:30 GMT", // elastic/axonius
    "Sun, 11 Feb 2024 02:25:07 GMT", // tests/corpus/jc
    "Tue, 27 Nov 2012 17:14:57 GMT", // elastic/watchguard_firebox
    "Sun, 04 Feb 2024 22:48:38 GMT", // tests/corpus/jc
    "Tue, 18 Feb 2025 00:29:19 GMT", // elastic/armis
];

/// Epoch seconds, 10 digits.
pub const EPOCH_S: &[&str] = &[
    "1643512589", // elastic/netskope
    "1762365006", // elastic/akamai
    "1514472008", // elastic/osquery
    "1212121212", // elastic/f5_bigip
    "1493276475", // elastic/bitdefender
    "1311240945", // elastic/ti_abusech
    "1909377054", // elastic/crowdstrike
    "1621588162", // elastic/ti_misp
    "1700352376", // elastic/netskope
    "1542110379", // elastic/azure_network_watcher_nsg
    "1234556843", // elastic/prisma_access
    "1496141561", // elastic/redis
    "1610620426", // elastic/cisco_secure_endpoint
    "1712138331", // elastic/zscaler_zia
    "1591963200", // elastic/tenable_sc
    "1234567890", // elastic/cisco_umbrella, elastic/citrix_adc, elastic/crowdstrike, elastic/symantec_endpoint
    "1475825466", // elastic/cisco_secure_email_gateway
    "1626781291", // elastic/cisco_duo
    "1740790815", // elastic/ti_google_threat_intelligence
    "1521214343", // elastic/slack
    "1606230141", // elastic/barracuda_cloudgen_firewall
    "1722875060", // elastic/netskope
    "1554039772", // elastic/fortinet_fortigate
    "1668504512", // elastic/tenable_sc
];

/// Epoch milliseconds, 13 digits.
pub const EPOCH_MS: &[&str] = &[
    "1742300286262", // elastic/nozomi_networks
    "1680759530000", // elastic/crowdstrike
    "1576280412771", // elastic/aws
    "1084964178399", // elastic/google_workspace
    "1741611463961", // elastic/github
    "1694821955604", // elastic/cybereason
    "1562000584527", // elastic/zoom
    "1710232835122", // elastic/cybereason
    "1693819702240", // elastic/prisma_cloud
    "1563279691000", // elastic/f5_bigip
    "1725443872001", // elastic/jamf_pro
    "1694003441966", // elastic/prisma_cloud
    "1588792761983", // elastic/panw_cortex_xdr
    "1769543217654", // elastic/aws_bedrock_agentcore
    "1674533519751", // elastic/sophos_central
    "1526383397000", // elastic/barracuda_cloudgen_firewall
    "1741982102719", // elastic/nozomi_networks
    "1646029193591", // elastic/hadoop
    "1747398906110", // elastic/nozomi_networks
    "1699876543123", // elastic/trend_micro_vision_one
    "1746643849541", // elastic/nozomi_networks
    "1644509052477", // elastic/carbon_black_cloud
    "1741868841845", // elastic/nozomi_networks
    "1695889223479", // elastic/withsecure_elements
];

/// `%Y-%m-%dT%H:%M:%S.%3NZ`, a 3 digit fraction and `Z`.
pub const SPLUNK_N: &[&str] = &[
    "2022-10-05T18:21:48.248Z", // elastic/forgerock
    "2024-03-15T02:10:14.900Z", // tests/corpus/logtriage
    "2025-12-31T16:40:00.250Z", // tests/corpus/crowdsec-hub
    "2023-02-02T11:22:00.200Z", // elastic/trendmicro
    "2026-01-24T01:35:00.000Z", // tests/corpus/crowdsec-hub
    "2021-11-17T04:29:38.000Z", // elastic/zscaler_zpa
    "2020-02-14T22:18:51.843Z", // elastic/okta
    "2019-06-27T05:05:23.348Z", // elastic/zscaler_zpa
    "2016-06-24T19:17:44.000Z", // elastic/proofpoint_tap
    "2017-12-13T08:16:02.130Z", // elastic/aws
    "2018-07-03T10:47:00.000Z", // elastic/endace
    "2003-10-11T22:14:15.003Z", // tests/corpus/jc
    "2006-06-09T14:32:38.775Z", // tests/corpus/cloudevents-audit
    "2012-05-18T11:41:48.452Z", // elastic/ping_federate
    "2013-12-14T16:06:59.134Z", // elastic/juniper_srx
    "2014-09-12T12:21:42.535Z", // elastic/cef
    "2022-10-05T20:55:59.966Z", // elastic/forgerock
    "2024-03-15T02:10:01.600Z", // tests/corpus/logtriage
    "2025-12-31T16:40:00.310Z", // tests/corpus/crowdsec-hub
    "2023-10-15T02:20:04.000Z", // elastic/ti_eset
    "2026-03-31T19:36:14.805Z", // elastic/elasticsearch
    "2021-11-27T17:38:58.087Z", // elastic/atlassian_bitbucket
    "2020-05-18T09:07:51.799Z", // tests/corpus/cloudevents-audit
    "2019-11-16T22:03:55.000Z", // elastic/ti_recordedfuture
];

/// `yyyy-MM-dd HH:mm:ss z`. The first 12 are real. The corpus has no `AEST` and one `CEST`, so the other 12 are a
/// real `YMD_HMS` stamp with `AEST`, `CEST` or `GMT` in place of its zone.
pub const JAVA_Z: &[&str] = &[
    "2021-10-05 13:57:05 UTC",  // elastic/ti_abusech
    "2019-03-14 16:37:19 UTC",  // elastic/sonicwall_firewall
    "2022-08-05 11:40:15 UTC",  // elastic/ti_abusech
    "2009-02-13 23:31:30 UTC",  // tests/corpus/cel-conformance
    "2014-12-16 06:20:00 UTC",  // tests/corpus/dateparse-examples
    "2014-12-16 06:20:00 GMT",  // tests/corpus/dateparse-examples
    "2024-01-15 14:30:09 UTC",  // tests/corpus/logtriage
    "2024-01-15 14:32:00 UTC",  // tests/corpus/logtriage
    "2024-01-15 14:30:03 UTC",  // tests/corpus/logtriage
    "2024-01-15 09:01:55 UTC",  // tests/corpus/logtriage
    "2024-01-15 09:00:00 UTC",  // tests/corpus/logtriage
    "2020-04-15 12:02:52 CEST", // elastic/postgresql
    "2022-08-05 11:40:15 AEST", // derived from elastic/ti_abusech
    "2021-01-14 06:14:05 CEST", // derived from elastic/ti_abusech
    "2020-04-15 12:02:55 GMT",  // derived from elastic/postgresql
    "2024-03-21 07:09:03 AEST", // derived from elastic/zoom
    "2025-12-12 08:13:15 CEST", // derived from elastic/ti_flashpoint
    "2019-09-06 15:18:56 GMT",  // derived from elastic/symantec_endpoint
    "2017-03-16 12:56:01 AEST", // derived from elastic/sophos
    "2018-11-19 22:17:57 CEST", // derived from elastic/f5_bigip
    "2023-05-23 06:56:39 GMT",  // derived from elastic/digital_guardian
    "2000-01-01 00:00:01 AEST", // derived from elastic/watchguard_firebox
    "2010-06-11 00:00:00 CEST", // derived from elastic/ti_maltiverse
    "2014-03-12 10:02:56 GMT",  // derived from elastic/lastpass
];
