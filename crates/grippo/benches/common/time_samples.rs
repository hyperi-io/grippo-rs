// Project:   grippo
// File:      crates/grippo/benches/common/time_samples.rs
// Purpose:   Real timestamps for each row of the time bench
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Distinct stamps, up to 24 a row, spread over the sources so that no one of them sets a row
//! where the corpus has the choice. Each comment names the directory of the corpus a stamp came
//! from. A stamp marked `derived` is a real one with its zone swapped. Years run 2000 to 2035, and
//! hour 24 and `-00:00` are left out.

/// RFC 3339 with a numeric offset, 9 offsets, fractions of 0, 3, 6, 7 and 9 digits.
pub const ISO_OFFSET: &[&str] = &[
    "2026-12-02T02:36:46.393773+00:00",    //own-syslog
    "2022-07-18T05:46:50-05:00",           //azure-sentinel
    "2025-12-31T17:40:00.000000410+01:00", //crowdsec-hub
    "2026-10-15T17:14:30-07:00",           //crowdsec-hub
    "2026-12-02T02:37:32+00:00",           //own-nginx
    "2024-01-15T10:30:00.000+00:00",       //otel-container
    "2023-08-17T16:55:55.709713+02:00",    //crowdsec-hub
    "2026-01-24T01:35:00.000000000+00:00", //crowdsec-hub
    "2024-02-07T09:34:16.8294691+02:00",   //crowdsec-hub
    "2009-08-12T22:15:09-07:00",           //dateparse-examples
    "2023-03-14T06:11:26.182430512+02:00", //crowdsec-hub
    "2020-05-19T18:06:10+00:00",           //aws-cli-examples
    "2024-12-31T06:56:17.784598+01:00",    //crowdsec-hub
    "2003-08-24T05:14:15.000003-07:00",    //jc
    "2026-09-17T22:00:00.123456789-05:00", //otel-container
    "2024-04-13T07:59:37.505201169-10:00", //otel-container
    "2001-02-06T15:16:17+01:00",           //toml-test
    "2003-09-25T10:49:41+03:00",           //dateutil-tests
    "2023-02-03T23:31:20+00:00",           //cel-conformance
    "2026-12-02T02:37:35+00:00",           //own-nginx
    "2021-01-02T03:04:05.5+00:00",         //fluent-bit-cri
    "2022-05-06T12:31:03.503+08:00",       //azure-sentinel
    "2021-08-19T12:16:32.000-04:00",       //azure-sentinel
    "2024-06-21T11:15:12.669000-05:00",    //aws-cli-examples
];

/// RFC 3339 ending in `Z`, fractions of 0 to 9 digits.
pub const ISO_Z: &[&str] = &[
    "2025-12-31T16:40:00.250Z",       //crowdsec-hub
    "2025-10-20T00:00:00Z",           //otel-log-goldens
    "2026-10-04T08:15:03.520000Z",    //crowdsec-hub
    "2021-08-24T09:52:13.3302288Z",   //crowdsec-hub
    "2020-11-03T15:51:19.465375700Z", //attack-data
    "2026-12-11T01:52:45.098Z",       //lab-beats
    "2021-03-29T14:16:31Z",           //azure-sentinel
    "2025-12-01T07:57:05.73459905Z",  //otel-log-goldens
    "2024-02-17T09:10:31.867530876Z", //logalize
    "2020-05-18T09:07:51.799Z",       //cloudevents-audit
    "2016-02-11T21:58:38Z",           //cloud-custodian-events
    "2021-06-18T10:55:50.000003Z",    //jc
    "2026-10-04T08:23:00.1000000Z",   //crowdsec-hub
    "2009-02-13T23:31:20.123456789Z", //cel-conformance
    "2026-12-02T02:20:33.1731638Z",   //windows-lab
    "2019-12-17T23:26:28Z",           //uap-core
    "2021-08-24T09:52:13.20764059Z",  //crowdsec-hub
    "2025-08-14T02:28:49.637Z",       //own-zookeeper
    "2019-05-15T15:20:55Z",           //azure-sentinel
    "2020-04-23T09:58:53.211035Z",    //cloudevents-audit
    "2026-10-04T08:22:03.4000000Z",   //crowdsec-hub
    "2024-04-13T07:59:37.505201169Z", //otel-container
    "2019-04-01T17:58:33.598656444Z", //fluent-bit-kubernetes
    "2022-02-13T10:42:17.813Z",       //crowdsec-hub
];

/// `yyyy-MM-dd HH:mm:ss`, no zone. None falls in a Sydney or New York gap or fold.
pub const YMD_HMS: &[&str] = &[
    "2026-12-02 02:33:52", //own-zookeeper
    "2021-10-11 09:02:30", //crowdsec-hub
    "2000-01-01 12:00:00", //sqlite-date-tests
    "2026-12-11 09:16:00", //lab-beats
    "2013-07-08 21:30:45", //dfdatetime-tests
    "2014-04-26 05:24:37", //dateparse-examples
    "2000-02-29 15:15:15", //toml-test
    "2026-01-04 01:23:45", //crowdsec-hub
    "2026-12-11 09:38:17", //lab-beats
    "2026-12-02 02:38:22", //own-zookeeper
    "2013-04-01 22:43:22", //dateparse-examples
    "2013-08-01 15:25:28", //dfdatetime-tests
    "2024-02-29 15:15:15", //toml-test
    "2026-12-11 09:18:32", //lab-beats
    "2022-06-29 16:07:05", //crowdsec-hub
    "2026-12-02 02:33:56", //own-zookeeper
    "2010-08-12 21:06:31", //dfdatetime-tests
    "2014-05-11 08:20:13", //dateparse-examples
    "2001-01-02 00:00:00", //dfdatetime-tests
    "2026-12-11 09:24:48", //lab-beats
    "2022-06-29 18:35:43", //crowdsec-hub
    "2026-12-02 02:34:04", //own-zookeeper
    "2017-11-05 11:32:00", //dfdatetime-tests
    "2021-10-11 09:02:25", //crowdsec-hub
];

/// BSD syslog `MMM dd HH:mm:ss`, no year, the day space padded or zero padded.
pub const SYSLOG: &[&str] = &[
    "Dec  2 02:35:12", //own-syslog
    "Aug  3 10:50:27", //azure-sentinel
    "Mar  7 04:05:55", //jc
    "Jul 14 13:43:41", //azure-sentinel
    "Dec 11 09:53:36", //lab-beats
    "Jan  2 15:04:05", //dateparse-examples
    "Oct 12 15:44:44", //crowdsec-hub
    "Jun 29 14:34:58", //crowdsec-hub
    "Apr 29 15:54:18", //crowdsec-hub
    "Jan 02 15:04:05", //dateparse-examples
    "Nov 13 10:59:46", //crowdsec-hub
    "Feb 23 04:55:57", //crowdsec-hub
    "Dec  2 02:36:40", //own-syslog
    "Aug  3 10:50:36", //azure-sentinel
    "Sep 25 10:36:28", //dateutil-tests
    "Jul 29 08:28:24", //azure-sentinel
    "Dec 11 09:48:43", //lab-beats
    "May 16 12:11:41", //crowdsec-hub
    "Oct 12 15:44:47", //crowdsec-hub
    "Oct 12 22:14:15", //jc
    "Dec  2 02:33:01", //own-syslog
    "Dec 11 09:27:36", //lab-beats
    "Mar 10 10:00:10", //jc
    "Feb 12 14:10:21", //crowdsec-hub
];

/// Common log format `dd/MMM/yyyy:HH:mm:ss Z`, 7 offsets.
pub const CLF: &[&str] = &[
    "17/May/2018:21:12:16 +0000", //fluent-bit-msgpack
    "29/Sep/2021:17:29:58 +0200", //crowdsec-hub
    "01/Mar/2025:18:09:53 +1100", //crowdsec-hub
    "12/Jul/2022:11:45:03 -0400", //crowdsec-hub
    "28/Nov/2023:09:45:00 +0100", //crowdsec-hub
    "29/Jul/2023:10:26:06 -0700", //crowdsec-hub
    "22/Dec/2016:16:36:11 +0300", //apache-http-logs
    "02/Dec/2026:02:37:08 +0000", //own-nginx
    "11/Oct/2021:06:40:52 +0000", //crowdsec-hub
    "29/Sep/2021:17:30:12 +0200", //crowdsec-hub
    "17/Oct/2023:05:57:56 +1100", //crowdsec-hub
    "18/Jul/2025:12:09:08 -0400", //crowdsec-hub
    "08/Dec/2021:17:23:24 +0100", //crowdsec-hub
    "06/Jan/2008:15:04:05 -0700", //dateparse-examples
    "02/Dec/2026:02:37:27 +0000", //own-httpd
    "17/May/2018:21:11:38 +0000", //fluent-bit-msgpack
    "21/Aug/2024:17:16:29 +0200", //crowdsec-hub
    "01/Mar/2025:18:09:52 +1100", //crowdsec-hub
    "12/Jul/2022:11:45:01 -0400", //crowdsec-hub
    "06/Nov/2023:09:07:38 +0100", //crowdsec-hub
    "29/Jul/2023:10:26:07 -0700", //crowdsec-hub
    "02/Dec/2026:02:37:01 +0000", //own-httpd
    "10/Oct/2023:10:22:51 +0200", //crowdsec-hub
    "17/Oct/2023:05:57:50 +1100", //crowdsec-hub
];

/// RFC 2822 as an HTTP header writes it, ending in `GMT`.
pub const HTTP_DATE: &[&str] = &[
    "Sun, 11 Feb 2024 04:09:08 GMT", //jc
    "Fri, 21 Jul 2017 01:00:51 GMT", //otel-log-goldens
    "Thu, 17 Oct 2019 07:18:26 GMT", //jc
    "Sun, 04 Feb 2024 04:09:18 GMT", //jc
    "Sun, 04 Feb 2024 04:09:08 GMT", //jc
    "Fri, 08 Dec 2023 00:28:15 GMT", //crowdsec-hub
    "Tue, 05 Mar 2024 22:48:38 GMT", //jc
    "Sun, 04 Feb 2024 02:25:07 GMT", //jc
    "Tue, 05 Mar 2024 04:09:18 GMT", //jc
    "Sun, 11 Feb 2024 02:25:07 GMT", //jc
    "Sun, 04 Feb 2024 22:48:38 GMT", //jc
];

/// Epoch seconds, 10 digits.
pub const EPOCH_S: &[&str] = &[
    "1711741827", //crowdsec-hub
    "1796955169", //lab-hec
    "1557933591", //azure-sentinel
    "1696431255", //crowdsec-hub
    "1796954977", //lab-hec
    "1525109898", //azure-sentinel
    "1796955356", //lab-hec
    "1696431282", //crowdsec-hub
    "1796955355", //lab-hec
    "1711741798", //crowdsec-hub
    "1693840791", //crowdsec-hub
    "1796955170", //lab-hec
    "1684331782", //crowdsec-hub
    "1796954978", //lab-hec
    "1693840840", //crowdsec-hub
    "1796955501", //lab-hec
    "1684331127", //crowdsec-hub
    "1796955500", //lab-hec
    "1711741864", //crowdsec-hub
    "1756494783", //crowdsec-hub
    "1742400753", //crowdsec-hub
    "1684329817", //crowdsec-hub
    "1693840839", //crowdsec-hub
    "1693840792", //crowdsec-hub
];

/// Epoch milliseconds, 13 digits.
pub const EPOCH_MS: &[&str] = &[
    "1732638469000", //otel-log-goldens
    "1658918561194", //attack-data
    "1658918550549", //attack-data
    "1732638456000", //otel-log-goldens
    "1658918533770", //attack-data
    "1732638478000", //otel-log-goldens
    "1658918531880", //attack-data
    "1658918551342", //attack-data
    "1658918560382", //attack-data
    "1658918559661", //attack-data
    "1658918551040", //attack-data
    "1658918534797", //attack-data
    "1658918531384", //attack-data
    "1658918540804", //attack-data
    "1658918540651", //attack-data
    "1658918553350", //attack-data
    "1658918551999", //attack-data
    "1658918549331", //attack-data
    "1658918534373", //attack-data
    "1658918317701", //attack-data
    "1658918561056", //attack-data
    "1658918536490", //attack-data
    "1658918533170", //attack-data
    "1658918538808", //attack-data
];

/// `%Y-%m-%dT%H:%M:%S.%3NZ`, a 3 digit fraction and `Z`.
pub const SPLUNK_N: &[&str] = &[
    "2026-12-11T01:52:45.098Z", //lab-beats
    "2024-02-16T23:00:02.953Z", //logalize
    "2025-12-31T16:40:00.250Z", //crowdsec-hub
    "2025-10-20T10:30:45.000Z", //otel-log-goldens
    "2026-01-24T01:35:00.000Z", //crowdsec-hub
    "2025-08-14T02:28:49.637Z", //own-zookeeper
    "2015-03-09T18:39:23.411Z", //aws-cli-examples
    "2026-12-11T09:21:00.064Z", //lab-beats
    "2024-02-16T23:00:02.938Z", //logalize
    "2025-10-20T10:30:40.000Z", //otel-log-goldens
    "2026-12-11T09:30:19.217Z", //lab-beats
    "2003-10-11T22:14:15.003Z", //jc
    "2006-06-09T14:32:38.775Z", //cloudevents-audit
    "2021-02-05T04:06:14.109Z", //cloudevents-audit
    "2024-02-16T23:00:03.063Z", //logalize
    "2022-02-13T10:42:17.813Z", //crowdsec-hub
    "2026-12-11T01:52:45.096Z", //lab-beats
    "2020-04-23T07:38:57.230Z", //cloudevents-audit
    "2025-12-31T16:40:00.310Z", //crowdsec-hub
    "2024-02-16T23:00:03.055Z", //logalize
    "2022-02-13T11:04:54.637Z", //crowdsec-hub
    "2026-12-11T09:05:48.803Z", //lab-beats
    "2020-05-18T09:07:51.799Z", //cloudevents-audit
    "2021-11-25T21:55:59.872Z", //cloudevents-audit
];

/// `yyyy-MM-dd HH:mm:ss z`. The corpus holds three, listed first. The other twelve are `YMD_HMS`
/// stamps with `AEST`, `CEST` or `GMT` added.
pub const JAVA_Z: &[&str] = &[
    "2009-02-13 23:31:30 UTC",  //cel-conformance
    "2014-12-16 06:20:00 UTC",  //dateparse-examples
    "2014-12-16 06:20:00 GMT",  //dateparse-examples
    "2026-12-02 02:33:52 AEST", // derived from own-zookeeper
    "2021-10-11 09:02:30 CEST", // derived from crowdsec-hub
    "2000-01-01 12:00:00 GMT",  // derived from sqlite-date-tests
    "2026-12-11 09:16:00 AEST", // derived from lab-beats
    "2013-07-08 21:30:45 CEST", // derived from dfdatetime-tests
    "2014-04-26 05:24:37 GMT",  // derived from dateparse-examples
    "2000-02-29 15:15:15 AEST", // derived from toml-test
    "2026-01-04 01:23:45 CEST", // derived from crowdsec-hub
    "2026-12-11 09:38:17 GMT",  // derived from lab-beats
    "2026-12-02 02:38:22 AEST", // derived from own-zookeeper
    "2013-04-01 22:43:22 CEST", // derived from dateparse-examples
    "2013-08-01 15:25:28 GMT",  // derived from dfdatetime-tests
];
