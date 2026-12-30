// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/cloud.rs
// Purpose:   Cloud load balancer, object store and flow log lines by position
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A cloud provider's space-separated log line, its fields named by position:
//! AWS's load balancer access logs, S3 server access logs and VPC flow logs.
//!
//! A value runs to the next space, or is quoted (`"GET / HTTP/1.1"`) or
//! bracketed (`[06/Feb/2019:00:00:38 +0000]`) and written without them. A
//! quoted value ends at a `"` followed by a space or the end of the line, so
//! a quote inside it reads as text unless a space follows it. `-` is written
//! as it is. S3 leaves a client's quotes as they came, so a request or a referer
//! closes at the quote the fields after it follow, and a user agent at the
//! line's last one.
//!
//! The provider adds fields at the end of a line over time, so a line may
//! hold fewer fields than the current layout names, down to the format's
//! oldest layout, and fields past the last name are dropped.

use std::ops::Range;

use memchr::{memchr, memchr_iter, memchr2, memrchr_iter};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::sub::core::Brief;
use crate::sub::core::tier::Tier;
use crate::sub::parser::parse::{
    FieldSink, FieldValue, Hint, ParseError, Parsed, Parser, trim_end_by,
};
use crate::sub::signature::signature::Signature;

/// Application Load Balancer, in the order the access log writes them.
const AWS_ALB: &[&str] = &[
    "type",
    "time",
    "elb",
    "client",
    "target",
    "request_processing_time",
    "target_processing_time",
    "response_processing_time",
    "elb_status_code",
    "target_status_code",
    "received_bytes",
    "sent_bytes",
    "request",
    "user_agent",
    "ssl_cipher",
    "ssl_protocol",
    "target_group_arn",
    "trace_id",
    "domain_name",
    "chosen_cert_arn",
    "matched_rule_priority",
    "request_creation_time",
    "actions_executed",
    "redirect_url",
    "error_reason",
    "target_port_list",
    "target_status_code_list",
    "classification",
    "classification_reason",
    "conn_trace_id",
    "transformed_host",
    "transformed_uri",
    "request_transform_status",
    "ip_address",
    "target_error_code",
    "elb_error_code",
];

/// Network Load Balancer TLS listener access log.
const AWS_NLB: &[&str] = &[
    "type",
    "version",
    "time",
    "elb",
    "listener",
    "client",
    "destination",
    "connection_time",
    "tls_handshake_time",
    "received_bytes",
    "sent_bytes",
    "incoming_tls_alert",
    "chosen_cert_arn",
    "chosen_cert_serial",
    "tls_cipher",
    "tls_protocol_version",
    "tls_keyexchange",
    "domain_name",
    "alpn_fe_protocol",
    "alpn_be_protocol",
    "alpn_client_preference_list",
    "tls_connection_creation_time",
    "tls_verify_status",
    "leaf_client_cert_subject",
    "leaf_client_cert_validity",
    "leaf_client_cert_serial_number",
];

/// Classic Load Balancer access log.
const AWS_ELB: &[&str] = &[
    "time",
    "elb",
    "client",
    "backend",
    "request_processing_time",
    "backend_processing_time",
    "response_processing_time",
    "elb_status_code",
    "backend_status_code",
    "received_bytes",
    "sent_bytes",
    "request",
    "user_agent",
    "ssl_cipher",
    "ssl_protocol",
];

/// S3 server access log.
const AWS_S3: &[&str] = &[
    "bucket_owner",
    "bucket",
    "time",
    "remote_ip",
    "requester",
    "request_id",
    "operation",
    "key",
    "request_uri",
    "http_status",
    "error_code",
    "bytes_sent",
    "object_size",
    "total_time",
    "turn_around_time",
    "referer",
    "user_agent",
    "version_id",
    "host_id",
    "signature_version",
    "cipher_suite",
    "authentication_type",
    "host_header",
    "tls_version",
    "access_point_arn",
    "acl_required",
    "source_region",
];

/// VPC flow log's default format, the version 2 fields.
const AWS_VPC_FLOW: &[&str] = &[
    "version",
    "account_id",
    "interface_id",
    "srcaddr",
    "dstaddr",
    "srcport",
    "dstport",
    "protocol",
    "packets",
    "bytes",
    "start",
    "end",
    "action",
    "log_status",
];

/// A cloud log parser's settings, as a chain's `settings` holds them. The
/// name picks the layout:
///
/// ```yaml
/// aws_vpc_flow:custom:
///   format: '${version} ${vpc-id} ${srcaddr} ${dstaddr} ${action}'
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct CloudLogConfig {
    /// `aws_vpc_flow` alone: the flow log's format string, read as
    /// [`CloudLog::aws_vpc_flow_format`] reads it. Default none, the
    /// version 2 fields.
    pub format: Option<String>,
}

/// Why a cloud log parser can't be built.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum CloudLogError {
    /// The format names no field.
    #[error("the flow log format names no field")]
    Empty,
    /// A word of the format isn't `${field}`.
    #[error("{:?} in a flow log format is not ${{field}}", Brief(.0))]
    Word(String),
    /// The name's format isn't a cloud log layout.
    #[error("parser name {:?} is not aws_alb, aws_nlb, aws_elb, aws_s3 or aws_vpc_flow", Brief(.0))]
    Name(String),
    /// A format string for a layout other than `aws_vpc_flow`.
    #[error("{:?} takes no format: only aws_vpc_flow does", Brief(.0))]
    Format(String),
}

/// A cloud log line parser, registered under its format's name: `aws_alb`,
/// `aws_nlb`, `aws_elb`, `aws_s3` or `aws_vpc_flow`.
#[derive(Debug, Clone)]
pub struct CloudLog {
    name: &'static str,
    fields: Box<[Box<str>]>,
    /// The fewest values a line holds: the format's oldest layout.
    least: usize,
    signature: Signature,
}

impl CloudLog {
    fn of(name: &'static str, fields: &[&str], least: usize) -> Self {
        let signature = super::empty_signature();
        Self {
            name,
            fields: fields.iter().map(|&f| Box::from(f)).collect(),
            least,
            signature,
        }
    }

    /// Application Load Balancer access log lines, `aws_alb`. A line holds
    /// 16 fields at least, through `ssl_protocol`.
    #[must_use]
    pub fn aws_alb() -> Self {
        Self::of("aws_alb", AWS_ALB, 16)
    }

    /// Network Load Balancer access log lines, `aws_nlb`. A line holds 16
    /// fields at least, through `tls_protocol_version`.
    #[must_use]
    pub fn aws_nlb() -> Self {
        Self::of("aws_nlb", AWS_NLB, 16)
    }

    /// Classic Load Balancer access log lines, `aws_elb`, all 15 fields.
    #[must_use]
    pub fn aws_elb() -> Self {
        Self::of("aws_elb", AWS_ELB, AWS_ELB.len())
    }

    /// S3 server access log lines, `aws_s3`. A line holds 18 fields at
    /// least, through `version_id`.
    #[must_use]
    pub fn aws_s3() -> Self {
        Self::of("aws_s3", AWS_S3, 18)
    }

    /// VPC flow log lines in the default format, `aws_vpc_flow`.
    #[must_use]
    pub fn aws_vpc_flow() -> Self {
        Self::of("aws_vpc_flow", AWS_VPC_FLOW, AWS_VPC_FLOW.len())
    }

    /// VPC flow log lines in a custom format, `aws_vpc_flow`, from the
    /// flow log's format string: `${version} ${vpc-id} ${srcaddr}`. A field
    /// name's `-` is written as `_`, and a line holds every field.
    ///
    /// # Errors
    ///
    /// [`CloudLogError::Empty`] for a format with no field, and
    /// [`CloudLogError::Word`] for a word that isn't `${field}`.
    pub fn aws_vpc_flow_format(format: &str) -> Result<Self, CloudLogError> {
        let fields: Vec<String> = format
            .split_ascii_whitespace()
            .map(|word| {
                word.strip_prefix("${")
                    .and_then(|w| w.strip_suffix('}'))
                    .filter(|w| !w.is_empty() && !w.contains(['$', '{', '}']))
                    .map(|w| w.replace('-', "_"))
                    .ok_or_else(|| CloudLogError::Word(word.to_owned()))
            })
            .collect::<Result<_, _>>()?;
        if fields.is_empty() {
            return Err(CloudLogError::Empty);
        }
        let names: Vec<&str> = fields.iter().map(String::as_str).collect();
        Ok(Self::of("aws_vpc_flow", &names, names.len()))
    }

    /// The parser for `name`, such as `aws_alb:prod`, its format picking the
    /// layout.
    ///
    /// # Errors
    ///
    /// [`CloudLogError::Name`] for a name of another format,
    /// [`CloudLogError::Format`] for a format string on a layout other than
    /// `aws_vpc_flow`, and the errors of [`CloudLog::aws_vpc_flow_format`].
    pub fn from_config(name: &str, config: &CloudLogConfig) -> Result<Self, CloudLogError> {
        let format = crate::sub::parser::parse::format_of(name);
        let fixed: fn() -> Self = match format {
            "aws_alb" => Self::aws_alb,
            "aws_nlb" => Self::aws_nlb,
            "aws_elb" => Self::aws_elb,
            "aws_s3" => Self::aws_s3,
            "aws_vpc_flow" => {
                return config
                    .format
                    .as_deref()
                    .map_or_else(|| Ok(Self::aws_vpc_flow()), Self::aws_vpc_flow_format);
            }
            _ => return Err(CloudLogError::Name(name.to_owned())),
        };
        if config.format.is_some() {
            return Err(CloudLogError::Format(name.to_owned()));
        }
        Ok(fixed())
    }

    /// The field names, in the order a line holds them.
    pub fn fields(&self) -> impl Iterator<Item = &str> {
        self.fields.iter().map(|f| &**f)
    }
}

/// Where the quoted value of the S3 field `name` closes in `rest`, the bytes after its opening
/// quote. AWS leaves a quote a client sent as it is, so a request or a referer closes at the first
/// quote the next fields follow as AWS writes them, and a user agent at the line's last one.
/// `None` for a request that could close at two, a user agent the referer could run into, or any
/// other field, as AWS quotes none.
fn s3_close(name: &str, rest: &[u8]) -> Option<usize> {
    // The fields before the next quoted one.
    let plain = match name {
        "request_uri" => 6,
        "referer" => 0,
        "user_agent" => {
            // A client can write the columns after it into a user agent.
            let ends = |at: &usize| matches!(rest.get(at + 1), None | Some(b' '));
            let end = memrchr_iter(b'"', rest).find(ends)?;
            let opens = |q: usize| {
                let gap = rest[q + 1..end].iter().take_while(|&&b| b == b' ').count();
                gap > 0 && rest[q + 1 + gap..end].first() == Some(&b'"')
            };
            return (!memchr_iter(b'"', &rest[..end]).any(opens)).then_some(end);
        }
        _ => return None,
    };
    // Whether a quote follows the fields after a close at `at`, or `None` where they don't fit.
    // Each is a number or `-` but the second, the error code.
    let quoted = |at: usize| {
        let after = rest[at + 1..].strip_prefix(b" ")?;
        let (mut n, mut i) = (0, 0);
        while let Some(&b) = after.get(i) {
            match b {
                b' ' if i == 0 || after[i - 1] == b' ' => {}
                b'"' => return (n == plain).then_some(true),
                b'-' if n == plain => {
                    // One with no quotes follows a referer only where no quote does.
                    let bare = matches!(after.get(i + 1), None | Some(b' '));
                    let last = || memchr(b'"', after).is_none();
                    return (bare && (plain > 0 || last())).then_some(false);
                }
                _ if n == plain => return None,
                b' ' => n += 1,
                // A host id after a user agent stands here too, at 76 bytes.
                _ if n == 1 => i += memchr2(b' ', b'"', &after[i..])? - 1,
                b'-' | b'0'..=b'9' => {}
                _ => return None,
            }
            i += 1;
        }
        None
    };
    let at = memchr_iter(b'"', rest).find(|&at| quoted(at).is_some())?;
    // The user agent tells on a referer that could close at two.
    let mut others = memchr_iter(b'"', &rest[at + 1..]).map(|q| at + 1 + q);
    // A version id or a user agent can read as a request's fields, but not all the way to a
    // version id of its own.
    let whole = |at: usize| {
        let mut columns = rest[at + 1..]
            .split(|&b| b == b' ')
            .filter(|c| !c.is_empty());
        let status = |c: &[u8]| c.len() == 3 && c.iter().all(u8::is_ascii_digit);
        columns.next().is_some_and(status)
            && columns
                .nth(6)
                .is_some_and(|agent| agent == b"-" || agent[0] == b'"')
            && columns.next().is_some()
    };
    let twice = plain > 0 && others.any(|q| quoted(q).is_some_and(|quote| quote || whole(q)));
    (!twice).then_some(at)
}

/// The value starting at `i` and where the next one may start, or `None`
/// for a quote or bracket whose close isn't there or can't be told. `s3` is the
/// field's name in an S3 line.
fn value(line: &[u8], i: usize, s3: Option<&str>) -> Option<(Range<usize>, usize)> {
    if let Some(name) = s3.filter(|_| line[i] == b'"') {
        let end = i + 1 + s3_close(name, &line[i + 1..])?;
        return Some((i + 1..end, end + 1));
    }
    let close = match line[i] {
        b'"' => b'"',
        b'[' => b']',
        _ => {
            let end = memchr(b' ', &line[i..]).map_or(line.len(), |at| i + at);
            return Some((i..end, end));
        }
    };
    let mut at = i + 1;
    loop {
        let end = at + memchr(close, &line[at..])?;
        if matches!(line.get(end + 1), None | Some(b' ')) {
            return Some((i + 1..end, end + 1));
        }
        at = end + 1;
    }
}

impl Parser for CloudLog {
    fn hands_on_body(&self) -> bool {
        false
    }

    fn name(&self) -> &str {
        self.name
    }

    fn tier(&self) -> Tier {
        Tier::Field
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    /// A line with fewer values than the format's oldest layout, or a quote
    /// or bracket never closed or that could close in two places, is
    /// [`ParseError::Malformed`] and writes nothing.
    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        let line = trim_end_by(input, b"\r\n");
        let mark = out.mark();
        let s3 = self.name == "aws_s3";
        let mut i = 0;
        let mut written = 0;
        for name in &*self.fields {
            while line.get(i) == Some(&b' ') {
                i += 1;
            }
            if i >= line.len() {
                break;
            }
            // JSON that holds an S3 line has a quote before the bucket's owner.
            let json = |span: &Range<usize>| {
                s3 && written == 0 && memchr(b'"', &line[span.clone()]).is_some()
            };
            let found = value(line, i, s3.then_some(name)).filter(|(span, _)| !json(span));
            let Some((span, next)) = found else {
                out.rollback(mark);
                return Err(ParseError::Malformed {
                    offset: i,
                    reason: "a quote or bracket with no one close",
                });
            };
            out.field(name, FieldValue::borrowed(&line[span], Hint::Text));
            written += 1;
            i = next;
        }
        if written < self.least {
            out.rollback(mark);
            return Err(ParseError::Malformed {
                offset: line.len(),
                reason: "fewer fields than the format holds",
            });
        }
        Ok(Parsed::Done)
    }
}

#[cfg(test)]
mod tests;
