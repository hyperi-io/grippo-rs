# Security Policy

Report a vulnerability to <security@hyperi.io>. Include what it is, the affected component or version, steps to reproduce it, proof-of-concept code if you have it, and how to reach you for follow-up.

You'll hear back within 5 business days. From there we investigate, keep you posted, fix what's confirmed as fast as we can, and agree the disclosure timeline with you. With your permission you get the credit for each confirmed vulnerability. There's no monetary bounty.

Safe harbour: we won't take legal action against a security researcher who:

- reports in good faith
- makes a reasonable effort to avoid privacy violations, data destruction and service disruption
- doesn't access or modify data beyond what it takes to show the vulnerability
- gives us reasonable time to fix it before public disclosure
- complies with Australian law

In scope: hostile input. A record, stream or document that makes grippo take super-linear time, allocate without bound or get past a budget or limit is a vulnerability. Report it the same way as any other. The limits are `max_depth` and `max_invocations` in `ParseConfig`, `max_bytes` and `max_frame_bytes` in the framers, `max_depth` and `max_values` in the `msgpack` framer, `max_bytes` in a decoder, `max_record_bytes`, `max_depth` and `max_attributes` in `XmlLimits`, and `max_depth`, `max_strings` and `max_nodes` in Python's `scrub_value`. See what each holds for [parsing](docs/parse-reference.md#bounds), [framing](docs/framing-streams.md#record-size), [MessagePack](docs/framing-streams.md#messagepack-split), [decoders](docs/decoders.md), [XML](docs/xml.md#limits-and-errors) and [`scrub_value`](docs/python.md#scrubbing).

Out of scope:

- social engineering or phishing
- denial of service by traffic volume (DDoS)
- cost that comes from your own configuration, such as a pathological pattern, a rule set or a limit you chose
- physical security
- attacks that need access to a user's device or account
- issues in third-party dependencies (report those to their maintainer)
- theoretical vulnerabilities with no proof of exploitability
- missing security headers, or SSL/TLS configuration that isn't directly exploitable

A pipeline that filters JSON records with grippo and then stores them where the store reads a repeated key's last copy calls `grippo::json::repeated_key` on each record before filtering, since grippo reads the first copy. It rejects a record unless the call gives `Ok(None)`, because an `Err` at an undecodable key stops the walk before a later repeat.

Anything that isn't a security issue goes in the project's issue tracker.
