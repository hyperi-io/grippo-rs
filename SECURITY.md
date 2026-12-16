# Security Policy

Report a vulnerability to <security@hyperi.io>. Include what it is, the affected component or version, steps to reproduce it, proof-of-concept code if you have it, and how to reach you for follow-up.

You'll hear back within 5 business days. From there we investigate, keep you posted, fix what's confirmed as fast as we can, and agree the disclosure timeline with you. With your permission you get the credit for each confirmed vulnerability. There's no monetary bounty.

Safe harbour: we won't take legal action against a security researcher who:

- reports in good faith
- makes a reasonable effort to avoid privacy violations, data destruction and service disruption
- doesn't access or modify data beyond what it takes to show the vulnerability
- gives us reasonable time to fix it before public disclosure
- complies with Australian law

Out of scope:

- social engineering or phishing
- denial of service (DoS or DDoS)
- physical security
- attacks that need access to a user's device or account
- issues in third-party dependencies (report those to their maintainer)
- theoretical vulnerabilities with no proof of exploitability
- missing security headers, or SSL/TLS configuration that isn't directly exploitable

A pipeline that filters JSON records with grippo and then stores them where the store reads a repeated key's last copy calls `grippo::json::repeated_key` on each record before filtering, since grippo reads the first copy.

Anything that isn't a security issue goes in the project's issue tracker.
