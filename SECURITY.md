# Security policy

## Supported versions

Security fixes go into the latest minor release.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's **Report a vulnerability** button (private security advisory) on this repository. Do not open a public issue.

We aim to acknowledge reports within 3 working days and to ship a fix or mitigation within 30 days for high and critical issues. We are happy to credit reporters.

## In scope

- Signature verification bypasses: canonicalisation differences, algorithm confusion, key selection.
- Lockfile integrity issues.
- SSRF or other unsafe fetching.
- Parser differentials, such as duplicate keys or invalid UTF-8.
- Prompt-injection heuristics that can be trivially evaded are welcome as ordinary issues.

## Out of scope

Peerward reports whether a card was signed by a key you trust and whether it changed. It does not assess how the agent behind the card behaves.
