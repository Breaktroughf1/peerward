# Peerward

[![ci](https://github.com/Breaktroughf1/peerward/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Breaktroughf1/peerward/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Breaktroughf1/peerward/badge)](https://scorecard.dev/viewer/?uri=github.com/Breaktroughf1/peerward)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Pin your peers.** Peerward signs your A2A Agent Cards, verifies everyone else's, and pins the agents you trust in a `peers.lock`. A spoofed, re-signed or drifting agent then fails CI instead of receiving your data.

Orchestrators fetch `/.well-known/agent-card.json` and then delegate tasks, and often credentials, to whatever the card says. A2A 1.0 lets cards carry a JWS signature, but clients only *SHOULD* verify it. In practice almost nobody signs, verification in the SDKs is opt-in, and signatures don't reliably verify across SDKs. Peerward closes that gap without changing your agent framework.

```text
$ peerward check
https://invoices.partner.example/.well-known/agent-card.json
  CRITICAL PW101 pinned-key-mismatch  /signatures
           no signature verifies with the 1 pinned key(s) [oHX6vL1lZzfG]
  HIGH     PW103 endpoint-changed  /supportedInterfaces
           added [https://evil.example.net/a2a (JSONRPC)], removed [https://agents.partner.example/a2a/v1 (JSONRPC)]

2 finding(s): 1 critical, 1 high
```

- **Single static binary** with no third-party dependencies (Go standard library only).
- **Offline-first.** `check` verifies against keys stored in the lockfile; it never trusts a key URL chosen by the signer.
- **Outputs** text, JSON and SARIF 2.1.0, with a GitHub Action that uploads SARIF to code scanning.

## Install

| Channel | Command |
|---|---|
| Homebrew | `brew install breaktroughf1/tap/peerward` |
| npm | `npx @breaktroughf1/peerward audit https://agent.example` |
| PyPI | `uvx peerward audit https://agent.example` or `pipx install peerward` |
| Go | `go install github.com/Breaktroughf1/peerward/cmd/peerward@latest` |
| Container | `docker run --rm -v "$PWD:/src:ro" ghcr.io/breaktroughf1/peerward version` |
| Binaries | [GitHub releases](https://github.com/Breaktroughf1/peerward/releases) |

The npm and PyPI packages contain no binary: on first run they download the release archive for your platform and refuse it unless its SHA-256 matches the value pinned from the release's Sigstore-verified `checksums.txt`.

Release binaries are signed with Sigstore cosign and carry SLSA build provenance, an SBOM and checksums. See [Verifying a release](#verifying-a-release).

## Quick start

### Publishers: sign your card

```bash
peerward keygen --out signing.pem --kid prod-2026-11
peerward sign --key signing.pem --kid prod-2026-11 -o agent-card.json agent-card.unsigned.json
peerward verify --jwks signing.jwks.json agent-card.json
```

Serve `agent-card.json` at `/.well-known/agent-card.json` and publish `signing.jwks.json`. Also give the key thumbprint to your consumers through a channel other than the card itself.

### Consumers: pin the peers you delegate to

```bash
# Review the card first.
peerward audit https://invoices.partner.example

# Pin it with a key you obtained out of band...
peerward lock https://invoices.partner.example --jwks partner-keys.json
# ...or trust on first use from the card's own host (review before committing!)
peerward lock https://invoices.partner.example --trust-jku

git add peers.lock
```

### CI: fail on drift

```yaml
# .github/workflows/peers.yml
on: [pull_request, schedule]
permissions:
  contents: read
  security-events: write
jobs:
  peers:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: Breaktroughf1/peerward@v0.1.1   # pin to the release commit SHA in production
        with:
          command: check
          args: --audit
          fail-on: medium
```

## Commands

| Command | Purpose |
|---|---|
| `keygen` | Create an ES256, ES384, ES512, EdDSA or PS256 key (PKCS#8, mode 0600) and its public JWKS |
| `sign` | Add a JWS signature over the card's RFC 8785 canonical form (`--replace` to drop old ones) |
| `verify` | Verify signatures against `--jwks`, `--key` or `--trust-jku`; exit 1 if none verifies |
| `audit` | Run the security rules on one or more cards (files, URLs or bare hosts) |
| `lock` | Pin keys, endpoints, skills, auth schemes and protocol versions into `peers.lock` |
| `check` | Re-fetch every pinned peer and report drift; `--audit` adds the card rules |
| `canon` | Print the exact bytes that get signed (`--payload`) or their digest, for cross-SDK debugging |
| `rules` | List every rule with ID and default severity |

Exit codes: `0` ok · `1` policy failure (verification failed or findings at/above `--fail-on`) · `2` usage error · `3` runtime error.

## What it checks

`peerward rules` prints the full catalogue. Highlights:

| ID | Severity | Rule |
|---|---|---|
| PW001 | high | Card is unsigned |
| PW002 | critical | Signature does not verify against a trusted key |
| PW004 | high | `none`, HMAC or other non-allowlisted algorithm |
| PW005 | medium/high | Signer-supplied key URL (`jku`/`x5u`), high when off-host or not https |
| PW006 | high | Self-asserted `jwk` embedded in the header |
| PW009 | high | Endpoint is not https |
| PW012 | high | Prompt-injection phrasing in card text (agent-selection hijacking) |
| PW013 | high | Invisible, bidi or Unicode-tag characters hiding text from reviewers |
| PW101 | critical | Card is not signed by any pinned key (rotation or replacement) |
| PW102 | critical | A pinned signed peer now serves an unsigned card (stripping) |
| PW103/PW104 | high | Endpoints or security schemes changed |
| PW105–PW107 | medium/low | Skills added, changed or removed |

Cards with duplicate JSON member names are rejected outright. Parsers that keep the first value and parsers that keep the last would read such a card differently, which is a known signature-bypass technique.

## Security model

- **Trust roots come only from you:** `--jwks` or `--key`, the lockfile, or an explicit `--trust-jku`. Peerward never verifies with a key that the signature names for itself.
- **`--trust-jku` is trust on first use.** It only fetches over https, only from the card's own host (or its subdomains, or hosts you add with `--trust-jku-host`). Loopback, private, link-local and cloud-metadata addresses are refused to prevent SSRF.
- **Pinned keys are stored in full** in `peers.lock`, with their RFC 7638 thumbprints. Editing a key by hand invalidates the lockfile.
- **Fetching is defensive:** a 1 MiB body cap, a 10 s timeout, at most 3 redirects, same host only, and no https→http downgrade.
- **Canonicalisation follows RFC 8785 strictly** on the served JSON. See [docs/canonicalization.md](docs/canonicalization.md) for why this matters across SDKs.

Peerward proves that a card was signed by a key you trust and has not changed since you reviewed it. It does not prove that the agent behind the card behaves well.

## Cross-SDK test vectors

[`testdata/vectors`](testdata/vectors) holds byte-exact canonicalisation and signature vectors made with a published test-only Ed25519 key. They cover default-valued members (the a2a-python #1278 class of bug), UTF-16 key ordering, ECMAScript number formatting and the v0.3 card layout. SDK maintainers can use them directly; each case lists its expected result in `expect.json`.

## Verifying a release

```bash
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/Breaktroughf1/peerward/.github/workflows/release.yml@refs/tags/vX.Y.Z" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
```

```bash
sha256sum --ignore-missing -c checksums.txt
```

```bash
gh attestation verify peerward_X.Y.Z_linux_amd64.tar.gz --repo Breaktroughf1/peerward
```

## Development

```bash
make test race lint fuzz cover
```

```bash
make vectors   # regenerate test vectors; CI fails if they change unexpectedly
```

## License

Apache-2.0. See [LICENSE](LICENSE).
