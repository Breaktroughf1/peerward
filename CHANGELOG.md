# Changelog

All notable changes are documented here. The format follows Keep a Changelog, and the project uses Semantic Versioning.

## v0.1.2 — 2027-01-02

### Changed
- The npm package is published as `@breaktroughf1/peerward` under the Breaktroughf1 npm organization (`npx @breaktroughf1/peerward`). The command it installs is still `peerward`; the PyPI, Homebrew, Go and container names are unchanged.

### Security
- Built with Go 1.27.5, which fixes standard-library vulnerabilities in net/http and encoding/json (including GO-2026-7038 and GO-2026-7049) that govulncheck reports as reachable from Go 1.27.4.

## v0.1.1 — 2026-12-04

### Changed
- The GitHub Action is now named "Peerward Audit" so it can be listed on GitHub Marketplace, where the name "Peerward" belongs to an existing account. Workflows that use `Breaktroughf1/peerward@…` are unaffected, and the CLI and its npm and PyPI packages are unchanged.

## v0.1.0 — 2026-11-28

First release.

### Added
- `keygen`, `sign` and `verify` for A2A Agent Card JWS signatures over RFC 8785 canonical JSON: ES256/384/512, EdDSA, PS256/384/512 and RS256.
- `audit` with 16 card rules: signing, algorithms, `jku`/embedded keys, endpoints, auth, prompt injection, hidden Unicode.
- `lock` and `check` with `peers.lock` v1, which pins full keys, endpoints, skills, auth schemes and protocol versions, with 12 drift rules.
- Text, JSON and SARIF 2.1.0 output, and a GitHub Action with code-scanning upload.
- Cross-SDK canonicalisation and signature test vectors.

### Distribution
- Distribution: Homebrew (`breaktroughf1/tap/peerward`), npm (`peerward`), PyPI (`peerward`) and a signed container image (`ghcr.io/breaktroughf1/peerward`). The npm and PyPI packages download the release archive and check it against SHA-256 values pinned from the Sigstore-verified `checksums.txt`.

### Security
- Built with Go 1.27.4; Go 1.24 has standard-library vulnerabilities. CI runs govulncheck, CodeQL and OpenSSF Scorecard.
- Every GitHub Action is pinned to a commit SHA.
- Releases are signed as a Sigstore bundle (`checksums.txt.sigstore.json`) and carry SLSA provenance and SBOMs.
