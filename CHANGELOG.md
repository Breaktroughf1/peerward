# Changelog

All notable changes are documented here. The format follows Keep a Changelog, and the project uses Semantic Versioning.

## [Unreleased]

### Added
- `keygen`, `sign` and `verify` for A2A Agent Card JWS signatures over RFC 8785 canonical JSON: ES256/384/512, EdDSA, PS256/384/512 and RS256.
- `audit` with 16 card rules: signing, algorithms, `jku`/embedded keys, endpoints, auth, prompt injection, hidden Unicode.
- `lock` and `check` with `peers.lock` v1, which pins full keys, endpoints, skills, auth schemes and protocol versions, with 12 drift rules.
- Text, JSON and SARIF 2.1.0 output, and a GitHub Action with code-scanning upload.
- Cross-SDK canonicalisation and signature test vectors.
