# Contributing

- Run `make test race lint` before opening a PR.
- Peerward has no third-party Go dependencies. Adding one needs a strong reason and maintainer agreement.
- New rules need an ID in `internal/audit`, help text, and a positive and negative test.
- Changes to canonicalisation or signing must keep `testdata/vectors` byte-identical, or bump the vector set and explain why in the PR.
- Report security issues privately; see SECURITY.md.
