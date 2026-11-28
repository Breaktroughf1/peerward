# peers.lock format (version 1)

`peers.lock` is JSON and is meant to be committed and reviewed like any other lockfile.

```json
{
  "version": 1,
  "peers": [
    {
      "source": "https://invoices.partner.example/.well-known/agent-card.json",
      "name": "Invoice Reconciler",
      "cardDigest": "sha256:…",
      "signed": true,
      "keys": [{ "thumbprint": "oHX6…", "jwk": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…", "kid": "prod-2026-11" } }],
      "endpoints": [{ "url": "https://agents.partner.example/a2a/v1", "transport": "JSONRPC" }],
      "protocolVersions": ["1.0"],
      "securityDigest": "sha256:…",
      "skills": [{ "id": "reconcile", "name": "Reconcile invoices", "digest": "sha256:…" }],
      "lockedAt": "2026-11-27T00:00:00Z"
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `source` | Where `check` fetches the card: a URL, or a repository-relative path |
| `cardDigest` | SHA-256 of the canonical payload (card without signatures) |
| `keys` | Full public keys that verified the card when it was locked; `check` verifies only against these |
| `securityDigest` | SHA-256 of `securitySchemes`, `security` and `securityRequirements` |
| `skills[].digest` | SHA-256 of each skill's canonical JSON |

Rules:

- Peers are sorted by `source`, and the file is written atomically.
- Unknown fields are rejected. A `thumbprint` that doesn't match its `jwk` makes the whole file invalid, which catches hand edits that swap keys.
- To rotate a key, get the new key from the peer out of band, then run `peerward lock <peer> --jwks new.json` and review the diff.
- To remove a peer, run `peerward lock --remove <peer>`.
