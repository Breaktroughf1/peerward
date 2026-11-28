# What exactly gets signed

An A2A Agent Card signature is a JWS (RFC 7515) with a detached payload. The payload is the card's RFC 8785 (JCS) canonical form with the top-level `signatures` member removed:

```text
payload       = JCS(card - "signatures")
signing input = BASE64URL(protected header) || "." || BASE64URL(payload)
```

Each entry in `signatures` is `{"protected": "...", "signature": "...", "header": {...}?}`.

Inspect the bytes for any card with:

```bash
peerward canon --payload card.json
```

```bash
peerward canon --payload --digest card.json
```

## Why cross-SDK verification breaks

Two independent implementations agree only if they produce identical payload bytes. These are the failure modes we have seen or tested for:

1. **Canonicalising a projection instead of the served JSON.** An SDK that parses the card into a protobuf or typed model and canonicalises *that* drops members that sit at their default value (`"streaming": false`, `"description": ""`, `[]`). The publisher signed bytes that included them, so verification fails. Vector `91-default-value-dropped` captures this. **Peerward canonicalises the JSON exactly as served.**
2. **Number formatting.** JCS requires ECMAScript `Number.prototype.toString`: `1E30` → `1e+30`, `4.50` → `4.5`, `1e21` → `1e+21`, `-0` → `0`. Implementations that use their language's default float formatting diverge. See vector `03-unicode-and-numbers`.
3. **Key ordering.** Members are sorted by UTF-16 code units, not by UTF-8 bytes or code points. A non-BMP key such as U+1F600 therefore sorts *before* U+FB33.
4. **Duplicate member names.** RFC 8785 requires I-JSON, so duplicates are invalid. Parsers that keep the first value and parsers that keep the last see two different cards under one signature. Peerward rejects such cards.
5. **Escaping.** Only `"`, `\` and control characters are escaped, using the short forms where they exist and `\u00xx` in lower case otherwise. `/` and non-ASCII characters are emitted literally.

## Using the vectors

`testdata/vectors/<case>/` contains:

| File | Meaning |
|---|---|
| `card.json` | Unsigned input |
| `payload.txt` | Expected canonical payload (no trailing newline) |
| `signed.json` | Card signed with the test key, kid `peerward-test-ed25519` |
| `expect.json` | Whether `signed.json` must verify |

The public test key is in `testdata/vectors/test-key.jwks.json`. Its private seed is the ASCII string `peerward-test-vector-seed-000001`. It is for tests only; never trust it in production. Because Ed25519 signatures are deterministic, a conforming signer must reproduce `signed.json` byte for byte (after JCS).
