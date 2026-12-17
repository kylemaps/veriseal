# veriseal manifest specification, v1

> Schema version identifier: `"veriseal-manifest-v1"`

This document specifies the `.seal.json` manifest format produced by `veriseal seal` and consumed by `veriseal verify`. A conforming verifier needs only this document, the source MCAP, and standard SHA-256 and Ed25519 libraries; it does not need the `veriseal` codebase.

## 1. Canonical JSON encoding

All JSON serialization in this spec uses **canonical JSON**: the UTF-8 encoding of the text these rules produce. The rules are complete; follow them rather than any one library's behaviour.

- **Object:** `{`, then the members separated by `,`, then `}`. A member is its key written as a string, `:`, then its value. Members are sorted by key, comparing the keys' sequences of Unicode code points; a key that is a prefix of another comes first.
- **Array:** `[`, then the elements in their original order separated by `,`, then `]`.
- **String:** `"`, each character in turn, then `"`. Write `"` as `\"` and `\` as `\\`. Write U+0008, U+000C, U+000A, U+000D and U+0009 as `\b`, `\f`, `\n`, `\r` and `\t`. Write every other code point from U+0000 to U+001F as `\u` and four lower-case hexadecimal digits. Write every other code point as itself, including `/`, U+007F, U+2028, U+2029 and everything above U+FFFF. A string containing an unpaired surrogate can't be encoded, and is rejected.
- **Integer:** decimal digits, with `-` before a negative number; no leading zeros, no `+`, no fraction, no exponent. Negative zero is written `0`. Integers have no size limit, and a verifier must keep them exact, including above 2^53.
- **Literals:** `true`, `false` and `null`.
- **Whitespace:** none, anywhere outside strings.
- **Not allowed:** floating-point numbers, NaN and Infinity (see below).

In Python, these bytes are:

```python
json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
    "utf-8"
)
```

> **Note:** This is not RFC 8785 (JCS). JCS requires Unicode escape sequences for certain code points and has additional constraints not present here.

> **No floating-point numbers.** The signed payload MUST contain only integers, never floats. Python and JavaScript serialize floats differently (e.g. `1.0` vs `1`, and they disagree on precision/exponent formatting), which would make the canonical bytes, and so the signature, diverge between a Python and a browser verifier. veriseal's schema is all-integer (nanosecond times, byte sizes, counts); `veriseal seal` rejects any float in the payload rather than emit non-portable canonical bytes.

> **Parsing.** A verifier MUST reject every manifest the reference rejects, even when it could read a sensible value from it. In particular it MUST reject any number written with a fraction or exponent (`1.0`, `1.7e18`), even when its value is a whole number, because the reference reads it as a float and refuses it; it MUST keep integers above 2^53 exact; and it MUST reject strings that are not well-formed Unicode (a lone surrogate such as `"\ud800"`), which cannot be encoded as UTF-8. [`conformance/parse-cases.json`](conformance/parse-cases.json) lists inputs and the canonical bytes (or rejection) each must produce.

> **String ordering.** Object keys and leaf sort keys (topics, §3) are compared by Unicode **code point**, not by UTF-16 code unit. They differ for characters above U+FFFF: JavaScript's `<` compares code units, which puts those characters before U+E000 to U+FFFF. A JavaScript verifier needs a code-point comparison; the reference ones use `cmpCodePoint` in `web/verify.html` and `veriseal-panel/src/sealcore.ts`.

> **Duplicate keys.** When parsing, a key that appears twice in one object keeps its last value, as the reference does. The canonical form, and so the signature, covers that value only.

[`conformance/parse-cases.json`](conformance/parse-cases.json) has a case for each rule in this section.

## 2. Leaf preimage and leaf hash

For each MCAP message, the leaf preimage is:

```
preimage = b"veriseal-leaf-v1\x00"
         + uint32_big_endian(len(topic_utf8))
         + topic_utf8
         + uint64_big_endian(log_time_ns)
         + payload_bytes
```

where:
- `topic_utf8` is the MCAP topic string encoded as UTF-8
- `log_time_ns` is the MCAP `log_time` field (nanoseconds since Unix epoch, unsigned 64-bit big-endian)
- `payload_bytes` is the raw MCAP message data bytes

The **leaf hash** is (RFC 6962 domain separator `0x00` for leaf nodes):

```
leaf_hash = SHA-256( b"\x00" + preimage )
```

## 3. Merkle tree (RFC 6962 §2.1)

Leaves are sorted ascending by `(log_time_ns, topic_utf8, leaf_hash_hex)` before tree construction. This ordering is normative and recorded in `merkle.ordering`.

The **Merkle Tree Hash (MTH)** is computed recursively:

```
MTH([])     = SHA-256(b"")
MTH([h])    = h                    ← single leaf: root equals the leaf hash (already hashed)
MTH(D[n])   = SHA-256( b"\x01" + MTH(D[:k]) + MTH(D[k:]) )
```

where `k` is the largest power of two strictly less than `n`:

```python
k = 1 << ((n - 1).bit_length() - 1)
```

`b"\x01"` is the RFC 6962 domain separator for internal nodes.

> **Note:** Input leaves are already hashed (the `0x00`-prefixed leaf hashes from §2). `MTH([h])` returns `h` directly without double-hashing.

## 4. Signed payload

The Ed25519 signature covers canonical JSON of the manifest with the `"signature"` and `"anchor"` keys removed:

```python
signed_payload = canonical_json(
    {k: v for k, v in manifest.items() if k not in ("signature", "anchor")}
)
```

This commits to: `schema_version`, `tool_version`, `created_utc`, `source`, `messages`, `hash_alg`, `merkle` (scheme, root, ordering), and all `leaves`.

## 5. Full manifest schema

```jsonc
{
  // Identity
  "schema_version": "veriseal-manifest-v1",   // literal; identifies this spec
  "tool_version": "0.1.1",                     // semver of the sealing tool

  "created_utc": "2026-06-24T04:44:08Z",      // ISO 8601, UTC, second precision, Z suffix

  // Source file
  "source": {
    "filename": "log.mcap",                   // basename of the sealed file
    "format": "mcap",                         // "mcap" | "rosbag1": container the leaves came from
    "sha256": "<64 lower-case hex chars>",    // SHA-256 of raw file bytes
    "size_bytes": 123456                      // byte length of the file (integer)
  },

  // Message summary
  "messages": {
    "count": 42,                              // total message count (integer)
    "log_time_min": 1000000,                  // minimum log_time_ns (integer)
    "log_time_max": 9000000                   // maximum log_time_ns (integer)
  },

  "hash_alg": "SHA-256",                      // hash algorithm used for leaves and Merkle

  // Merkle tree
  "merkle": {
    "scheme": "RFC6962-SHA256",               // identifies the tree construction
    "root": "<64 lower-case hex chars>",      // MTH of all leaves (see §3)
    "ordering": "log_time,topic,leaf_hash asc" // normative leaf sort key
  },

  // Leaf index
  "leaves": [
    {
      "index": 0,                             // 0-based position in sorted leaf order
      "topic": "/pose",                       // MCAP topic string
      "log_time": 1000000,                    // MCAP log_time (nanoseconds, integer)
      "leaf_hash": "<64 lower-case hex chars>" // SHA-256 leaf hash (see §2)
    }
    // … one object per message, sorted by (log_time, topic, leaf_hash) asc
  ],

  // Signature
  "signature": {
    "alg": "Ed25519",                         // signature algorithm
    "public_key": "-----BEGIN PUBLIC KEY-----\n…\n-----END PUBLIC KEY-----\n",
    "value": "<128 lower-case hex chars>"     // 64-byte Ed25519 signature over signed_payload
  },

  // Anchor: null if --no-anchor (see §6)
  "anchor": null
}
```

## 6. Anchor block (OpenTimestamps)

When `--anchor` is used (the default), `"anchor"` is replaced with:

```jsonc
{
  "type": "opentimestamps",
  "commitment_alg": "SHA-256",

  // anchor_digest = SHA-256( canonical_json(manifest WITHOUT "anchor" key) )
  // This commits to the entire signed manifest, including the "signature" field.
  "commits": "<64 lower-case hex chars>",

  // base64-encoded DetachedTimestampFile bytes (OTS binary wire format)
  "ots_base64": "<base64 string>",

  // "pending" → "confirmed" once a Bitcoin block includes the Merkle path
  "status": "pending",

  "submitted_utc": "2026-06-24T04:44:08Z",   // ISO 8601 UTC time of OTS submission

  // Present only when status == "confirmed" (added by `veriseal anchor upgrade`):
  // the Bitcoin block height whose header attests the committed digest.
  "bitcoin_block_height": 812345
}
```

When `status` is `"pending"`, the `bitcoin_block_height` key is absent. `veriseal anchor upgrade` asks the OpenTimestamps calendars whether the proof has been included in a Bitcoin block; if so, it rewrites `ots_base64` with the upgraded proof, sets `status` to `"confirmed"`, and records `bitcoin_block_height`. It sets `"confirmed"` only when the upgraded proof carries a `BitcoinBlockHeaderAttestation`.

**`"confirmed"` is a claim, not evidence.** It records that a calendar supplied a Bitcoin block-header attestation; the `status` and `bitcoin_block_height` fields are unsigned and anyone can edit them. Before treating the sealed time as established, a verifier MUST check the proof itself against the header of the attested Bitcoin block (the proof's result must equal that header's Merkle root), using block data it does not obtain from the seal's holder. A `pending` or unchecked anchor MUST NOT be presented as a verified timestamp.

The reference CLI performs this check with `veriseal verify --check-bitcoin` (implied by `--require-anchor`). For each `BitcoinBlockHeaderAttestation` in the proof, with message `msg` (the result of the proof's operations at that node) and block height `h`:

1. Ask each of two independent block sources (Esplora API: `GET /block-height/{h}`, then `GET /block/{hash}/header`) for the block at `h`. Each must answer; the hash must be 64 lower-case hex characters; the header must be 80 bytes and its double SHA-256, byte-reversed, must equal that hash; and all sources must return the same header. Otherwise the result is *unchecked*.
2. The attestation is *verified* if `msg` equals bytes 36 to 68 of the header (its Merkle root field, in serialized byte order), and *false* otherwise.
3. The anchor's result is the lowest verified height if any; else *false* if any attestation was false; else *unchecked*. The header's time field (bytes 68 to 72, little-endian Unix seconds) is reported as the block time.

Without the check, the CLI reports a Bitcoin attestation as "calendar-attested, not checked against Bitcoin". `--require-anchor` passes only for *verified*.

**Excluded from signed payload.** The `"anchor"` key is removed before computing the Ed25519 signed payload (§4), so the anchor can be updated (e.g., upgraded from `pending` to `confirmed`) without invalidating the signature.

**Informational in verify.** `veriseal verify` reports anchor status separately after the INTACT/TAMPERED verdict; anchor state does not change the exit code unless `--require-anchor` is set.

## 7. Independent verification algorithm

A verifier without the `veriseal` library can verify a sealed manifest as follows:

1. **Parse** `seal.json` as JSON.
2. **Source check (byte-level):** compute `SHA-256(raw_mcap_bytes)` and `len(raw_mcap_bytes)`. Compare against `source.sha256` and `source.size_bytes`. Failure here means the file changed at the byte level (re-mux, rewrite, etc.).
3. **Reconstruct leaves:** for each MCAP message, compute the leaf preimage and leaf hash per §2.
4. **Sort:** sort the recomputed leaves by `(log_time_ns, topic_utf8, leaf_hash_hex)` ascending.
5. **Recompute MTH:** apply the RFC 6962 MTH function per §3 over the sorted leaf hashes.
6. **Merkle check:** recomputed root must equal `merkle.root`.
7. **Signature check:** build `manifest_without_signature_and_anchor` (remove `"signature"` and `"anchor"` keys), serialize as canonical JSON (§1), verify the Ed25519 signature `signature.value` using `signature.public_key` over that payload.
8. **Tamper localisation:** diff the recomputed leaf multiset against the manifest `leaves` array to identify modified/added/removed messages.
9. **Anchor (informational):** recompute `SHA-256(canonical_json(manifest WITHOUT "anchor"))` and compare against `anchor.commits`. Decode `anchor.ots_base64` as a `DetachedTimestampFile` and verify the OTS proof per the [OpenTimestamps specification](https://opentimestamps.org), including checking its Bitcoin attestation against the block header (§6, as `--check-bitcoin` does); without that check, report the anchor as unverified.

### 7.1 Overall verdict (normative)

A seal proves the source file is byte-for-byte unchanged since sealing. The single INTACT verdict therefore requires all of:

- the source check (step 2) passes: the file's bytes match `source.sha256`/`size_bytes`;
- the Merkle check (step 6) passes;
- the signature check (step 7) passes;
- and, when the verifier was given an expected signer key out-of-band, that key matches the manifest's key (see §8).

If any of these fails, the verdict is TAMPERED. This is the same verdict on every surface: the `veriseal verify` exit code (`0` = INTACT with the signer pinned, `3` = INTACT with no key pinned, see §8), the incident-pack report, the standalone web verifier, and (for the checks it can compute) the Foxglove panel. The panel differs only in scope: it never sees the raw file bytes, so it verifies only signature + Merkle root and explicitly labels its pass state "raw file not checked in-panel," directing the reader to `veriseal verify` or the web verifier for byte integrity.

> **Note:** steps 2 to 7 are independent *checks*, and `veriseal verify` reports each one's PASS/FAIL separately so a re-muxed MCAP with byte-identical message payloads is visibly distinguishable (it fails step 2 but passes steps 5 to 7). They are independent in *diagnosis* but not in *verdict*: any failing check makes the overall verdict TAMPERED.

## 8. Signer-key pinning (trust anchoring)

The signature check (step 7) proves only that the manifest was signed by *whoever holds the private key named in the manifest itself*. An attacker who tampers with a log can re-hash it and re-sign it with their own freshly generated key, and step 7 alone will still pass. Authenticity therefore requires pinning the signer's key: comparing the manifest's `signature.public_key` against a key the verifier obtained out-of-band (a fingerprint the sealing party published or handed over separately).

- `veriseal verify --pubkey <key.pem>` pins the key: the raw 32-byte Ed25519 public key from the manifest must equal the raw key of the supplied PEM, or the verdict is TAMPERED.
- When no key is pinned, no authenticity to a real-world identity is established. Verifiers MUST NOT present an unpinned pass as fully verified: the CLI reports "INTACT (signer not pinned)" and exits `3`, not `0`, unless the caller passes `--allow-unpinned`; the browser verifiers render a distinct amber/neutral state ("authenticity not established"; pin the signer's key to go green), never a green VERIFIED.
- The comparison is over the raw key bytes (SPKI/PEM encoding differences do not matter), matching `veriseal verify --pubkey`.
