# veriseal conformance vectors

Test vectors for anyone writing an independent verifier against
[SPEC-manifest.md](../SPEC-manifest.md). A conforming implementation needs only that
document, these files, and standard SHA-256 and Ed25519 libraries; it does not need this
codebase.

Every vector here is exercised in CI, by
[`tests/test_conformance_vectors.py`](../tests/test_conformance_vectors.py),
[`tests/test_web_verifier_hardening.py`](../tests/test_web_verifier_hardening.py) and
[`tests/test_check_bitcoin.py`](../tests/test_check_bitcoin.py), so the expected results below
cannot drift from what the tool does.

## Vectors

| Files | Format | Expected result |
|---|---|---|
| `sample_ros1.mcap` + `sample_ros1.seal.json` | MCAP | INTACT: all checks pass |
| `sample_ros1.tampered.mcap` + `sample_ros1.seal.json` | MCAP | TAMPERED (see below) |
| `sample.bag` + `sample.bag.seal.json` + `sample.bag.pub.pem` | ROS 1 bag | INTACT, including a signer-key pin |
| `parse-cases.json` | manifest text | each text's canonical JSON, or rejection (`null`) |
| `bitcoin-check.json` | OpenTimestamps proof + Bitcoin block header | the proof verifies against the header |

### `sample_ros1.mcap`: the INTACT vector

10 messages across `/pose` and `/status`.

```
source.sha256   f8e502bce22c7130ccd70aaadef1e651a72296b93a7be9ace6c665e9993d1651
source.size     4563 bytes
merkle.root     9a75174f04a956e947427887468f63381b3914cafbc3f83b052620a2bc04a581
```

This manifest is byte-identical to `veriseal-panel/test/fixtures/sample.seal.json`, and both
JavaScript verifiers test against its root. If your implementation reproduces
`9a75174f…` from these leaves, your canonical JSON, leaf preimage, leaf hash, sort
order, and RFC 6962 tree all agree with the reference.

Two of its properties are deliberate:

- `tool_version` is `0.1.1.dev0` and `source.format` is absent. This manifest
  predates the `source.format` field, so it doubles as a backward-compatibility
  vector: a verifier MUST accept a `veriseal-manifest-v1` manifest with no
  `source.format` key.
- `anchor` is `null`. Anchoring is not required for a valid seal.

### `sample_ros1.tampered.mcap`: the TAMPERED vector

The same log with one message altered. Verified against the *unmodified*
`sample_ros1.seal.json`, a conforming verifier MUST report all three of:

```
source digest mismatch   actual a7b48a5f36b30967…  (expected f8e502bc…)
merkle root mismatch     actual 8095f522ea7eb07d…  (expected 9a75174f…)
modified message         topic='/status'  log_time=1700000000200000000
```

The third line is the localisation requirement in SPEC §7 step 8: a conforming verifier
must name the message that changed.

### `sample.bag`: the ROS 1 and key-pinning vector

The same 10 messages in a ROS 1 bag. The leaf triples `(topic, log_time, payload)` do not
depend on the container (SPEC §2).

```
source.format   rosbag1
source.sha256   cbe8c5d07b6b9f60…
merkle.root     0ea10129c602fb8f16edd2692117cbb9d52381c916224b758785e3b16be9208b
```

Unlike the MCAP vector, this one ships `sample.bag.pub.pem` so you can exercise
signer-key pinning (SPEC §8), the check that separates "signed by somebody" from
"signed by this key". Without a pinned key a verifier MUST NOT present the result as
fully verified.

This vector is reproducible: it was sealed with a published, deterministic test key and a
fixed timestamp.

```python
SEED = bytes(range(32))  # 00 01 02 … 1f
key = Ed25519PrivateKey.from_private_bytes(SEED)
time = datetime(2026, 7, 20, 12, 0, 0, tzinfo=timezone.utc)
```

> The seed is a test constant, published on purpose, following the convention of the
> Ed25519 test vectors in RFC 8032. It exists so anyone can regenerate this vector and
> get byte-identical output. It protects nothing and must never be used to seal anything
> real. The private key for the MCAP vector is deliberately not in this repository.

### `parse-cases.json`: parsing like the reference

Checks a verifier's JSON parsing against SPEC-manifest.md §1. Numbers with a fraction or
exponent (such as `1.7e18`) and lone surrogates must be rejected, and large integers kept
exact. The Python reference, the web verifier and the Foxglove panel are all tested against it.

### `bitcoin-check.json`: the Bitcoin check

Checks the Bitcoin step of SPEC-manifest.md §6. It holds a real proof from the public
OpenTimestamps calendars for the SHA-256 of a short message, and the 80-byte header of the
block the proof names (block 974347, as served by mempool.space and blockstream.info). Running
the proof's operations from the digest must give that header's Merkle root (bytes 36 to 68), and
the header must hash to `block_hash`. Changing any bit of the header's Merkle root must make
the check fail.

## Checking your implementation

```bash
veriseal verify conformance/sample_ros1.mcap          conformance/sample_ros1.seal.json \
    --allow-unpinned                                                                         # INTACT
veriseal verify conformance/sample_ros1.tampered.mcap conformance/sample_ros1.seal.json      # TAMPERED
veriseal verify conformance/sample.bag conformance/sample.bag.seal.json \
    --pubkey conformance/sample.bag.pub.pem                                                  # INTACT, pinned
```

Reading the ROS 1 vector needs the optional reader: in a clone, `pip install -e ".[ros1]"`.

## What these vectors do not cover

Passing them is not full conformance. They leave out:

- A seal with an embedded anchor. Every seal vector here has `anchor: null`;
  `bitcoin-check.json` covers the Bitcoin step on its own, but no vector takes an anchored
  seal through SPEC §6 and §7 step 9 end to end.
- Scale. The vectors have ten messages. The multi-level Merkle guard lives separately in
  `veriseal-panel/test/fixtures/large-leaves.json` (1,237 leaves) and is not wired in
  here.
- Astral-plane topic names in a whole seal. `parse-cases.json` pins code-point key order
  above U+FFFF, and the panel and web verifier tests pin topic order in the Merkle tree, but no seal vector
  has such a topic.
- Unknown schema versions. There is no vector for how a verifier should treat a
  `schema_version` it does not recognise, because the spec does not yet say.

## Streaming seal vectors

[`stream/`](stream/) holds vectors for the draft streaming format in
[SPEC-stream.md](../SPEC-stream.md). Each case is a log and a seal folder (`start.json`,
`keys.json`, `heads.jsonl`, `leaves.bin`), with one-second epochs.

| Log | Seal folder | Expected verdict |
|---|---|---|
| `log.mcap` | `sealed/` | OK: 40 messages, 4 heads |
| `log.reordered.mcap` | `sealed/` | OK: the same messages written in another order |
| `log.tampered.mcap` | `sealed/` | FAILED: one payload changed in epoch 1 |
| `log.missing.mcap` | `sealed/` | FAILED: one message removed from epoch 1 |
| `late.mcap` | `late-sealed/` | LATE: two messages sealed late, one by 100 ms (exactly the default limit) and one by 2.6 s |
| `late.mcap` | `late-sealed/`, limit 3000 ms | OK |
| `late.mcap` | `sealed/` | OK: it holds the same messages as `log.mcap` |

`log.mcap` has two messages with the same log time, which tests the tie-break in the order
rule. The keys come from fixed seeds and are public: never use them for anything else.

[`check_stream.py`](check_stream.py) is a second verifier written from the specification
alone. It imports nothing from veriseal.
[`tests/test_conformance_stream.py`](../tests/test_conformance_stream.py) runs it and the
reference verifier on every case and requires the same verdict from both.
[`make_stream_vectors.py`](make_stream_vectors.py) rebuilds the vectors, and the same test
checks that the seal files come out byte for byte the same.

```bash
python conformance/check_stream.py conformance/stream/log.mcap conformance/stream/sealed
```
