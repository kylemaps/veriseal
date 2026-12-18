# Using veriseal

The [README](../README.md) covers sealing and verifying. This page covers the rest: signer keys,
Bitcoin timestamps, incident windows, evidence packs, other log formats, and the two
verifiers that need no install.

- [Signer keys](#signer-keys)
- [OpenTimestamps and Bitcoin](#opentimestamps-and-bitcoin)
- [Inspecting an incident window](#inspecting-an-incident-window)
- [Evidence pack](#evidence-pack)
- [Auto-sealing every recording](#auto-sealing-every-recording)
- [ROS 1 bags and other formats](#ros-1-bags-and-other-formats)
- [Web verifier](#web-verifier)
- [Foxglove panel](#foxglove-panel)
- [Verdicts in each verifier](#verdicts-in-each-verifier)

## Signer keys

`veriseal keygen` and `seal --new-key` create the private key readable by its owner only (mode 0600; on Windows the folder's permissions apply), and never overwrite an existing file (`keygen --force` replaces one on purpose). To encrypt the key, put a passphrase in an environment variable and name the variable with `--key-passphrase-env`, for both commands:

```bash
veriseal keygen --out signer.key.pem --pub signer.pub.pem --key-passphrase-env SIGNER_PASS
veriseal seal log.mcap --key signer.key.pem --key-passphrase-env SIGNER_PASS
```

Whoever holds the private key can seal anything in your name. Keep it out of the folders where logs are recorded, packed or shared, so copying evidence never copies the key.

## OpenTimestamps and Bitcoin

By default, `veriseal seal` submits the signed manifest's digest to public [OpenTimestamps](https://opentimestamps.org) calendar servers. The embedded proof starts as `status: "pending"`. Once a Bitcoin block includes the calendar's commitment (typically a few hours later), `veriseal anchor upgrade log.seal.json` fetches the Bitcoin attestation from the calendars and records it in place (`status` -> `confirmed`, block height recorded). The anchor is excluded from the signed payload, so this never invalidates the signature.

An OpenTimestamps proof is a chain of SHA-256 steps from the manifest's digest to the Merkle root in one Bitcoin block header. Checked against that header, it shows the manifest existed no later than that block, without trusting the calendars, the sealer or veriseal. Unchecked, it is only the calendar's claim, and `verify` reports it as "calendar-attested, not checked against Bitcoin".

`veriseal verify --check-bitcoin` does the check. It fetches the header of the block the proof names from two independent block explorers ([mempool.space](https://mempool.space) and [blockstream.info](https://blockstream.info)), requires both to return the same header and the header to hash to the block hash they report, then compares the header's Merkle root with what the proof computes. That relies on the two explorers not both serving the same fake block. To rely on nobody, check the proof (`veriseal pack` writes it out as `anchor.ots`) with the OpenTimestamps client and your own Bitcoin node.

`veriseal verify` reports the anchor for information only. It doesn't change the INTACT/TAMPERED verdict or the exit code unless `--require-anchor` is set. Without `--check-bitcoin` it stays offline:

```
INTACT: signature valid, 198 messages, root 9bfe72f8a52c5ad5...
  Source file unchanged (SHA-256 79d83f92510271e5...)
  Anchor: calendar-attested, Bitcoin block #812345 (not checked against Bitcoin; add --check-bitcoin)
```

With `--check-bitcoin`:

```
  Anchor: verified against Bitcoin, block #812345 (2023-10-15 17:24 UTC)
    The manifest existed no later than this block. Header from mempool.space and blockstream.info:
    block hash 00000000000000000000be714343a77f56af9599d8f477e8d0b00a617a7ba85f
```

The block time is set by the miner; Bitcoin's rules keep it within about two hours of real time. If the block doesn't contain the proof, the anchor is reported as FALSE (forged or corrupted). If an explorer can't be reached or the two disagree, it stays calendar-attested and the reason is printed. `veriseal pack --check-bitcoin` records the same result in the pack's `report.txt`.

Skip anchoring for offline workflows or CI:

```bash
veriseal seal log.mcap --key signer.key.pem --no-anchor
```

`--require-anchor` fails unless the anchor commits to this manifest and is verified against a Bitcoin block. It implies `--check-bitcoin`, so it needs the network. A missing or pending anchor fails it, and so does an unreachable or disagreeing explorer:

```bash
veriseal verify log.mcap log.seal.json --pubkey signer.pub.pem --require-anchor
```

## Inspecting an incident window

Print the messages in a time window (ISO-8601 or nanoseconds since epoch) and write them to a new MCAP that opens in Foxglove Studio. The file is `<name>.incident.mcap` unless you pass `--out`:

```bash
veriseal inspect log.mcap --from 2025-06-16T00:00:01Z --to 2025-06-16T00:00:04Z --topic /pose
veriseal inspect log.mcap --from 2025-06-16T00:00:01Z --to 2025-06-16T00:00:04Z --out incident.mcap
```

The window export is MCAP only.

## Evidence pack

`veriseal pack` builds an evidence package to keep with an already-sealed log. It holds the manifest, a plain-English verification report, the OpenTimestamps proof if there is one (with its state: pending, calendar-attested, or verified against Bitcoin when you pass `--check-bitcoin`), an offline copy of the [web verifier](#web-verifier) and a cover sheet that says what the seal proves and what it does not. The log itself is not copied in, so keep the two together. The report comes from the same verification code as `veriseal verify`.

```bash
veriseal pack log.mcap log.seal.json --out incident-pack/        # a directory
veriseal pack log.mcap log.seal.json --out incident-pack --zip    # a single .zip to hand off
```

The pack makes a log's integrity independently checkable, which helps with disclosure duties such as those in the EU Product Liability Directive (2024/2853) or Article 73 of the AI Act. It never asserts that the log's contents are true, and it doesn't satisfy any regulation by itself.

## Auto-sealing every recording

To seal each recording as soon as it finishes, run `veriseal seal` with one persistent key when the recorder exits. [auto-seal.md](auto-seal.md) has a shell function and a launch-file example.

## ROS 1 bags and other formats

veriseal hashes `(topic, log_time, payload)` message triples, which aren't MCAP-specific. It seals MCAP natively and ROS 1 `.bag` files directly via the optional `rosbags` reader (pure Python, no ROS install): install the `ros1` extra (see [ros1.md](ros1.md)), then `veriseal seal drive.bag ...`. `seal`, `verify`, and `pack` work the same across formats (the manifest records `source.format`); `inspect`'s window export is MCAP-only. See [ros1.md](ros1.md).

## Web verifier

[`web/verify.html`](../web/verify.html) lets someone who trusts neither the operator nor veriseal check a seal. It is a single page: drop in an `.mcap` and its `.seal.json`, and it recomputes the Ed25519 signature, the RFC 6962 Merkle root and the SHA-256 file digest in the browser (WebCrypto; the page makes no network calls and uploads nothing). For a green VERIFIED you also paste the signer's public key, obtained out-of-band, and the page pins it. Without a pinned key the result stays amber, because the embedded key alone says nothing about who signed. Open the file locally or host it on any static server; nothing needs installing.

## Foxglove panel

[`veriseal-panel/`](../veriseal-panel) is a [Foxglove Studio](https://foxglove.dev) extension that checks a seal without leaving Foxglove. Open a log and load its `.seal.json`; the panel checks the signature and Merkle root against the signer's Ed25519 key and shows a badge: SIGNER VERIFIED (when you pin the signer's key), AUTHENTICITY NOT ESTABLISHED (signature and Merkle root valid, no key pinned), MANIFEST INVALID, or CANNOT CHECK if the seal file can't be read. A panel only sees decoded messages, never the raw file bytes, so whole-file integrity stays with the CLI and the web verifier. The panel's verification core uses the same logic as the web verifier and is tested against the Python reference.

## Verdicts in each verifier

| Situation | `veriseal verify` | Web verifier | Foxglove panel |
|---|---|---|---|
| Unchanged, signed by the pinned key | INTACT, exit 0 | VERIFIED | SIGNER VERIFIED |
| Unchanged, no key pinned | INTACT (signer not pinned), exit 3 | AUTHENTICITY NOT ESTABLISHED | AUTHENTICITY NOT ESTABLISHED |
| Signed by a different key than the pinned one | TAMPERED (signer key mismatch), exit 1 | SIGNER MISMATCH | MANIFEST INVALID |
| Seal file edited | TAMPERED, exit 1 | TAMPERED | MANIFEST INVALID |
| Log changed, seal file untouched | TAMPERED, exit 1 | TAMPERED | not detected: the panel never sees the file's bytes |
| Seal file unreadable | Error, exit 2 | Not a valid seal | CANNOT CHECK |
