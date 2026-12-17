# veriseal

Tamper-evident seals for robot logs. veriseal signs an MCAP or ROS 1 recording so that anyone can later check it hasn't changed, without trusting whoever kept it, and names the exact messages that did change.

- Seal a finished log, or seal while it's being recorded (experimental)
- Check a seal from the command line, a single offline web page, or a Foxglove panel
- An open specification with test files, so anyone can write their own verifier

A seal proves the log hasn't changed since it was sealed, and which key sealed it. It doesn't prove the log is true.

> **Status:** 0.3. `seal`, `verify`, `inspect` and `pack` use the stable v1 seal format. The streaming seal (`veriseal stream`) is experimental and its format may change. Adversarial feedback welcome: [open an issue](https://github.com/kylemaps/veriseal/issues).

![CI](https://github.com/kylemaps/veriseal/actions/workflows/ci.yml/badge.svg) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)

![demo](https://raw.githubusercontent.com/kylemaps/veriseal/main/demo/demo.gif)

## Install

Python 3.10 or newer, which includes the system Python on ROS 2 Humble and later. Not on PyPI yet, so install from GitHub into a virtual environment:

```bash
sudo apt install -y git python3-venv        # Ubuntu; skip if you have them
python3 -m venv ~/.veriseal
source ~/.veriseal/bin/activate             # again in each new terminal
pip install git+https://github.com/kylemaps/veriseal
veriseal --version
```

Or install it once with `pipx install git+https://github.com/kylemaps/veriseal`, which puts `veriseal` on your PATH. To read ROS 1 `.bag` files as well, install `"veriseal[ros1] @ git+https://github.com/kylemaps/veriseal"` instead.

veriseal reads MCAP files. ROS 2 Humble's recorder writes SQLite (`.db3`) by default, which veriseal can't read yet, so record MCAP instead:

```bash
sudo apt install ros-humble-rosbag2-storage-mcap
ros2 bag record -s mcap -o task /topic ...
```

From ROS 2 Iron on, MCAP is the default. For development, see [CONTRIBUTING.md](https://github.com/kylemaps/veriseal/blob/main/CONTRIBUTING.md).

## Quickstart

This runs in a clone of the repo, which has the sample log and the tamper script (`git clone https://github.com/kylemaps/veriseal && cd veriseal`). `python demo/make_sample.py log.mcap` writes the 198-message sample used below. `tests/test_readme_quickstart.py` runs this block on every change: the commands, exit codes and Merkle roots are exact, while file digests vary with the version of the mcap library.

```bash
# Make a signer key, and the public key to share for pinning
veriseal keygen --out signer.key.pem --pub signer.pub.pem

# Seal a log (also timestamps it in Bitcoin through OpenTimestamps; --no-anchor stays offline)
veriseal seal log.mcap --key signer.key.pem --out log.seal.json

# Verify, pinning the signer's key
veriseal verify log.mcap log.seal.json --pubkey signer.pub.pem
# INTACT: signature valid, 198 messages, root 9bfe72f8a52c5ad5...

# Without --pubkey it exits 3: the seal is intact, but anyone could have re-sealed it
veriseal verify log.mcap log.seal.json
# INTACT (signer not pinned): signature valid, 198 messages, root 9bfe72f8a52c5ad5...

# Change one message, then verify again
python demo/tamper.py log.mcap tampered.mcap
veriseal verify tampered.mcap log.seal.json --pubkey signer.pub.pem
# TAMPERED
#   Source digest mismatch
#     expected 79d83f92510271e5...
#     actual   5e73e3ba4abc6267...
#   Merkle root mismatch
#     expected 9bfe72f8a52c5ad5...
#     actual   0816a35ad0908c74...
#   MODIFIED  topic='/pose' log_time=1750032000000000000
```

## What a seal proves

A seal proves that this log matches a seal made by key K at time T. Anyone can check that independently, provided two things hold: the verifier knows and pins the signer's public key (`--pubkey`), and the anchor has been checked against Bitcoin (`--check-bitcoin`). Without `--pubkey`, a tampered log re-sealed with a fresh key still passes. Without a checked anchor, the time rests only on what the sealer (or the calendar) says.

A seal does not prove that the log is a truthful record of what happened. It cannot undo data that was false when it was captured. Integrity ≠ veracity.

Neutrality comes from sealing as early as possible, ideally at capture, and anchoring the manifest in a public append-only log, so that no single party, the custodian included, can backdate or alter it.

> The Merkle root covers message content: each message's topic, log time and payload bytes. `source.sha256` is a separate byte-level check of the whole file, and both must pass for INTACT. A losslessly re-muxed MCAP with identical messages therefore verifies TAMPERED, but with only a source-digest mismatch: no Merkle mismatch and no MODIFIED/ADDED/REMOVED lines, which tells you the messages themselves are unchanged.

## Exit codes

`veriseal verify` exits with:

| Code | Meaning |
|---|---|
| `0` | INTACT, and signed by the key you pinned with `--pubkey` (or you passed `--allow-unpinned`) |
| `1` | TAMPERED, signed by a different key than the pinned one, or `--require-anchor` not met |
| `2` | Error: unreadable log, manifest or key file |
| `3` | INTACT, but no key was pinned. The key inside the manifest was trusted, so a re-seal by anyone with any key would also pass |

Scripts that only care about integrity of their own seals can pass `--allow-unpinned` to turn `3` into `0`. `veriseal pack` exits `0` or `1`; its report says whether the key was pinned.

## Documentation

- [docs/usage.md](https://github.com/kylemaps/veriseal/blob/main/docs/usage.md): signer keys, Bitcoin timestamps, incident windows, evidence packs, auto-sealing, ROS 1 bags, the web verifier and the Foxglove panel
- [docs/streaming.md](https://github.com/kylemaps/veriseal/blob/main/docs/streaming.md): sealing while recording, with a witness (experimental)
- [SPEC-manifest.md](https://github.com/kylemaps/veriseal/blob/main/SPEC-manifest.md) and [SPEC-stream.md](https://github.com/kylemaps/veriseal/blob/main/SPEC-stream.md): the formats, with test files in [`conformance/`](https://github.com/kylemaps/veriseal/tree/main/conformance)
- [bench/](https://github.com/kylemaps/veriseal/tree/main/bench): measuring what sealing costs on a robot, and an attack table

## Stability

- **Seal format v1** (`.seal.json`, [SPEC-manifest.md](https://github.com/kylemaps/veriseal/blob/main/SPEC-manifest.md)) is stable. Seals from earlier releases still verify; the conformance test files were made with 0.1.1 and are checked on every change. A change to how seals verify would get a new `schema_version`.
- **Command line:** command names, options and exit codes are the supported interface. Before 1.0 they can change in a minor release, and every such change is listed under "Breaking" in the [CHANGELOG](https://github.com/kylemaps/veriseal/blob/main/CHANGELOG.md).
- **Streaming seal** (`veriseal stream`, [SPEC-stream.md](https://github.com/kylemaps/veriseal/blob/main/SPEC-stream.md)) is experimental. Its format can change in any release, and older streaming seals may stop verifying.
- **Python API:** `veriseal.seal.seal` and `veriseal.verify.run_verification` can be used from code, but they aren't a stable interface before 1.0.

## How it works

1. Each message is domain-separated and hashed with SHA-256: `SHA-256(b"\x00" + b"veriseal-leaf-v1\x00" + len(topic) + topic + log_time + payload)`.
2. The leaf hashes are sorted by `(log_time, topic, leaf_hash)` and combined into a Merkle root with the [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962) Merkle Tree Hash algorithm. Changing any message's topic, log time or payload changes the root, and the leaf diff pinpoints the affected (topic, log_time) group. Edits outside message content (schemas, attachments, metadata, file layout) leave the root unchanged; only the whole-file SHA-256 (`source.sha256`) catches those, and `verify` checks it too.
3. The manifest (root, all leaves and metadata) is serialized as canonical JSON and signed with Ed25519. The signer's public key is embedded in the manifest.
4. The signed manifest is hashed with SHA-256 and submitted to the public [OpenTimestamps](https://opentimestamps.org) calendars. A Bitcoin block later commits to it. Checked against that block's header, this shows the manifest existed no later than the block, with no trust in the calendars or the sealer. `verify --check-bitcoin` performs that check ([details](https://github.com/kylemaps/veriseal/blob/main/docs/usage.md#opentimestamps-and-bitcoin)).

The `.seal.json` format is fully documented in [SPEC-manifest.md](https://github.com/kylemaps/veriseal/blob/main/SPEC-manifest.md): a conforming verifier needs only that document, the MCAP, and standard crypto libraries.

## Roadmap

- **0.1:** seal, verify, inspect and pack for MCAP and ROS 1 bags; OpenTimestamps anchor with a check against Bitcoin; independent web verifier; Foxglove panel
- **0.2:** experimental streaming seal: heads signed while recording with one-time keys, a witness, a draft spec and test files
- **0.3:** Python 3.10 (ROS 2 Humble's system Python); streaming seal hardened against power loss and restarts; canonical JSON specified rule by rule
- **Next:** settle the streaming format against measurements on robot hardware; publish to PyPI; smaller seal files with per-message proofs; ROS 2 SQLite (`.db3`) input; RFC 3161 or Sigstore/Rekor timestamps

## Contributing

See [CONTRIBUTING.md](https://github.com/kylemaps/veriseal/blob/main/CONTRIBUTING.md). Report security problems privately, as described in [SECURITY.md](https://github.com/kylemaps/veriseal/blob/main/SECURITY.md).

## License

Apache-2.0 © Kyle Mapue
