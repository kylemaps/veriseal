# Changelog

## Unreleased (0.3.0)

### Breaking (experimental streaming seal only)

- Each start record names the previous segment's last head in `prev_segment` (64 zeros for segment 0), and the verifier checks it, so a restart can't be prepared in advance. Streaming seals made with 0.2.0 do not verify. `conformance/stream/` is rebuilt.
- The witness keeps the first start record for each task, executor and segment, and refuses and keeps a different one as a conflict. A head older than the newest one is still refused, but kept and counted as witnessed.
- `veriseal stream seal` without `--task` gives each run its own task id, instead of a fixed one.

The v1 seal format and the `seal`, `verify`, `inspect` and `pack` commands are unchanged.

### Changed

- `veriseal stream seal` makes the recorder's file durable before signing each head, and reports the syncs in `stats.json`.
- Python 3.10 is supported, so veriseal installs on the system Python of ROS 2 Humble (Ubuntu 22.04) without a second interpreter. CI tests 3.10 to 3.13. `bench/RUNS.md` and the replay image use the system Python.

### Fixed

- A heads file whose last line was cut off by a power loss now reads as an interrupted segment instead of an error.
- The package metadata no longer lists an email address that receives no mail.

### Security

- Web verifier and Foxglove panel: object keys and topics are compared by Unicode code point, as the Python reference does. Before, the three verifiers could disagree on a seal with a key or topic above U+FFFF (an emoji, for example): it failed in the browser and the panel while passing in Python.

### Documentation

- `SPEC-manifest.md` §1 spells out canonical JSON rule by rule (escaping, key order, integers), so it can be implemented without Python. `conformance/parse-cases.json` gains a case for each rule.
- The README is shorter: a five-step quickstart, what a seal proves, exit codes and a stability policy. Signer keys, Bitcoin timestamps, `inspect`, `pack`, ROS 1 bags and the two install-free verifiers moved to `docs/usage.md`, and the streaming seal to `docs/streaming.md`.
- `CODE_OF_CONDUCT.md`, `CITATION.cff`, issue and pull request templates, and monthly Dependabot updates.
- `demo/tamper.py INPUT OUTPUT` tampers with any log, not just the bundled sample.

### Release

- A tag such as `v0.3.0` builds the package, records signed build provenance for the files (check it with `gh attestation verify FILE --repo kylemaps/veriseal`), and opens a draft GitHub release. Publishing to PyPI is a separate manual step.

## 0.2.0 (2026-11-11)

### Breaking

- `veriseal seal` needs a signer key: `--key PATH` for an existing key, or `--new-key PATH` to create one. It never creates or overwrites a key on its own any more. Library: `seal(path, key_path=...)` or `seal(path, new_key_path=...)`.
- `veriseal verify` exits `3`, not `0`, when the log is INTACT but no key was pinned with `--pubkey`. Pass `--allow-unpinned` to get `0` in that case. Scripts that treat any non-zero exit as tampering should pin the key or pass the flag. Exit codes are listed in the README.
- `--require-anchor` now passes only for an anchor verified against a Bitcoin block, and so needs the network.

### Added

- `verify --check-bitcoin` and `pack --check-bitcoin`: check the anchor's Bitcoin attestation against the block header, fetched from mempool.space and blockstream.info, which must agree. The result is "verified against Bitcoin" (with block hash and time), "FALSE" (the block doesn't contain the proof) or "could not check" (with the reason).
- `bench/measure.py`: measures what sealing costs on a given computer (time, CPU, peak memory, and energy where a power sensor exists: Jetson, Raspberry Pi 5, Intel RAPL, battery). See `bench/README.md`.
- Experimental streaming seal (`veriseal.stream`): signs a head for each epoch of a log while it is being recorded, with a one-time key per epoch that is erased after use. Not covered by `SPEC-manifest.md` yet, and its format may change.
- `python -m veriseal.tail seal|verify`: seals a recorder's MCAP file as it grows, and checks the result.
- `python -m veriseal.witness`: a small HTTP witness that stores each head it is sent and returns a signed receipt.
- `bench/`: `window.py` (how long a change could go unnoticed), `attacks.py` (attack table against the real verifiers), `memory_dump.py` (are erased keys gone from memory), `live_replay.py` (cost of sealing beside the ROS 2 recorder) and `ros2_replay/` (Docker harness). `bench/RUNS.md` is a step-by-step runbook.
- `python -m veriseal.tail` follows a recording the recorder splits into several files (`name_0.mcap`, `name_1.mcap`, ...). `verify` exits `2` and prints LATE when the log matches every head but some messages were sealed longer after their times than `--max-lag-ms` allows.
- `SPEC-stream.md`: draft specification of the streaming seal.
- `veriseal stream seal`, `veriseal stream verify` and `veriseal stream witness`: the streaming seal from the main command.
- `conformance/stream/`: test files for the streaming format, with `conformance/check_stream.py`, a second verifier written from the specification alone.
- `bench/`: `window.py --head-delay`, `plot_window.py` (SVG chart of the windows), two baseline columns in `attacks.py`, and `chain_baseline.py` with `measure.py --chain-baseline`.
- `CONTRIBUTING.md` and `SECURITY.md`.
- `veriseal --version`.
- `--key-passphrase-env VAR`: `keygen` encrypts the new key with the passphrase in environment variable `VAR`, and `seal` uses it to decrypt the key.

### Changed

- `seal` and `verify` hash each message as they read it instead of loading the whole log first, so memory no longer grows with the log's size: sealing a 1 GB camera log peaks at 74 MB instead of 1 GB, and runs about 2.5 times faster. Output is byte-for-byte unchanged.
- The `seal` summary always states the anchor: pending, none (`--no-anchor`), or UNANCHORED when OpenTimestamps could not be reached (before, that was a single warning line).
- Private keys from `keygen` and `seal --new-key` are created readable by their owner only (mode 0600), and an existing file is never replaced (`keygen --force` still replaces one on purpose).

### Security

- Web verifier: a seal file could inject HTML and run script in the page (for example through `messages.count` or `source.size_bytes`). The page now builds its content with text only and ships a Content-Security-Policy that allows only its own inline script and style.
- Web verifier and Foxglove panel: a manifest with a float such as `1.7e18` was read as an integer and could pass, although the Python verifier rejects it. Both now parse as strictly as Python; the cases are in `conformance/parse-cases.json`.

### Fixed

- A Bitcoin attestation that hasn't been checked against Bitcoin is reported as "calendar-attested, not checked against Bitcoin", never as confirmed, in `verify`, the pack report and the web verifier.
- Documentation now says what the Merkle root, the file hash and the pack each cover.
- The test suite fails any test that opens a network connection.
- Dependency caps raised to tested versions: cryptography <50, typer <0.27, rich <16.
