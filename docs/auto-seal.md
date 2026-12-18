# Auto-sealing every recording

Add one step to your recording workflow and every log is sealed the moment it finishes.
The pattern is always the same: record, then run `veriseal seal` with a persistent signer key.

## 1. Make a signer key once

Generate one Ed25519 key and reuse it for every recording, so all your seals share one signer
identity that others can pin:

```bash
mkdir -p ~/.veriseal
veriseal keygen --out ~/.veriseal/signer.key.pem --pub ~/.veriseal/signer.pub.pem
```

`keygen` creates `signer.key.pem` readable by your user only. Keep it secret, and outside the
folders you record logs to or share, so copying a log folder never copies the key. To encrypt it,
add `--key-passphrase-env VAR` to `keygen` and to every `seal` (the passphrase is read from that
environment variable). Hand `signer.pub.pem` to anyone who needs to verify your logs
(see [Pinning](#4-pinning-the-signer), below). Losing the key does not compromise past seals,
but you cannot produce new seals under the same identity without it.

## 2. Post-record one-liner (bash)

Wrap `ros2 bag record` so the bag is sealed as soon as you stop it (Ctrl-C):

```bash
record_and_seal() {
  local name="$1"; shift
  ros2 bag record --storage mcap -o "$name" "$@"      # writes ./$name/${name}_0.mcap
  for f in "$name"/*.mcap; do
    veriseal seal "$f" --key ~/.veriseal/signer.key.pem --out "$f.seal.json"
  done
}

# usage:
record_and_seal drive /pose /status /tf
```

Every `*.mcap` the recorder produced now has a matching `*.mcap.seal.json` beside it.

## 3. ROS 2 launch integration

To seal automatically inside a launch file, run the seal step on the recorder's exit:

```python
# auto_seal.launch.py
from launch import LaunchDescription
from launch.actions import ExecuteProcess, RegisterEventHandler
from launch.event_handlers import OnProcessExit

SEAL = (
    "for f in drive/*.mcap; do "
    'veriseal seal "$f" --key ~/.veriseal/signer.key.pem --out "$f.seal.json"; '
    "done"
)


def generate_launch_description():
    record = ExecuteProcess(
        cmd=["ros2", "bag", "record", "--storage", "mcap", "-o", "drive", "/pose", "/status"],
        output="screen",
    )
    seal = ExecuteProcess(cmd=["bash", "-c", SEAL], output="screen")
    return LaunchDescription(
        [
            record,
            RegisterEventHandler(OnProcessExit(target_action=record, on_exit=[seal])),
        ]
    )
```

When recording stops, the seal runs against the finished file(s).

## 4. Pinning the signer

The seal proves a log matches a seal made by your key. For that to mean anything to a third
party, they must know the key is yours, so give them `signer.pub.pem` out-of-band (separately from
the manifest) and have them pin it:

```bash
veriseal verify drive/drive_0.mcap drive/drive_0.mcap.seal.json --pubkey signer.pub.pem
```

Without `--pubkey`, a re-seal with a different key would also pass, which is why `verify` then
exits 3 instead of 0.

## Notes

- These snippets seal the finished file, so the sealed bytes are the final recording.
- `veriseal seal` submits the manifest's digest to OpenTimestamps by default, which needs network
  access; add `--no-anchor` on offline or air-gapped rigs. An anchored seal starts out pending:
  run [`veriseal anchor upgrade`](usage.md#opentimestamps-and-bitcoin) a few hours later to fetch
  its Bitcoin attestation.
- `veriseal seal` works the same on a ROS 1 `.bag` once the `ros1` extra is installed; see
  [ros1.md](ros1.md).
- A seal proves the log is unchanged since sealing and was signed by your key. It does not prove
  the log's contents are true; see [what a seal proves](../README.md#what-a-seal-proves).
