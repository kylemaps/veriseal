# Streaming seal (experimental)

`veriseal seal` signs a finished log, so everything before that moment rests on the computer staying honest until then. The streaming seal signs while the log is being recorded: once per second it signs a head with a key that is then erased, and it can send each head to a witness on another machine. Someone who takes over the recorder later cannot re-sign the earlier seconds.

The format is a draft and can change in any release.

```bash
# on another machine: make the witness's key once, then keep each head and sign a receipt
veriseal keygen --out witness.key.pem --pub witness.pub.pem
veriseal stream witness --key witness.key.pem --store witness.jsonl --host 0.0.0.0 --port 8787

# beside the recorder, with a copy of witness.pub.pem: follow its MCAP file as it grows
ros2 bag record -s mcap --storage-preset-profile fastwrite -o task /topics ...
veriseal stream seal task/task_0.mcap --out-dir sealed \
    --witness http://WITNESS:8787 --witness-pub witness.pub.pem

# afterwards: exit 0 = matches, 1 = does not, 2 = matches but sealed late
veriseal stream verify task/task_0.mcap --out-dir sealed
```

Record with `--storage-preset-profile fastwrite`. The recorder's default settings write the file in chunks, which delays each head. In tests with the real ROS 2 recorder in Docker (not yet on robot hardware), heads were signed about 0.15 s after their epoch ended with fastwrite, and up to about 3 s after with the default chunks.

The sealer follows a recording that the recorder splits into several files, and the seal stays valid when the file is rewritten in another order or compression. Before signing each head, it makes sure the recording is on disk, so a power cut can't leave heads for data that was never written. Windows refuses this for a file opened read-only; the sealer counts those cases in `stats.json`.

- [SPEC-stream.md](../SPEC-stream.md): the format.
- [`conformance/stream/`](../conformance): test files, and a second verifier written from the specification alone.
- [`bench/`](../bench): tools that measure its cost and test it against attacks, and [RUNS.md](../bench/RUNS.md), a step-by-step runbook for measuring it on a robot.
