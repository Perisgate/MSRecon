
## Runtime monitoring

Build the Rust executable separately from the Go CLI. Run the example from the repository root.

```bash
cargo build --release --workspace
go run ./examples/monitor -interval 1s -sensitivity 1 -count 15
```

The equivalent Rust command is `target/release/msrecon-monitor 1000 1 15`. Arguments are interval in milliseconds (250 to 3600000), sensitivity (0.1 to 100), and report count (0 streams continuously). Defaults are 1000, 1 and 0. Keep the same process alive to preserve history. The worker writes one JSON object per line on stdout. No server or cgo setup is required.

### Go API

Import `github.com/perisgate/msrecon/pkg/monitor`. With a context and the standard log package, a caller can filter the stream as follows.

```go
err := monitor.Stream(ctx, monitor.Config{
    Binary: "target/release/msrecon-monitor",
    Sensitivity: 2,
}, func(r monitor.Report) error {
    for key, resource := range r.Resources {
        if len(resource.Findings) > 0 || len(resource.Events) > 0 {
            log.Printf("%q domains=%v findings=%v events=%v", key,
                resource.Domains, resource.Findings, resource.Events)
        }
    }
    return nil
})
if err != nil {
    return err
}
```

An empty Binary uses PATH. Zero settings use the defaults. Cancel the context or return an error from the callback to stop. A slow callback can delay sampling. Use the measured elapsed time when comparing reports.

### Reading schema version 1

Each report contains a sample number, Unix timestamp in milliseconds, elapsed seconds, resources, exited processes, affected domains and collection warnings. Each resource includes metrics, findings, events, domains and optional process metadata.

| Resource key | Measurements |
| --- | --- |
| cpu | System CPU percent |
| memory | RAM used in bytes and percent, swap bytes |
| disk/<mount> | Used percent, available bytes, device read/write bytes per second |
| network/<interface> | Receive/transmit bytes and packets per second |
| process | Visible process count, newly seen and disappeared counts per sample |
| process/<pid>/<start time in Unix seconds> | CPU percent, RSS bytes, disk bytes per second, Linux TCP counts, PID, PPID and interpreter indicators |

On Linux the root mount key is `disk//`. Several mounts can share one device. Process CPU uses one logical CPU as 100% and can exceed 100%. Rates are omitted on first observation and counter rollback. An initial internal observation primes counters before sample 1.

The detector uses the previous 8 to 60 observations per metric and resource. An upward spike crosses the median plus max(noise floor, 4 × 1.4826 × median absolute deviation) divided by sensitivity, with division applied to the deviation only. A sustained rise uses half the deviation for three consecutive values relative to the current baseline. Floors are 0.5 CPU percentage points, 0.1 capacity percentage points, 64 KiB for byte gauges, 1 KiB/s, 1 packet/s, 1 TCP socket and 2 processes. System and process CPU, RAM and disk capacity also have an immediate 90% threshold. Higher sensitivity increases false alarms. Baselines adapt to sustained workloads and reset on restart.

Inspect resource-level domains to see which signals share a PID. Report-level affected domains indicate timing only. Interpreter names and options are heuristics. A missing controlling terminal can be normal for services. Raw command arguments and remote endpoints are excluded. Linux TCP counts cover visible established and listening sockets in the monitor's network namespace. Interface traffic cannot be assigned to a PID from these counts. TCP and TTY enrichment are Linux-only. Permissions and platform support can limit metrics, including disk I/O counters that may remain zero. Review warnings and missing fields.

Polling can miss short-lived activity. Disappearance means a process was no longer visible. PID reuse within one second may be ambiguous. A finding is a prompt to investigate. This monitor does not inspect memory contents, capture signals sent between processes or establish malware identity.

### Verification

```bash
cargo test --workspace
cargo build --release --workspace
MSRECON_MONITOR="$PWD/target/release/msrecon-monitor" go test -count=1 ./...
```

The Linux TCP test opens a loopback listener. The optional Linux Go integration test starts a short-lived shell and verifies its lifecycle through the Rust worker.
