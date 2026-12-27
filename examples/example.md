
# Command for testing the monitor

## Build rust first
```
cargo build --release --workspace
```

and then run the monitor example with:
```bash
go run ./examples/monitor -interval 1s -sensitivity 2
```

And for testing the scanner more detailed:

```bash
go run ./examples/monitor -interval 250ms -sensitivity 5
``` 

## Show only findings

Run [the filtered example](findings/main.go) from the repository root after building Rust. It prints only resources with findings. A quiet interval produces no output. Press Ctrl+C to stop.

```bash
go run ./examples/findings
```
