package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/perisgate/msrecon/pkg/monitor"
)

func main() {
	var c monitor.Config
	flag.StringVar(&c.Binary, "binary", "target/release/msrecon-monitor", "Rust monitor executable")
	flag.DurationVar(&c.Interval, "interval", time.Second, "sampling interval")
	flag.Float64Var(&c.Sensitivity, "sensitivity", 1, "higher values detect smaller deviations")
	flag.Uint64Var(&c.Count, "count", 0, "number of reports, zero for continuous")
	flag.Parse()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	enc := json.NewEncoder(os.Stdout)
	err := monitor.Stream(ctx, c, func(r monitor.Report) error { return enc.Encode(r) })
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}
