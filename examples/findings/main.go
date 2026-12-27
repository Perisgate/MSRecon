package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/perisgate/msrecon/pkg/monitor"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	err := monitor.Stream(ctx, monitor.Config{
		Binary:      "target/release/msrecon-monitor",
		Interval:    time.Second,
		Sensitivity: 2,
	}, func(r monitor.Report) error {
		for key, resource := range r.Resources {
			if len(resource.Findings) > 0 {
				fmt.Println(key, resource.Findings)
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}
