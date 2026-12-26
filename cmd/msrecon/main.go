package main

import (
	"os"

	"github.com/perisgate/msrecon/pkg/banner"
)

func main() {
	banner.PrintBanner()
	if err := banner.RootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}
