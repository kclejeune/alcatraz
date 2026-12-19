package main

import (
	"os"

	wardencli "github.com/kclejeune/alcatraz/internal/cli/warden"
)

var version = "dev"

func main() {
	if err := wardencli.NewCommand(version).Execute(); err != nil {
		os.Exit(1)
	}
}
