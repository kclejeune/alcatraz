package main

import (
	"log/slog"
	"os"

	cellcli "github.com/kclejeune/alcatraz/internal/cli/cell"
)

var version = "dev"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(logger)

	if err := cellcli.NewCommand(version, logger).Execute(); err != nil {
		os.Exit(1)
	}
}
