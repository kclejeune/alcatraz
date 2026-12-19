package main

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	cellcli "github.com/kclejeune/alcatraz/internal/cli/cell"
	wardencli "github.com/kclejeune/alcatraz/internal/cli/warden"
)

var version = "dev"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(logger)

	root := &cobra.Command{
		Use:          "alcatraz",
		Short:        "Alcatraz userspace overlay proxy cell and Kubernetes controller",
		SilenceUsage: true,
	}
	root.AddCommand(
		cellcli.NewCommand(version, logger),
		wardencli.NewCommand(version),
		&cobra.Command{
			Use:   "version",
			Short: "Print alcatraz version",
			Run:   func(_ *cobra.Command, _ []string) { fmt.Println(version) },
		},
	)

	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}
