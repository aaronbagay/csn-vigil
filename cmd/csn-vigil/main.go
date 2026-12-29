// Command csn-vigil runs the workbench: it opens a case file, starts the modules,
// and serves the UI.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"csn-vigil/internal/todo"
)

// config holds the command line flags (docs/srs.md section 6.1).
type config struct {
	CasePath string
	Listen   string
	Scope    []string
	NoOpen   bool
}

func main() {
	cfg, err := parseFlags(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "csn-vigil:", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "csn-vigil:", err)
		os.Exit(1)
	}
}

// parseFlags reads --case, --listen, --scope, and --no-open.
//
// Spec: NFR-UX-01. The defaults are ./csn-vigil-case.db and 127.0.0.1:8443.
//
// TODO:
//   - Use flag.NewFlagSet with flag.ContinueOnError, so that tests can call this.
//   - Split --scope on commas, trim each part, and drop empty ones.
//   - Reject leftover arguments. "--scope a.com, b.com" would otherwise lose b.com.
func parseFlags(args []string) (config, error) {
	panic(todo.NotImplemented("main.parseFlags"))
}

// run connects the packages and blocks until ctx ends.
//
// Spec: docs/architecture.md sections 2 and 6.
//
// TODO, starting up:
//  1. store.Open, bus.New, and bus.SetPersister(store.Apply).
//  2. module.NewScopeGuard with cfg.Scope and the saved store.ScopeRules.
//  3. module.NewRegistry, and Register every module.
//  4. web.New with correlator.ParseManifest. Then Registry.Start and
//     ListenAndServe, and open the browser unless cfg.NoOpen is set.
//
// TODO, shutting down, in this order: the web server, bus.Shutdown with a new 5
// second context (ctx has already ended), then store.Close.
func run(ctx context.Context, cfg config) error {
	panic(todo.NotImplemented("main.run"))
}
