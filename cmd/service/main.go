package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/solodyagin/outgate-service-template/internal/app"
	"github.com/solodyagin/outgate-service-template/internal/config"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "service:", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) > 1 && os.Args[1] == "serve-milestone" {
		flags := flag.NewFlagSet("service serve-milestone", flag.ContinueOnError)
		name := flags.String("config", "", "provisioned service installation JSON")
		if flags.Parse(os.Args[2:]) != nil || flags.NArg() != 0 || *name == "" {
			return app.ErrMilestone
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return app.RunMilestone(ctx, *name)
	}
	if len(os.Args) > 1 {
		return app.ErrMilestone
	}
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintln(os.Stderr, "service: starting local HTTP server at http://"+config.LocalAddress)
	return app.Run(ctx, cfg)
}
