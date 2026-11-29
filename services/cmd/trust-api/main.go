package main

import (
	"context"
	"flag"
	"github.com/JamesOlaitan/epidermis/services/config"
	"github.com/JamesOlaitan/epidermis/services/corebridge"
	"github.com/JamesOlaitan/epidermis/services/httpapi"
	"github.com/JamesOlaitan/epidermis/services/policy"
	"github.com/JamesOlaitan/epidermis/services/storage"
	"github.com/JamesOlaitan/epidermis/services/verifier"
	"log/slog"
	"os"
)

type options struct{ configPath, bridgePath, statePath, listen string }

// main controls startup of the local trust API.
func main() {
	opts := readOptions()
	if err := run(opts); err != nil {
		slog.Error("trust API stopped", "error", err)
		os.Exit(1)
	}
}

// readOptions obtains explicit local service paths.
func readOptions() options {
	var opts options
	flag.StringVar(&opts.configPath, "config", "services/config.local.json", "operator configuration")
	flag.StringVar(&opts.bridgePath, "bridge", "target/release/epidermis-service-bridge", "Rust adapter executable")
	flag.StringVar(&opts.statePath, "state", "services/var/state.json", "local durable state")
	flag.StringVar(&opts.listen, "listen", "127.0.0.1:8080", "loopback listen address")
	flag.Parse()
	return opts
}

// run composes the service process.
func run(opts options) error {
	settings, err := config.Load(opts.configPath)
	if err != nil {
		return err
	}
	core, err := corebridge.New(opts.bridgePath)
	if err != nil {
		return err
	}
	policies, err := policy.New(context.Background(), core, settings.Audience, settings.Policies)
	if err != nil {
		return err
	}
	keys, err := httpapi.NewKeys(os.Getenv("EPIDERMIS_API_TOKEN"), os.Getenv("EPIDERMIS_ADMIN_TOKEN"))
	if err != nil {
		return err
	}
	store, err := storage.OpenFile(opts.statePath, settings.Registry, now)
	if err != nil {
		return err
	}
	defer store.Close()
	service := verifier.New(core, policies, store, settings.Audience, now)
	handler := httpapi.New(service, store, keys, now)
	return serveUntilSignal(opts.listen, handler)
}
