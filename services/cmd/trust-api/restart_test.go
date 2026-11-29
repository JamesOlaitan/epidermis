package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/JamesOlaitan/epidermis/services/config"
	"github.com/JamesOlaitan/epidermis/services/policy"
	"github.com/JamesOlaitan/epidermis/services/protocol"
	"github.com/JamesOlaitan/epidermis/services/registry"
	"github.com/JamesOlaitan/epidermis/services/storage"
)

func TestStartupUsesPersistedTrustInsteadOfExpiredBootstrap(t *testing.T) {
	bridge := os.Getenv("EPIDERMIS_BRIDGE")
	if bridge == "" {
		t.Skip("use make -C services test to run the executable startup regression")
	}
	current := uint64(time.Now().Unix())
	directory := t.TempDir()
	statePath := filepath.Join(directory, "state.json")
	fresh := registry.Snapshot{
		ValidUntil: current + 600,
		Issuers:    []protocol.Issuer{},
		Revoked:    []string{},
	}
	store, err := storage.OpenFile(statePath, fresh, func() uint64 { return current })
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	bootstrap := fresh
	bootstrap.ValidUntil = current - 1
	settings := config.Config{
		Audience: "bank.example",
		Registry: bootstrap,
		Policies: []policy.Definition{{
			ID:         "transfer",
			ActionKind: "bank.transfer",
			TTLSeconds: 60,
			Approval:   protocol.Policy{RequiredClaims: []protocol.Claim{}, MinDistinctApprovers: 1},
		}},
	}
	encoded, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(directory, "config.json")
	if err := os.WriteFile(configPath, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(filepath.Dir(bridge), "..", "trust-api")
	command := exec.Command(executable, "-bridge", bridge, "-config", configPath, "-state", statePath, "-listen", address)
	command.Env = append(os.Environ(),
		"EPIDERMIS_API_TOKEN="+strings.Repeat("a", 32),
		"EPIDERMIS_ADMIN_TOKEN="+strings.Repeat("b", 32))
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	var runError error
	go func() { runError = command.Wait(); close(stopped) }()
	t.Cleanup(func() {
		_ = command.Process.Signal(os.Interrupt)
		select {
		case <-stopped:
		case <-time.After(2 * time.Second):
			_ = command.Process.Kill()
			<-stopped
		}
	})
	client := http.Client{Timeout: 100 * time.Millisecond}
	deadline := time.After(5 * time.Second)
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case <-stopped:
			t.Fatalf("startup failed: %v; %s", runError, output.String())
		case <-deadline:
			t.Fatal("service did not start with fresh persisted trust")
		case <-poll.C:
			response, err := client.Get("http://" + address + "/healthz")
			if err != nil {
				continue
			}
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return
			}
		}
	}
}
