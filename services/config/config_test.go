package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadReadsOneKnownConfiguration(t *testing.T) {
	for _, test := range []struct {
		input string
		valid bool
	}{
		{`{"audience":"bank.example","policies":[],"registry":{"revision":0,"valid_until":200,"issuers":[],"revoked":[]}}`, true},
		{`{"audience":"bank.example","unknown":true}`, false},
		{`{} {}`, false},
		{`not json`, false},
	} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(test.input), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); (err == nil) != test.valid {
			t.Fatalf("valid=%v, error=%v", test.valid, err)
		}
	}
}
