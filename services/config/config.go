// Package config loads operator-controlled service settings.
package config

import (
	"encoding/json"
	"github.com/JamesOlaitan/epidermis/services/policy"
	"github.com/JamesOlaitan/epidermis/services/protocol"
	"github.com/JamesOlaitan/epidermis/services/registry"
	"io"
	"os"
)

type Config struct {
	Audience string              `json:"audience"`
	Policies []policy.Definition `json:"policies"`
	Registry registry.Snapshot   `json:"registry"`
}

// Load reads exactly one operator configuration object.
func Load(path string) (Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return Config{}, err
	}
	if info.Size() > protocol.MaxJSONBytes {
		return Config{}, io.ErrShortBuffer
	}
	decoder := json.NewDecoder(io.LimitReader(file, protocol.MaxJSONBytes))
	decoder.DisallowUnknownFields()
	var config Config
	if err := decoder.Decode(&config); err != nil {
		return Config{}, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return Config{}, io.ErrUnexpectedEOF
	}
	return config, nil
}
