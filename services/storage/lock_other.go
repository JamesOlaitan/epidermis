//go:build !darwin && !linux

package storage

import (
	"errors"
	"os"
)

// lockFile rejects platforms without this local adapter's locking implementation.
func lockFile(_ string) (*os.File, error) {
	return nil, errors.New("file storage currently requires macOS or Linux")
}
