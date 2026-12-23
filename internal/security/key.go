package security

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"airlock/internal/config"
)

// StepupKeySize is the exact CSPRNG byte length of <AIRLOCK_HOME>/run/stepup.key.
const StepupKeySize = 32

// ErrInvalidStepupKey indicates stepup.key failed symlink, permission (0600), or 32-byte length validation.
var ErrInvalidStepupKey = errors.New("invalid stepup.key")

// EnsureStepupKey loads an existing valid 32-byte 0600 stepup.key or atomically creates one using CSPRNG bytes.
func EnsureStepupKey(keyPath string) ([]byte, error) {
	runDir := filepath.Dir(keyPath)
	if err := config.EnsurePrivateDir(runDir); err != nil {
		return nil, err
	}

	st, err := os.Lstat(keyPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: lstat %s: %v", ErrInvalidStepupKey, keyPath, err)
		}
		if createErr := createStepupKeyAtomic(runDir, keyPath); createErr != nil {
			return nil, createErr
		}
		return ReadStepupKey(keyPath)
	}

	if err := validateStepupKeyInfo(keyPath, st); err != nil {
		return nil, err
	}
	return ReadStepupKey(keyPath)
}

// ReadStepupKey reads and validates an existing 32-byte 0600 stepup.key without following symlinks.
func ReadStepupKey(keyPath string) ([]byte, error) {
	st, err := os.Lstat(keyPath)
	if err != nil {
		return nil, fmt.Errorf("%w: lstat %s: %v", ErrInvalidStepupKey, keyPath, err)
	}
	if err := validateStepupKeyInfo(keyPath, st); err != nil {
		return nil, err
	}

	f, err := os.OpenFile(keyPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open %s: %v", ErrInvalidStepupKey, keyPath, err)
	}
	defer func() { _ = f.Close() }()

	fst, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: fstat %s: %v", ErrInvalidStepupKey, keyPath, err)
	}
	if err := validateStepupKeyInfo(keyPath, fst); err != nil {
		return nil, err
	}

	buf := make([]byte, StepupKeySize+1)
	n, err := io.ReadFull(f, buf)
	if !errors.Is(err, io.ErrUnexpectedEOF) && err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", ErrInvalidStepupKey, keyPath, err)
	}
	if n != StepupKeySize {
		return nil, fmt.Errorf("%w: %s must be exact %d bytes", ErrInvalidStepupKey, keyPath, StepupKeySize)
	}
	return buf[:StepupKeySize], nil
}

func validateStepupKeyInfo(keyPath string, st os.FileInfo) error {
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symlink", ErrInvalidStepupKey, keyPath)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrInvalidStepupKey, keyPath)
	}
	if st.Mode().Perm() != 0o600 {
		return fmt.Errorf("%w: %s has mode %04o; expected 0600", ErrInvalidStepupKey, keyPath, st.Mode().Perm())
	}
	if st.Size() != StepupKeySize {
		return fmt.Errorf("%w: %s has size %d; expected %d", ErrInvalidStepupKey, keyPath, st.Size(), StepupKeySize)
	}
	return nil
}

func createStepupKeyAtomic(runDir, keyPath string) error {
	var secret [StepupKeySize]byte
	if _, err := io.ReadFull(rand.Reader, secret[:]); err != nil {
		return fmt.Errorf("generate CSPRNG stepup.key: %w", err)
	}

	f, err := os.CreateTemp(runDir, ".stepup.key.*")
	if err != nil {
		return fmt.Errorf("create temp stepup.key: %w", err)
	}
	tmpPath := f.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod 0600 temp stepup.key: %w", err)
	}
	if _, err := f.Write(secret[:]); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp stepup.key: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("fsync temp stepup.key: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp stepup.key: %w", err)
	}

	if err := os.Link(tmpPath, keyPath); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("publish stepup.key: %w", err)
	}
	return nil
}
