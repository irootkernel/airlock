package uds

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sort"
)

// ErrInvalidAQCBBundle indicates an empty or missing entrypoint in an AQCB schema bundle.
var ErrInvalidAQCBBundle = errors.New("invalid AQCB contract bundle")

// AirlockAPISchemaEntryJSON is Airlock's single-file JSON Schema 2020-12 contract descriptor for /api/v1 (v0.1.0).
const AirlockAPISchemaEntryJSON = `{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"aquarium://airlock/api/v1","title":"Airlock Multi-Session herdr-core UDS Operations API v1 (v0.1.0)","type":"object","properties":{"operations":{"type":"array","items":{"enum":["sessions.list","session.create","session.delete","workspaces.list","panes.list","pane.create","pane.status","pane.watch","pane.takeover.acquire","pane.takeover.release","pane.input","pane.resize","service.reload"]}}}}`

// ComputeAQCBDigest computes a Gul Rev 1.7.0 §9.1 contract digest ("sha256:<64-lowercase-hex>").
// Single-file bundles hash raw entrypoint bytes directly; multi-file bundles use the AQCB v1 binary framing
// (0x41 0x51 0x43 0x42 0x01 || uint64_be(len(entry)) || entry || uint64_be(count) || sorted(path, body)).
func ComputeAQCBDigest(entryPath string, files map[string][]byte) (string, error) {
	if len(files) == 0 || entryPath == "" {
		return "", ErrInvalidAQCBBundle
	}
	entryBody, ok := files[entryPath]
	if !ok {
		return "", ErrInvalidAQCBBundle
	}

	if len(files) == 1 {
		sum := sha256.Sum256(entryBody)
		return "sha256:" + hex.EncodeToString(sum[:]), nil
	}

	paths := make([]string, 0, len(files))
	for p := range files {
		if p == "" {
			return "", ErrInvalidAQCBBundle
		}
		paths = append(paths, p)
	}
	sort.Strings(paths)

	h := sha256.New()
	// AQCB v1 magic: 'A' 'Q' 'C' 'B' 0x01
	_, _ = h.Write([]byte{0x41, 0x51, 0x43, 0x42, 0x01})

	var buf8 [8]byte
	binary.BigEndian.PutUint64(buf8[:], uint64(len(entryPath)))
	_, _ = h.Write(buf8[:])
	_, _ = h.Write([]byte(entryPath))

	binary.BigEndian.PutUint64(buf8[:], uint64(len(paths)))
	_, _ = h.Write(buf8[:])

	for _, p := range paths {
		body := files[p]
		binary.BigEndian.PutUint64(buf8[:], uint64(len(p)))
		_, _ = h.Write(buf8[:])
		_, _ = h.Write([]byte(p))

		binary.BigEndian.PutUint64(buf8[:], uint64(len(body)))
		_, _ = h.Write(buf8[:])
		_, _ = h.Write(body)
	}

	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// AirlockAPIDigest returns the deterministic AQCB digest for Airlock's /api/v1 schema contract.
func AirlockAPIDigest() string {
	d, _ := ComputeAQCBDigest("api.schema.json", map[string][]byte{
		"api.schema.json": []byte(AirlockAPISchemaEntryJSON),
	})
	return d
}
