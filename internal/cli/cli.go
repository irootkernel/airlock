// Package cli implements TIDE-CLI argument parsing, daemon subcommand routing, and output rendering for airlock.
package cli

import (
	"encoding/json"
	"fmt"
	"io"
)

// Version is the semantic version reported by airlock version surfaces.
const Version = "0.1.0"

// Run executes an airlock CLI invocation against injected streams and returns a TIDE-CLI exit code (0, 1, or 2).
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		_, _ = fmt.Fprintf(stdout, "airlock v%s — Mac-local Gul <-> Herdr UDS terminal bridge\n", Version)
		return 0
	}

	switch args[0] {
	case "version", "--version":
		jsonOut := false
		for _, flag := range args[1:] {
			if flag == "--json" {
				jsonOut = true
			} else {
				_, _ = fmt.Fprintf(stderr, "airlock: unsupported version flag %q in bootstrap skeleton\n", flag)
				return 2
			}
		}
		if jsonOut {
			payload := map[string]string{
				"name":    "airlock",
				"version": Version,
			}
			enc := json.NewEncoder(stdout)
			_ = enc.Encode(payload)
			return 0
		}
		_, _ = fmt.Fprintf(stdout, "airlock v%s\n", Version)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "airlock: subcommand %q is scheduled for EPIC-001..003 implementation\n", args[0])
		return 2
	}
}
