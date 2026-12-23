package config

import "strings"

// StripAquariumContextEnv returns a copy of env with any AQUARIUM_CONTEXT entry removed (Gul D13).
func StripAquariumContextEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		if entry == "AQUARIUM_CONTEXT" || strings.HasPrefix(entry, "AQUARIUM_CONTEXT=") {
			continue
		}
		out = append(out, entry)
	}
	return out
}
