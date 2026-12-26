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

// ScrubHerdrChildEnv strips AQUARIUM_CONTEXT, HC_SOCKET, HC_SESSION, HC_TERMINAL_*, and HERDR_*
// from env, then appends HC_SESSION=<sessionName> when sessionName is non-empty.
func ScrubHerdrChildEnv(env []string, sessionName string) []string {
	out := make([]string, 0, len(env)+1)
	for _, entry := range env {
		key := entry
		if idx := strings.IndexByte(entry, '='); idx >= 0 {
			key = entry[:idx]
		}
		if key == "AQUARIUM_CONTEXT" ||
			key == "HC_SOCKET" ||
			key == "HC_SESSION" ||
			strings.HasPrefix(key, "HC_TERMINAL_") ||
			strings.HasPrefix(key, "HERDR_") {
			continue
		}
		out = append(out, entry)
	}
	if sessionName != "" {
		out = append(out, "HC_SESSION="+sessionName)
	}
	return out
}
