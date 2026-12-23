package herdr

import (
	"strings"
	"time"
	"unicode/utf8"
)

const osc7501Prefix = "\x1b]7501;"

// OSC7501Status is the normalized observation-only process status projected onto PaneSummary.
type OSC7501Status struct {
	State     string `json:"state"`
	Kind      string `json:"kind,omitempty"`
	App       string `json:"app,omitempty"`
	ID        string `json:"id,omitempty"`
	Msg       string `json:"msg,omitempty"`
	UpdatedAt string `json:"updated_at"`
}

// DefaultOSC7501Status returns an initial "unknown" status stamped at ts.
func DefaultOSC7501Status(ts time.Time) OSC7501Status {
	return OSC7501Status{
		State:     "unknown",
		UpdatedAt: ts.UTC().Format(time.RFC3339),
	}
}

// IsValidOSC7501FilterState reports whether state is one of the 6 closed projected states.
func IsValidOSC7501FilterState(state string) bool {
	switch state {
	case "idle", "working", "blocked", "done", "error", "unknown":
		return true
	default:
		return false
	}
}

// ParseOSC7501Sequences extracts all complete ESC ] 7501 ; key=val[:key=val...] ST sequences from stream.
// Both ESC \ (0x1b 0x5c) and BEL (0x07) string terminators are accepted.
func ParseOSC7501Sequences(stream string) []RawStatus {
	var results []RawStatus
	rest := stream
	for {
		idx := strings.Index(rest, osc7501Prefix)
		if idx < 0 {
			break
		}
		after := rest[idx+len(osc7501Prefix):]
		payload, remaining, ok := cutOSCStringTerminator(after)
		if !ok {
			break
		}
		results = append(results, parseOSC7501Payload(payload))
		rest = remaining
	}
	return results
}

func cutOSCStringTerminator(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == 0x07 {
			return s[:i], s[i+1:], true
		}
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
			return s[:i], s[i+2:], true
		}
	}
	return "", "", false
}

func parseOSC7501Payload(payload string) RawStatus {
	var out RawStatus
	if payload == "" {
		out.State = "unknown"
		return out
	}
	parts := strings.Split(payload, ":")
	for _, part := range parts {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch k {
		case "state":
			out.State = sanitizeOSCField(v)
		case "kind":
			out.Kind = sanitizeOSCField(v)
		case "app":
			out.App = sanitizeOSCField(v)
		case "id":
			out.ID = sanitizeOSCField(v)
		case "msg":
			out.Msg = sanitizeOSCField(v)
		}
	}
	return out
}

func sanitizeOSCField(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRuneInString(raw[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
		i += size
	}
	return truncateUTF8(b.String(), 128)
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	end := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		end = i
	}
	if end == 0 && maxBytes < len(s) {
		_, size := utf8.DecodeRuneInString(s)
		if size <= maxBytes {
			return s[:size]
		}
		return ""
	}
	return s[:end]
}

// NormalizeRawOSC7501 converts a RawStatus (from hc status JSON or an OSC 7501 escape sequence)
// into a sanitized OSC7501Status stamped at now.
func NormalizeRawOSC7501(raw *RawStatus, now time.Time) OSC7501Status {
	ts := now.UTC().Format(time.RFC3339)
	if raw == nil {
		return OSC7501Status{
			State:     "unknown",
			UpdatedAt: ts,
		}
	}
	state := sanitizeOSCField(raw.State)
	switch state {
	case "idle", "working", "blocked", "done", "error":
		return OSC7501Status{
			State:     state,
			Kind:      sanitizeOSCField(raw.Kind),
			App:       sanitizeOSCField(raw.App),
			ID:        sanitizeOSCField(raw.ID),
			Msg:       sanitizeOSCField(raw.Msg),
			UpdatedAt: ts,
		}
	default:
		return OSC7501Status{
			State:     "unknown",
			App:       sanitizeOSCField(raw.App),
			UpdatedAt: ts,
		}
	}
}
