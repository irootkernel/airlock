package uds

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"airlock/internal/herdr"
	"airlock/internal/tide"
)

var (
	requestIDRe    = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
	principalRefRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}:[A-Za-z0-9_-]{16,128}$`)
)

// RequestHeaders holds validated Gul I2 Aquarium-* request header metadata.
type RequestHeaders struct {
	RequestID    string
	Origin       string // "" | "local" | "remote"
	PrincipalRef string
	AuthStrength string // "" | "session" | "step-up"
	StepUpAt     string
	Actor        string
	ActorVia     string
	PassiveRead  bool
	ContextRefs  []string
}

// APIError represents an HTTP error mapped to Airlock's closed operation-manifest error table.
type APIError struct {
	HTTPStatus int
	Code       string
	Message    string
	Retryable  bool
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%s (%d): %s", e.Code, e.HTTPStatus, e.Message)
}

// ParseAquariumHeaders validates optional Gul I2 Aquarium-* headers on r.
// It always returns a valid RequestID for envelope correlation even when validation fails.
func ParseAquariumHeaders(r *http.Request, remoteTerminalEnabled bool, allowRemoteOnEndpoint bool) (RequestHeaders, *APIError) {
	var out RequestHeaders
	out.RequestID = tide.NewRequestID()

	// 1. Aquarium-Request-Id
	reqIDVal, ok, dup := singleHeader(r.Header, "Aquarium-Request-Id")
	if dup {
		return out, invalidReq("duplicate Aquarium-Request-Id header")
	}
	if ok {
		if !requestIDRe.MatchString(reqIDVal) {
			return out, invalidReq("malformed Aquarium-Request-Id header")
		}
		out.RequestID = reqIDVal
	}

	// 2. Aquarium-Origin
	originVal, ok, dup := singleHeader(r.Header, "Aquarium-Origin")
	if dup {
		return out, invalidReq("duplicate Aquarium-Origin header")
	}
	if ok {
		if originVal != "local" && originVal != "remote" {
			return out, invalidReq("Aquarium-Origin must be 'local' or 'remote'")
		}
		out.Origin = originVal
	}

	// 3. Aquarium-Principal-Ref
	principalVal, ok, dup := singleHeader(r.Header, "Aquarium-Principal-Ref")
	if dup {
		return out, invalidReq("duplicate Aquarium-Principal-Ref header")
	}
	if ok {
		if !principalRefRe.MatchString(principalVal) {
			return out, invalidReq("malformed Aquarium-Principal-Ref header")
		}
		out.PrincipalRef = principalVal
	}

	// 4. Aquarium-Auth-Strength (strictly advisory; never accepted as write authorization)
	strengthVal, ok, dup := singleHeader(r.Header, "Aquarium-Auth-Strength")
	if dup {
		return out, invalidReq("duplicate Aquarium-Auth-Strength header")
	}
	if ok {
		if strengthVal != "session" && strengthVal != "step-up" {
			return out, invalidReq("Aquarium-Auth-Strength must be 'session' or 'step-up'")
		}
		out.AuthStrength = strengthVal
	}

	// 5. Aquarium-Step-Up-At
	stepAtVal, ok, dup := singleHeader(r.Header, "Aquarium-Step-Up-At")
	if dup {
		return out, invalidReq("duplicate Aquarium-Step-Up-At header")
	}
	if ok {
		if len(stepAtVal) != 20 || !strings.HasSuffix(stepAtVal, "Z") {
			return out, invalidReq("Aquarium-Step-Up-At must be YYYY-MM-DDTHH:MM:SSZ")
		}
		if _, err := time.Parse("2006-01-02T15:04:05Z", stepAtVal); err != nil {
			return out, invalidReq("Aquarium-Step-Up-At must be valid UTC RFC3339 seconds")
		}
		out.StepUpAt = stepAtVal
	}

	// 6. Aquarium-Actor
	actorVal, ok, dup := singleHeader(r.Header, "Aquarium-Actor")
	if dup {
		return out, invalidReq("duplicate Aquarium-Actor header")
	}
	if ok {
		if actorVal != "user" {
			return out, invalidReq("Aquarium-Actor must be 'user'")
		}
		out.Actor = actorVal
	}

	// 7. Aquarium-Actor-Via
	viaVal, ok, dup := singleHeader(r.Header, "Aquarium-Actor-Via")
	if dup {
		return out, invalidReq("duplicate Aquarium-Actor-Via header")
	}
	if ok {
		if viaVal != "gul" {
			return out, invalidReq("Aquarium-Actor-Via must be 'gul'")
		}
		out.ActorVia = viaVal
	}

	// 8. Aquarium-Passive-Read (valid only on GET/HEAD read requests)
	passiveVal, ok, dup := singleHeader(r.Header, "Aquarium-Passive-Read")
	if dup {
		return out, invalidReq("duplicate Aquarium-Passive-Read header")
	}
	if ok {
		if passiveVal != "1" {
			return out, invalidReq("Aquarium-Passive-Read must be '1'")
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			return out, invalidReq("Aquarium-Passive-Read is only allowed on GET/HEAD read operations")
		}
		out.PassiveRead = true
	}

	// 9. Aquarium-Context (comma-separated I5 refs, <= 16 items, <= 4096 B)
	ctxVal, ok, dup := singleHeader(r.Header, "Aquarium-Context")
	if dup {
		return out, invalidReq("duplicate Aquarium-Context header")
	}
	if ok {
		if len(ctxVal) > 4096 {
			return out, invalidReq("Aquarium-Context exceeds 4096 bytes")
		}
		if ctxVal != "" {
			items := strings.Split(ctxVal, ",")
			if len(items) > herdr.MaxContextRefsPerPane {
				return out, invalidReq("Aquarium-Context exceeds 16 context_refs")
			}
			refs := make([]string, 0, len(items))
			for _, item := range items {
				ref := strings.TrimSpace(item)
				if !herdr.IsValidContextRef(ref) {
					return out, invalidReq(fmt.Sprintf("invalid I5 context_ref %q in Aquarium-Context", ref))
				}
				refs = append(refs, ref)
			}
			out.ContextRefs = refs
		}
	}

	// Enforce remote origin policy after syntax checks.
	if out.Origin == "remote" && (!allowRemoteOnEndpoint || !remoteTerminalEnabled) {
		return out, &APIError{
			HTTPStatus: http.StatusForbidden,
			Code:       "REMOTE_TERMINAL_DISABLED",
			Message:    "remote terminal access is disabled on this endpoint",
			Retryable:  false,
		}
	}

	return out, nil
}

func singleHeader(h http.Header, canonicalKey string) (string, bool, bool) {
	vals, ok := h[http.CanonicalHeaderKey(canonicalKey)]
	if !ok || len(vals) == 0 {
		return "", false, false
	}
	if len(vals) > 1 {
		return "", false, true
	}
	return vals[0], true, false
}

func invalidReq(msg string) *APIError {
	return &APIError{
		HTTPStatus: http.StatusBadRequest,
		Code:       "INVALID_REQUEST",
		Message:    msg,
		Retryable:  false,
	}
}
