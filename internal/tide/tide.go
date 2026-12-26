package tide

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"runtime"
	"strings"
)

// ToolName is the canonical TIDE tool identifier.
const ToolName = "airlock"

// ErrorCode is the closed 11-value tide.error/v1 error code vocabulary.
type ErrorCode string

const (
	ErrCodeInvalidUsage        ErrorCode = "INVALID_USAGE"
	ErrCodeRepositorySymlinked ErrorCode = "REPOSITORY_SYMLINKED"
	ErrCodeNotAGitRepository   ErrorCode = "NOT_A_GIT_REPOSITORY"
	ErrCodeWorktreeDirty       ErrorCode = "WORKTREE_DIRTY"
	ErrCodeIndexUnmerged       ErrorCode = "INDEX_UNMERGED"
	ErrCodeSubjectChanged      ErrorCode = "SUBJECT_CHANGED"
	ErrCodeReceiptTargetExists ErrorCode = "RECEIPT_TARGET_EXISTS"
	ErrCodeReceiptWriteFailed  ErrorCode = "RECEIPT_WRITE_FAILED"
	ErrCodeReceiptTooLarge     ErrorCode = "RECEIPT_TOO_LARGE"
	ErrCodeSkillTreeUnsafe     ErrorCode = "SKILL_TREE_UNSAFE"
	ErrCodeInternalError       ErrorCode = "INTERNAL_ERROR"
)

var validErrorCodes = map[ErrorCode]struct{}{
	ErrCodeInvalidUsage:        {},
	ErrCodeRepositorySymlinked: {},
	ErrCodeNotAGitRepository:   {},
	ErrCodeWorktreeDirty:       {},
	ErrCodeIndexUnmerged:       {},
	ErrCodeSubjectChanged:      {},
	ErrCodeReceiptTargetExists: {},
	ErrCodeReceiptWriteFailed:  {},
	ErrCodeReceiptTooLarge:     {},
	ErrCodeSkillTreeUnsafe:     {},
	ErrCodeInternalError:       {},
}

// IsValidErrorCode reports whether code belongs to the closed tide.error/v1 enum.
func IsValidErrorCode(code ErrorCode) bool {
	_, ok := validErrorCodes[code]
	return ok
}

// FormatError serializes a single-line tide.error/v1 JSON payload with a trailing newline.
func FormatError(version string, code ErrorCode, message string, retryable bool) string {
	if !IsValidErrorCode(code) {
		code = ErrCodeInternalError
	}
	msg := TruncateUTF8(message, 512)
	retryLit := "false"
	if retryable {
		retryLit = "true"
	}
	var b strings.Builder
	b.WriteString(`{"schema":"tide.error/v1","tool":{"name":`)
	b.WriteString(QuoteJSON(ToolName))
	b.WriteString(`,"version":`)
	b.WriteString(QuoteJSON(version))
	b.WriteString(`},"error":{"code":`)
	b.WriteString(QuoteJSON(string(code)))
	b.WriteString(`,"message":`)
	b.WriteString(QuoteJSON(msg))
	b.WriteString(`,"retryable":`)
	b.WriteString(retryLit)
	b.WriteString("}}\n")
	return b.String()
}

// FormatContract serializes airlock's zero-access tide.contract/v1 JSON payload with a trailing newline.
func FormatContract(version string) string {
	platform := runtime.GOOS + "/" + runtime.GOARCH
	var b strings.Builder
	b.WriteString(`{"schema":"tide.contract/v1","tide_version":"1.0","tool":{"name":`)
	b.WriteString(QuoteJSON(ToolName))
	b.WriteString(`,"version":`)
	b.WriteString(QuoteJSON(version))
	b.WriteString(`,"revision":null,"target_platform":`)
	b.WriteString(QuoteJSON(platform))
	b.WriteString(`},"surfaces":{`)
	b.WriteString(`"doctor":{"supported":true,"target_kind":"none","target_flag":null},`)
	b.WriteString(`"receipt":{"supported":false},`)
	b.WriteString(`"mcp":{"supported":false},`)
	b.WriteString(`"service":{"supported":true,"transport":"uds"},`)
	b.WriteString(`"clean":{"supported":true,"scopes":["global"]},`)
	b.WriteString(`"config":{"supported":true}`)
	b.WriteString(`},"paired_skills":[{"name":"use-airlock","relative_source_dir":"skills/use-airlock","tree_digest":`)
	b.WriteString(QuoteJSON(UseAirlockTreeDigest))
	b.WriteString(`}],"capabilities":["terminal-bridge/v1","herdr-core-sessions/v1","osc-7501-relay/v1","context-refs/v1"],`)
	b.WriteString(`"schemas":["tide.contract/v1","tide.doctor/v1","tide.error/v1","airlock.envelope/v1","aquarium.describe/v1","aquarium.operation-manifest/v1"]}`)
	b.WriteByte('\n')
	return b.String()
}

// DoctorCheck represents a single closed check item in tide.doctor/v1.
type DoctorCheck struct {
	ID      string
	Status  string // "pass" | "warn" | "fail"
	Summary string
}

// DoctorReport represents the read-only health and daemon liveness payload for tide.doctor/v1.
type DoctorReport struct {
	Status       string // "ready" | "degraded" | "blocked"
	ServiceState string // "running" | "stopped"
	Checks       []DoctorCheck
	Remediation  []string
}

// FormatDoctor serializes a single-line tide.doctor/v1 JSON payload with a trailing newline.
func FormatDoctor(version string, rep DoctorReport) string {
	var b strings.Builder
	b.WriteString(`{"schema":"tide.doctor/v1","tool":{"name":`)
	b.WriteString(QuoteJSON(ToolName))
	b.WriteString(`,"version":`)
	b.WriteString(QuoteJSON(version))
	b.WriteString(`},"target":{"kind":"none","root":null},"status":`)
	b.WriteString(QuoteJSON(rep.Status))
	b.WriteString(`,"service_state":`)
	b.WriteString(QuoteJSON(rep.ServiceState))
	b.WriteString(`,"checks":[`)
	for i, chk := range rep.Checks {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"id":`)
		b.WriteString(QuoteJSON(chk.ID))
		b.WriteString(`,"status":`)
		b.WriteString(QuoteJSON(chk.Status))
		b.WriteString(`,"summary":`)
		b.WriteString(QuoteJSON(chk.Summary))
		b.WriteByte('}')
	}
	b.WriteString(`],"remediation":[`)
	for i, rem := range rep.Remediation {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(QuoteJSON(rem))
	}
	b.WriteString("]}\n")
	return b.String()
}

// NewRequestID returns a fresh 24-character URL-safe local request identifier matching ^[A-Za-z0-9_-]{16,64}$.
func NewRequestID() string {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "req_0000000000000000"
	}
	return "req_" + hex.EncodeToString(raw[:])
}

// FormatEnvelopeSuccess serializes an airlock.envelope/v1 success JSON line.
func FormatEnvelopeSuccess(data any, requestID string) (string, error) {
	if requestID == "" {
		requestID = NewRequestID()
	}
	dataBytes, err := MarshalCompactJSON(data)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(
		`{"schema":"airlock.envelope/v1","ok":true,"data":%s,"request_id":%s}`+"\n",
		string(dataBytes),
		QuoteJSON(requestID),
	), nil
}

// FormatEnvelopeError serializes an airlock.envelope/v1 error JSON line.
func FormatEnvelopeError(code, message string, retryable bool, requestID string) string {
	if requestID == "" {
		requestID = NewRequestID()
	}
	retryLit := "false"
	if retryable {
		retryLit = "true"
	}
	return fmt.Sprintf(
		`{"schema":"airlock.envelope/v1","ok":false,"error":{"code":%s,"message":%s,"retryable":%s},"request_id":%s}`+"\n",
		QuoteJSON(code),
		QuoteJSON(message),
		retryLit,
		QuoteJSON(requestID),
	)
}
