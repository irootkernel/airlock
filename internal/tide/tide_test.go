package tide_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"airlock/internal/tide"
)

const goldenSkillBody = "# Example\n\nUse this skill to run the example.\n"

func TestGoldenVectorsTideTreeSHA256(t *testing.T) {
	t.Parallel()

	t.Run("root-without-files", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		got, err := tide.ComputeSkillTreeDigest(dir)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		const want = "tide-tree-sha256/v1:f5b72e52f775da190b9688ecf3521394bd1181907b8685ac7252cb33b59ac7f2"
		if got != want {
			t.Fatalf("digest mismatch:\ngot  %s\nwant %s", got, want)
		}
	})

	t.Run("empty-directories-ignored", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(goldenSkillBody), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "empty"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "outer", "inner"), 0o755); err != nil {
			t.Fatal(err)
		}
		// Directory named .DS_Store that is empty should also recurse and emit no entries.
		if err := os.MkdirAll(filepath.Join(dir, ".DS_Store"), 0o755); err != nil {
			t.Fatal(err)
		}

		got, err := tide.ComputeSkillTreeDigest(dir + "/.")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		const want = "tide-tree-sha256/v1:a40ee5d9d7cfdcb00ef9cbf8b900b38383c04f122e06ab8c07c6b597372bb748"
		if got != want {
			t.Fatalf("digest mismatch:\ngot  %s\nwant %s", got, want)
		}
	})

	t.Run("ds-store-files-ignored", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(goldenSkillBody), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "references"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "references", "notes.md"), []byte("Example.\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".DS_Store"), []byte("finder-junk"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "references", ".DS_Store"), []byte("nested-junk"), 0o644); err != nil {
			t.Fatal(err)
		}

		got, err := tide.ComputeSkillTreeDigest(dir + "/")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		const want = "tide-tree-sha256/v1:da11f0b929c47c10a2b5bfd626f7ddc90dc0ae7dd9463f7caadd3447a5d8b836"
		if got != want {
			t.Fatalf("digest mismatch:\ngot  %s\nwant %s", got, want)
		}
	})

	t.Run("executable", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(goldenSkillBody), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0o755); err != nil {
			t.Fatal(err)
		}
		scriptPath := filepath.Join(dir, "scripts", "run.sh")
		const scriptBody = "#!/bin/sh\necho example\n"
		if err := os.WriteFile(scriptPath, []byte(scriptBody), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(scriptPath, 0o755); err != nil {
			t.Fatal(err)
		}

		got, err := tide.ComputeSkillTreeDigest(dir)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		const want = "tide-tree-sha256/v1:0e513b7f3e8a84bc19a019ee2edd759f7fb965a840a30d5ec2f2d4715f0f5109"
		if got != want {
			t.Fatalf("digest mismatch:\ngot  %s\nwant %s", got, want)
		}
	})
}

func TestSkillTreeUnsafeRejectsSymlinksAndSpecialFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(goldenSkillBody), 0o644); err != nil {
		t.Fatal(err)
	}
	// Even a symlink named .DS_Store must fail closed with SKILL_TREE_UNSAFE.
	if err := os.Symlink("SKILL.md", filepath.Join(dir, ".DS_Store")); err != nil {
		t.Fatal(err)
	}
	if _, err := tide.ComputeSkillTreeDigest(dir); !errors.Is(err, tide.ErrSkillTreeUnsafe) {
		t.Fatalf("expected ErrSkillTreeUnsafe on .DS_Store symlink, got %v", err)
	}

	dirFIFO := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dirFIFO, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tide.ComputeSkillTreeDigest(dirFIFO); !errors.Is(err, tide.ErrSkillTreeUnsafe) {
		t.Fatalf("expected ErrSkillTreeUnsafe on FIFO, got %v", err)
	}

	rootLinkParent := t.TempDir()
	linkRoot := filepath.Join(rootLinkParent, "linked-skill")
	if err := os.Symlink(dirFIFO, linkRoot); err != nil {
		t.Fatal(err)
	}
	if _, err := tide.ComputeSkillTreeDigest(linkRoot); !errors.Is(err, tide.ErrSkillTreeUnsafe) {
		t.Fatalf("expected ErrSkillTreeUnsafe on symlinked root, got %v", err)
	}
}

func TestEmbeddedUseAirlockDigestMatchesRepositorySkillTree(t *testing.T) {
	t.Parallel()

	skillDir := filepath.Clean("../../skills/use-airlock")
	got, err := tide.ComputeSkillTreeDigest(skillDir)
	if err != nil {
		t.Fatalf("ComputeSkillTreeDigest(%q) failed: %v", skillDir, err)
	}
	if got != tide.UseAirlockTreeDigest {
		t.Fatalf("embedded skill digest out of sync with skills/use-airlock:\ngot  %s\nembed %s", got, tide.UseAirlockTreeDigest)
	}
}

func TestQuoteJSONPreservesRawUTF8AndEscapesControls(t *testing.T) {
	t.Parallel()

	input := "a\"b\\c\n\t\x00\x1b<tag>&\u2028\u2029한글"
	got := tide.QuoteJSON(input)
	want := "\"a\\\"b\\\\c\\n\\t\\u0000\\u001b<tag>&\u2028\u2029한글\""
	if got != want {
		t.Fatalf("QuoteJSON mismatch:\ngot  %q\nwant %q", got, want)
	}
	var roundTrip string
	if err := json.Unmarshal([]byte(got), &roundTrip); err != nil {
		t.Fatalf("QuoteJSON output is not valid JSON: %v", err)
	}
	if roundTrip != input {
		t.Fatalf("round-trip mismatch: got %q, want %q", roundTrip, input)
	}
}

func TestContractAndErrorSchemas(t *testing.T) {
	t.Parallel()

	rawContract := tide.FormatContract("0.1.0")
	var contract map[string]any
	if err := json.Unmarshal([]byte(rawContract), &contract); err != nil {
		t.Fatalf("invalid contract JSON: %v", err)
	}
	if contract["schema"] != "tide.contract/v1" || contract["tide_version"] != "1.0" {
		t.Fatalf("unexpected contract header: %#v", contract)
	}
	if !strings.Contains(rawContract, `"herdr-core-sessions/v1"`) {
		t.Fatalf("expected herdr-core-sessions/v1 capability in contract: %s", rawContract)
	}
	surfaces, ok := contract["surfaces"].(map[string]any)
	if !ok || len(surfaces) != 6 {
		t.Fatalf("expected exactly 6 surfaces, got %#v", contract["surfaces"])
	}
	// Verify onlySupportedKey on receipt and mcp.
	for _, key := range []string{"receipt", "mcp"} {
		sub, ok := surfaces[key].(map[string]any)
		if !ok || len(sub) != 1 || sub["supported"] != false {
			t.Fatalf("surface %s must be exact {\"supported\":false}, got %#v", key, surfaces[key])
		}
	}

	longMsg := strings.Repeat("가", 300) // 900 UTF-8 bytes
	rawErr := tide.FormatError("0.1.0", tide.ErrCodeInvalidUsage, longMsg, false)
	var errObj struct {
		Schema string `json:"schema"`
		Error  struct {
			Code      string `json:"code"`
			Message   string `json:"message"`
			Retryable bool   `json:"retryable"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(rawErr), &errObj); err != nil {
		t.Fatalf("invalid tide.error/v1 JSON: %v", err)
	}
	if errObj.Schema != "tide.error/v1" || errObj.Error.Code != "INVALID_USAGE" {
		t.Fatalf("unexpected error payload: %#v", errObj)
	}
	if len(errObj.Error.Message) > 512 {
		t.Fatalf("error message exceeded 512 UTF-8 bytes: %d", len(errObj.Error.Message))
	}
}
