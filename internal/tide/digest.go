package tide

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"
)

// UseAirlockTreeDigest is the build-embedded tide-tree-sha256/v1 digest of skills/use-airlock.
const UseAirlockTreeDigest = "tide-tree-sha256/v1:7d0c574059e5fa6c181fefa107b1a9da8d73287df3fe068494d8afb722c65b6c"

// ErrSkillTreeUnsafe indicates that a skill root or descendant failed closed under tide-tree-sha256/v1 safety rules.
var ErrSkillTreeUnsafe = errors.New("skill tree unsafe")

type skillTreeEntry struct {
	relPath string
	isExec  bool
	size    uint64
	sha256  [32]byte
}

func trimSkillRoot(raw string) (string, error) {
	if raw == "" || !utf8.ValidString(raw) {
		return "", ErrSkillTreeUnsafe
	}
	p := raw
	for {
		if len(p) > 1 && strings.HasSuffix(p, "/") {
			p = strings.TrimSuffix(p, "/")
			continue
		}
		if strings.HasSuffix(p, "/.") {
			if p == "/." {
				p = "/"
			} else {
				p = strings.TrimSuffix(p, "/.")
			}
			continue
		}
		break
	}
	if p == "" {
		return "", ErrSkillTreeUnsafe
	}
	return p, nil
}

// ComputeSkillTreeDigest calculates the tide-tree-sha256/v1 digest for skillRoot without following symlinks.
func ComputeSkillTreeDigest(skillRoot string) (string, error) {
	root, err := trimSkillRoot(skillRoot)
	if err != nil {
		return "", err
	}

	info, err := os.Lstat(root)
	if err != nil {
		return "", ErrSkillTreeUnsafe
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsDir() {
		return "", ErrSkillTreeUnsafe
	}

	var files []skillTreeEntry
	if err := walkSkillTree(root, "", &files); err != nil {
		return "", err
	}

	sort.Slice(files, func(i, j int) bool {
		return files[i].relPath < files[j].relPath
	})

	h := sha256.New()
	_, _ = h.Write([]byte("tide-tree-sha256/v1\x00"))
	var buf8 [8]byte
	for _, item := range files {
		binary.BigEndian.PutUint64(buf8[:], uint64(len(item.relPath)))
		_, _ = h.Write(buf8[:])
		_, _ = h.Write([]byte(item.relPath))
		if item.isExec {
			_, _ = h.Write([]byte{1})
		} else {
			_, _ = h.Write([]byte{0})
		}
		binary.BigEndian.PutUint64(buf8[:], item.size)
		_, _ = h.Write(buf8[:])
		_, _ = h.Write(item.sha256[:])
	}

	return "tide-tree-sha256/v1:" + hex.EncodeToString(h.Sum(nil)), nil
}

func walkSkillTree(dirPath, relPrefix string, out *[]skillTreeEntry) error {
	dirEntries, err := os.ReadDir(dirPath)
	if err != nil {
		return ErrSkillTreeUnsafe
	}

	for _, de := range dirEntries {
		name := de.Name()
		if name == "" || !utf8.ValidString(name) {
			return ErrSkillTreeUnsafe
		}
		relPath := name
		if relPrefix != "" {
			relPath = relPrefix + "/" + name
		}
		if !utf8.ValidString(relPath) {
			return ErrSkillTreeUnsafe
		}

		fullPath := filepath.Join(dirPath, name)
		st, err := os.Lstat(fullPath)
		if err != nil {
			return ErrSkillTreeUnsafe
		}
		mode := st.Mode()
		if mode&os.ModeSymlink != 0 {
			return ErrSkillTreeUnsafe
		}
		if mode.IsDir() {
			if err := walkSkillTree(fullPath, relPath, out); err != nil {
				return err
			}
			continue
		}
		if !mode.IsRegular() {
			return ErrSkillTreeUnsafe
		}
		if name == ".DS_Store" {
			continue
		}

		entry, err := hashRegularSkillFile(fullPath, relPath)
		if err != nil {
			return err
		}
		*out = append(*out, entry)
	}
	return nil
}

func hashRegularSkillFile(fullPath, relPath string) (skillTreeEntry, error) {
	f, err := os.OpenFile(fullPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return skillTreeEntry{}, ErrSkillTreeUnsafe
	}
	defer func() { _ = f.Close() }()

	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return skillTreeEntry{}, ErrSkillTreeUnsafe
	}

	hasher := sha256.New()
	n, err := io.Copy(hasher, f)
	if err != nil || n < 0 {
		return skillTreeEntry{}, ErrSkillTreeUnsafe
	}

	var digest [32]byte
	copy(digest[:], hasher.Sum(nil))
	return skillTreeEntry{
		relPath: relPath,
		isExec:  (st.Mode().Perm() & 0o111) != 0,
		size:    uint64(n),
		sha256:  digest,
	}, nil
}
