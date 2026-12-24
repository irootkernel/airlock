package herdr

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// InputSegment represents either a literal printable UTF-8 text chunk or a sequence of logical control/navigation keys.
type InputSegment struct {
	Text string
	Keys []string
}

// TokenizeTerminalInput splits raw PTY/UTF-8 bytes into ordered literal text segments and logical key sequences
// without ever injecting unrequested trailing Enter keys.
func TokenizeTerminalInput(data []byte) []InputSegment {
	var segments []InputSegment
	var textBuf strings.Builder
	var keyBuf []string

	flushText := func() {
		if textBuf.Len() > 0 {
			segments = append(segments, InputSegment{Text: textBuf.String()})
			textBuf.Reset()
		}
	}
	flushKeys := func() {
		if len(keyBuf) > 0 {
			cp := make([]string, len(keyBuf))
			copy(cp, keyBuf)
			segments = append(segments, InputSegment{Keys: cp})
			keyBuf = keyBuf[:0]
		}
	}
	pushKey := func(k string) {
		flushText()
		keyBuf = append(keyBuf, k)
	}

	for i := 0; i < len(data); {
		b := data[i]
		switch {
		case b == 0x1b:
			if key, consumed, ok := matchANSIEscapeKey(data[i:]); ok {
				pushKey(key)
				i += consumed
				continue
			}
			pushKey("esc")
			i++

		case b == '\r':
			pushKey("enter")
			if i+1 < len(data) && data[i+1] == '\n' {
				i += 2
			} else {
				i++
			}

		case b == '\n':
			pushKey("enter")
			i++

		case b == '\t':
			pushKey("tab")
			i++

		case b == 0x7f || b == 0x08:
			pushKey("backspace")
			i++

		case b == 0x00:
			pushKey("ctrl+space")
			i++

		case b >= 0x01 && b <= 0x1a:
			pushKey(fmt.Sprintf("ctrl+%c", 'a'+b-1))
			i++

		case b < 0x20:
			i++

		default:
			r, size := utf8.DecodeRune(data[i:])
			if r == utf8.RuneError && size == 1 {
				i++
				continue
			}
			flushKeys()
			textBuf.WriteRune(r)
			i += size
		}
	}

	flushText()
	flushKeys()
	return segments
}

func matchANSIEscapeKey(buf []byte) (string, int, bool) {
	if len(buf) >= 3 && buf[0] == 0x1b && (buf[1] == '[' || buf[1] == 'O') {
		switch buf[2] {
		case 'A':
			return "up", 3, true
		case 'B':
			return "down", 3, true
		case 'C':
			return "right", 3, true
		case 'D':
			return "left", 3, true
		case 'H':
			return "home", 3, true
		case 'F':
			return "end", 3, true
		case 'Z':
			if buf[1] == '[' {
				return "shift+tab", 3, true
			}
		}
	}
	if len(buf) >= 4 && buf[0] == 0x1b && buf[1] == '[' && buf[3] == '~' {
		switch buf[2] {
		case '1':
			return "home", 4, true
		case '3':
			return "delete", 4, true
		case '4':
			return "end", 4, true
		case '5':
			return "pageup", 4, true
		case '6':
			return "pagedown", 4, true
		}
	}
	return "", 0, false
}

// CoreInputAction represents one hc CLI invocation derived from user takeover input.
type CoreInputAction struct {
	IsLine bool     // true => hc send --force <addr> <Line>; false => hc keys <addr> <Keys...>
	Line   string   // populated when IsLine == true
	Keys   []string // populated when IsLine == false
}

// PlanCoreInputActions translates raw takeover bytes into hc 0.1.23+ invocations:
// newline-terminated printable text lines use 'hc send --force <addr> <line>', while control, navigation,
// and non-newline-terminated keystrokes use 'hc keys <addr> <keys...>'.
func PlanCoreInputActions(data []byte) []CoreInputAction {
	segs := TokenizeTerminalInput(data)
	var actions []CoreInputAction
	var pendingKeys []string

	flushPendingKeys := func() {
		if len(pendingKeys) > 0 {
			cp := make([]string, len(pendingKeys))
			copy(cp, pendingKeys)
			actions = append(actions, CoreInputAction{Keys: cp})
			pendingKeys = pendingKeys[:0]
		}
	}

	for i := 0; i < len(segs); i++ {
		seg := segs[i]
		if len(seg.Keys) > 0 {
			pendingKeys = append(pendingKeys, seg.Keys...)
			continue
		}
		if seg.Text == "" {
			continue
		}
		if i+1 < len(segs) && len(segs[i+1].Keys) > 0 && segs[i+1].Keys[0] == "enter" {
			flushPendingKeys()
			actions = append(actions, CoreInputAction{
				IsLine: true,
				Line:   seg.Text,
			})
			remKeys := segs[i+1].Keys[1:]
			if len(remKeys) > 0 {
				pendingKeys = append(pendingKeys, remKeys...)
			}
			i++
			continue
		}
		for _, r := range seg.Text {
			if r == ' ' {
				pendingKeys = append(pendingKeys, "space")
			} else {
				pendingKeys = append(pendingKeys, string(r))
			}
		}
	}
	flushPendingKeys()
	return actions
}
