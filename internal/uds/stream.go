package uds

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"airlock/internal/config"
	"airlock/internal/herdr"
)

func (s *Server) handlePaneWatch(w http.ResponseWriter, r *http.Request, paneID string, cfg config.Config, hdr RequestHeaders) {
	if r.Method != http.MethodGet {
		writeEnvelopeAPIError(w, invalidReq("pane.watch requires GET"), hdr.RequestID)
		return
	}
	// Read-only invariant: discard/ignore any accidental GET body without reading input commands.
	if r.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1024))
	}

	maxLines := cfg.ScrollbackLines
	if maxLines <= 0 {
		maxLines = config.DefaultScrollbackLines
	}
	tailLines := min(200, maxLines)
	if rawTail := r.URL.Query().Get("tail_lines"); rawTail != "" {
		n, err := strconv.Atoi(rawTail)
		if err != nil || n <= 0 {
			writeEnvelopeAPIError(w, invalidReq("tail_lines must be a positive integer"), hdr.RequestID)
			return
		}
		if n > maxLines {
			n = maxLines
		}
		tailLines = n
	}

	pane, initialLines, err := s.router.ReadPaneSnapshot(r.Context(), paneID, tailLines, s.leaseLookup)
	if err != nil {
		writeHerdrError(w, err, hdr.RequestID)
		return
	}

	canonicalID := pane.PaneID
	flusher, canFlush := w.(http.Flusher)
	eventsCh, unsub := s.watchHub.SubscribeWithSeed(canonicalID, &WatchSeed{
		Pane:  pane,
		Lines: initialLines,
	})
	defer unsub()

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)

	seq := uint64(1)
	if err := writeNDJSONFrame(w, flusher, canFlush, map[string]any{
		"type":            "snapshot",
		"seq":             seq,
		"pane_id":         pane.PaneID,
		"pane_generation": pane.PaneGeneration,
		"lines":           initialLines,
		"osc7501":         pane.OSC7501,
		"ts":              s.now().UTC().Format(time.RFC3339),
	}); err != nil {
		return
	}

	lastOSC := pane.OSC7501
	lastTakeover := pane.Takeover
	lastGen := pane.PaneGeneration

	keepaliveTicker := time.NewTicker(s.keepaliveInterval)
	defer keepaliveTicker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.stopCh:
			return

		case ev, ok := <-eventsCh:
			if !ok || ev.Type == "close" {
				return
			}
			if ev.PaneGeneration != 0 && ev.PaneGeneration != lastGen {
				lastGen = ev.PaneGeneration
			}
			switch ev.Type {
			case "snapshot":
				osc := lastOSC
				if ev.OSC7501 != nil {
					osc = *ev.OSC7501
					lastOSC = osc
				}
				seq++
				if err := writeNDJSONFrame(w, flusher, canFlush, map[string]any{
					"type":            "snapshot",
					"seq":             seq,
					"pane_id":         canonicalID,
					"pane_generation": lastGen,
					"lines":           ev.Lines,
					"osc7501":         osc,
					"ts":              s.now().UTC().Format(time.RFC3339),
				}); err != nil {
					return
				}

			case "output":
				seq++
				if err := writeNDJSONFrame(w, flusher, canFlush, map[string]any{
					"type":            "output",
					"seq":             seq,
					"pane_id":         canonicalID,
					"pane_generation": lastGen,
					"chunk":           ev.Chunk,
					"ts":              s.now().UTC().Format(time.RFC3339),
				}); err != nil {
					return
				}

			case "status":
				osc := lastOSC
				if ev.OSC7501 != nil {
					osc = *ev.OSC7501
				}
				tk := lastTakeover
				if ev.Takeover != nil {
					tk = *ev.Takeover
				}
				if equalOSC(osc, lastOSC) && equalTakeover(tk, lastTakeover) {
					continue
				}
				lastOSC = osc
				lastTakeover = tk
				seq++
				if err := writeNDJSONFrame(w, flusher, canFlush, map[string]any{
					"type":            "status",
					"seq":             seq,
					"pane_id":         canonicalID,
					"pane_generation": lastGen,
					"osc7501":         osc,
					"takeover":        tk,
					"ts":              s.now().UTC().Format(time.RFC3339),
				}); err != nil {
					return
				}
			}

		case <-keepaliveTicker.C:
			seq++
			if err := writeNDJSONFrame(w, flusher, canFlush, map[string]any{
				"type": "keepalive",
				"seq":  seq,
				"ts":   s.now().UTC().Format(time.RFC3339),
			}); err != nil {
				return
			}
		}
	}
}

func writeNDJSONFrame(w io.Writer, flusher http.Flusher, canFlush bool, frame any) error {
	raw, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	if _, err := w.Write(append(raw, '\n')); err != nil {
		return err
	}
	if canFlush {
		flusher.Flush()
	}
	return nil
}

func computeLineDelta(prev, cur []string) (string, bool) {
	if len(prev) == len(cur) {
		same := true
		for i := range prev {
			if prev[i] != cur[i] {
				same = false
				break
			}
		}
		if same {
			return "", false
		}
	}
	if len(cur) == 0 {
		return "", false
	}
	if len(prev) == 0 {
		return strings.Join(cur, "\n") + "\n", true
	}
	maxOverlap := min(len(prev), len(cur))
	for overlap := maxOverlap; overlap >= 1; overlap-- {
		match := true
		for i := 0; i < overlap; i++ {
			if prev[len(prev)-overlap+i] != cur[i] {
				match = false
				break
			}
		}
		if match {
			appended := cur[overlap:]
			if len(appended) == 0 {
				return "", false
			}
			return strings.Join(appended, "\n") + "\n", true
		}
	}
	return strings.Join(cur, "\n") + "\n", true
}

func equalOSC(a, b herdr.OSC7501Status) bool {
	return a.State == b.State && a.Kind == b.Kind && a.App == b.App && a.ID == b.ID && a.Msg == b.Msg
}

func equalTakeover(a, b herdr.TakeoverState) bool {
	if a.Locked != b.Locked {
		return false
	}
	aID := ""
	if a.LeaseID != nil {
		aID = *a.LeaseID
	}
	bID := ""
	if b.LeaseID != nil {
		bID = *b.LeaseID
	}
	return aID == bID
}
