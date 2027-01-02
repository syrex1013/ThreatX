package server

import (
	"fmt"
	"log/slog"

	"context"
	"regexp"
	"strings"
	"time"

	"github.com/syrex1013/ThreatX/recording"
)

var fencedShellRe = regexp.MustCompile("(?s)```(?:bash|sh|shell)?\\s*\\n(.*?)```")

// recordCompletedRetest replays the exact PoC commands recorded in a completed
// retest's evidence (fenced shell blocks) and persists the recording. Failed
// commands discard the recording and delete its artifact. If the evidence has
// no PS command block, no recording is produced (never invented).
func (s *Server) recordCompletedRetest(findingID, retestID int64) {
	retests, err := s.m.pg.ListFindingRetests(findingID)
	if err != nil {
		return
	}
	var evidence string
	for _, r := range retests {
		if r.ID == retestID {
			evidence = r.Evidence
			break
		}
	}
	if strings.TrimSpace(evidence) == "" {
		return
	}
	var cmds []recording.CommandSpec
	for _, m := range fencedShellRe.FindAllStringSubmatch(evidence, -1) {
		for _, line := range strings.Split(m[1], "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			line = strings.TrimPrefix(line, "$ ")
			cmds = append(cmds, recording.CommandSpec{Argv: []string{"/bin/sh", "-c", line}})
		}
	}
	if len(cmds) == 0 {
		return
	}
	recID, err := s.m.assets.CreateRetestRecording(findingID, retestID, 0, recording.Identity(cmds))
	if err != nil {
		slog.Info(fmt.Sprintf("[retest %d] recording row: %v", retestID, err))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	outDir := s.m.dir
	if outDir == "" {
		outDir = "/tmp"
	}
	res, err := recording.Run(ctx, recording.Job{
		FindingID: findingID, RetestID: retestID, Commands: cmds,
		OutDir: outDir + "/retest-recordings",
	})
	if err != nil {
		_ = s.m.assets.UpdateRetestRecording(recID, "discarded", "", "")
		return
	}
	_ = s.m.assets.UpdateRetestRecording(recID, res.Status, res.Path, res.Hash)
}
