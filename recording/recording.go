// Package recording replays exact stored PoC commands into a deterministic
// transcript, optionally encodes video via ffmpeg, and discards failed
// recordings (deleting the artifact). Only verified successful recordings are
// attached to reports.
package recording

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// CommandSpec is one exact PoC command to replay.
type CommandSpec struct {
	Argv     []string `json:"argv"`
	Redacted []string `json:"redacted,omitempty"` // substrings replaced in transcript
}

// Job describes a retest recording run.
type Job struct {
	FindingID int64         `json:"finding_id"`
	RetestID  int64         `json:"retest_id"`
	Commands  []CommandSpec `json:"commands"`
	OutDir    string        `json:"out_dir"`
	Encode    bool          `json:"encode"` // run ffmpeg when available
}

// Result is the persisted recording outcome.
type Result struct {
	Status     string    `json:"status"` // recorded | discarded
	Command    string    `json:"command"`
	Path       string    `json:"path,omitempty"`
	Hash       string    `json:"hash,omitempty"`
	Transcript string    `json:"transcript"`
	CreatedAt  time.Time `json:"created_at"`
}

// Identity returns the deterministic transcript of the exact commands run,
// with configured secret substrings redacted.
func Identity(cmds []CommandSpec) string {
	var b strings.Builder
	for _, c := range cmds {
		line := strings.Join(c.Argv, " ")
		for _, r := range c.Redacted {
			if r != "" {
				line = strings.ReplaceAll(line, r, "[redacted]")
			}
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String()
}

// Run replays the commands sequentially with bounded timeouts. A failing
// command discards the recording: any video file is removed and status is
// "discarded". When Encode is true and ffmpeg is available, a video is
// rendered from the transcript; otherwise the transcript itself is the
// artifact. Commands never run via a shell unless the argv explicitly does so.
func Run(ctx context.Context, job Job) (*Result, error) {
	if len(job.Commands) == 0 {
		return nil, errors.New("recording: at least one PoC command required")
	}
	if strings.TrimSpace(job.OutDir) == "" {
		return nil, errors.New("recording: out_dir required")
	}
	if err := os.MkdirAll(job.OutDir, 0o755); err != nil {
		return nil, err
	}
	ident := Identity(job.Commands)
	var transcript strings.Builder
	transcript.WriteString("$ " + strings.TrimRight(ident, "\n") + "\n")
	for _, c := range job.Commands {
		if len(c.Argv) == 0 {
			return nil, errors.New("recording: empty command")
		}
		cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		cmd := exec.CommandContext(cctx, c.Argv[0], c.Argv[1:]...)
		// Replay commands inside an isolated scratch directory so a PoC cannot
		// mutate the server's working tree by accident.
		cmdDir, dirErr := os.MkdirTemp(job.OutDir, ".replay-")
		if dirErr == nil {
			cmd.Dir = cmdDir
		}
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		cancel()
		if cmdDir != "" {
			_ = os.RemoveAll(cmdDir)
		}
		text := out.String()
		for _, r := range c.Redacted {
			if r != "" {
				text = strings.ReplaceAll(text, r, "[redacted]")
			}
		}
		transcript.WriteString(text)
		if err != nil {
			res := &Result{Status: "discarded", Command: ident, Transcript: transcript.String(), CreatedAt: time.Now().UTC()}
			discardArtifact(job.OutDir)
			return res, nil
		}
	}
	base := fmt.Sprintf("finding-%d-retest-%d", job.FindingID, job.RetestID)
	txtPath := filepath.Join(job.OutDir, base+".log")
	if err := os.WriteFile(txtPath, []byte(transcript.String()), 0o644); err != nil {
		return nil, err
	}
	artifact := txtPath
	if job.Encode {
		if _, err := exec.LookPath("ffmpeg"); err == nil {
			vid := filepath.Join(job.OutDir, base+".mp4")
			if err := renderVideo(ctx, txtPath, vid); err == nil {
				artifact = vid
			}
		}
	}
	data, _ := os.ReadFile(artifact)
	sum := sha256.Sum256(data)
	return &Result{
		Status: "recorded", Command: ident, Path: artifact,
		Hash: hex.EncodeToString(sum[:]), Transcript: transcript.String(), CreatedAt: time.Now().UTC(),
	}, nil
}

func renderVideo(ctx context.Context, textPath, outPath string) error {
	ff, err := exec.LookPath("ffmpeg")
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	args := []string{"-y", "-f", "lavfi", "-i", "color=c=black:s=640x360:d=3",
		"-vf", "drawtext=textfile=" + textPath + ":fontcolor=white:fontsize=12:x=10:y=10",
		"-t", "3", "-pix_fmt", "yuv420p", outPath}
	return exec.CommandContext(cctx, ff, args...).Run()
}

func discardArtifact(dir string) {
	matches, _ := filepath.Glob(filepath.Join(dir, "*"))
	for _, p := range matches {
		if strings.Contains(filepath.Base(p), "finding-") {
			_ = os.Remove(p)
		}
	}
}
