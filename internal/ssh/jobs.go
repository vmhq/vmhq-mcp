package ssh

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const jobLogMarker = "---vmhq-job-log---"

// JobIDPattern matches valid 12-hex-char background job IDs.
var JobIDPattern = regexp.MustCompile(`^[0-9a-f]{12}$`)

// NewJobID mints a random 12-character hex job ID.
func NewJobID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// JobPaths holds the filesystem paths on the target for a background job.
type JobPaths struct {
	Dir        string `json:"dir"`
	LogPath    string `json:"logPath"`
	StatusPath string `json:"statusPath"`
	PIDPath    string `json:"pidPath"`
}

func normalizeJobDir(cfg Config) string {
	return strings.TrimRight(cfg.JobDir, "/")
}

// GetJobPaths computes the directory and file paths for jobID.
func GetJobPaths(cfg Config, jobID string) JobPaths {
	dir := normalizeJobDir(cfg)
	return JobPaths{
		Dir:        dir,
		LogPath:    fmt.Sprintf("%s/%s.log", dir, jobID),
		StatusPath: fmt.Sprintf("%s/%s.status", dir, jobID),
		PIDPath:    fmt.Sprintf("%s/%s.pid", dir, jobID),
	}
}

// JobPurgeCommand builds the retention cleanup command, or "" when disabled.
func JobPurgeCommand(cfg Config) string {
	days := cfg.JobRetentionDays
	if days <= 0 {
		return ""
	}
	names := `\( -name '*.log' -o -name '*.pid' -o -name '*.status' \)`
	return fmt.Sprintf("find %s -maxdepth 1 -type f %s -mtime +%d -exec rm -f {} ';' 2> /dev/null || true",
		ShellQuote(normalizeJobDir(cfg)), names, days)
}

// BackgroundScript builds the shell launcher that detaches command via setsid/nohup.
func BackgroundScript(cfg Config, command, jobID, shell string) (string, error) {
	paths := GetJobPaths(cfg, jobID)
	resolved, err := ResolveShell("/bin/sh", shell)
	if err != nil {
		return "", err
	}
	runner := ShellQuote(resolved)

	wrapper := strings.Join([]string{
		fmt.Sprintf("echo $$ > %s", ShellQuote(paths.PIDPath)),
		"(",
		command,
		fmt.Sprintf(") > %s 2>&1", ShellQuote(paths.LogPath)),
		fmt.Sprintf("echo $? > %s", ShellQuote(paths.StatusPath)),
	}, "\n")
	quotedWrapper := ShellQuote(wrapper)
	detach := fmt.Sprintf("%s -c %s < /dev/null > /dev/null 2>&1 &", runner, quotedWrapper)

	lines := []string{
		fmt.Sprintf("mkdir -p %s || exit 1", ShellQuote(paths.Dir)),
	}
	if purge := JobPurgeCommand(cfg); purge != "" {
		lines = append(lines, purge)
	}
	lines = append(lines,
		fmt.Sprintf(": > %s || exit 1", ShellQuote(paths.LogPath)),
		"if command -v setsid > /dev/null 2>&1; then",
		"setsid "+detach,
		"else",
		"nohup "+detach,
		"fi",
		fmt.Sprintf("echo %s", ShellQuote(jobID)),
	)
	return strings.Join(lines, "\n"), nil
}

// JobStatusScript builds the shell command that inspects a background job and tails its log.
func JobStatusScript(cfg Config, jobID string, tailLines int) string {
	paths := GetJobPaths(cfg, jobID)
	status := ShellQuote(paths.StatusPath)
	pid := ShellQuote(paths.PIDPath)
	logPath := ShellQuote(paths.LogPath)
	if tailLines < 1 {
		tailLines = 1
	}

	return strings.Join([]string{
		fmt.Sprintf(`if [ -e %s ]; then echo "state=finished"; echo "exitCode=$(cat %s)";`, status, status),
		fmt.Sprintf(`elif [ -e %s ] && kill -0 "$(cat %s)" 2> /dev/null; then echo "state=running"; echo "pid=$(cat %s)";`, pid, pid, pid),
		fmt.Sprintf(`elif [ -e %s ]; then echo "state=orphaned";`, pid),
		fmt.Sprintf(`elif [ -e %s ]; then echo "state=starting";`, logPath),
		`else echo "state=not_found"; fi`,
		fmt.Sprintf(`echo "logBytes=$(wc -c < %s 2> /dev/null || echo 0)"`, logPath),
		fmt.Sprintf("echo %s", ShellQuote(jobLogMarker)),
		fmt.Sprintf("tail -n %d %s 2> /dev/null || true", tailLines, logPath),
	}, "\n")
}

// JobState is the lifecycle state of a detached job.
type JobState string

const (
	JobStarting JobState = "starting"
	JobRunning  JobState = "running"
	JobFinished JobState = "finished"
	JobOrphaned JobState = "orphaned"
	JobNotFound JobState = "not_found"
)

// JobStatus is the parsed result of JobStatusScript.
type JobStatus struct {
	JobID    string   `json:"jobId"`
	State    JobState `json:"state"`
	ExitCode *int     `json:"exitCode,omitempty"`
	PID      *int     `json:"pid,omitempty"`
	LogBytes *int     `json:"logBytes,omitempty"`
	Log      string   `json:"log"`
}

func validJobState(s string) (JobState, bool) {
	switch JobState(s) {
	case JobStarting, JobRunning, JobFinished, JobOrphaned, JobNotFound:
		return JobState(s), true
	default:
		return JobNotFound, false
	}
}

// ParseJobStatus parses the stdout of JobStatusScript into a JobStatus.
func ParseJobStatus(jobID, output string) JobStatus {
	marker := jobLogMarker + "\n"
	header := output
	logText := ""
	if idx := strings.Index(output, marker); idx >= 0 {
		header = output[:idx]
		logText = output[idx+len(marker):]
	}

	fields := make(map[string]string)
	for _, line := range strings.Split(header, "\n") {
		if sep := strings.IndexByte(line, '='); sep > 0 {
			fields[strings.TrimSpace(line[:sep])] = strings.TrimSpace(line[sep+1:])
		}
	}

	state, _ := validJobState(fields["state"])
	out := JobStatus{
		JobID: jobID,
		State: state,
		Log:   logText,
	}

	if raw, ok := fields["exitCode"]; ok && raw != "" {
		if v, err := strconv.Atoi(raw); err == nil {
			out.ExitCode = &v
		}
	}
	if raw, ok := fields["pid"]; ok && raw != "" {
		if v, err := strconv.Atoi(raw); err == nil {
			out.PID = &v
		}
	}
	if raw, ok := fields["logBytes"]; ok && raw != "" {
		if v, err := strconv.Atoi(raw); err == nil {
			out.LogBytes = &v
		}
	}
	return out
}
