package ssh

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ShellQuote single-quotes a value for POSIX shells so arguments can never break out.
func ShellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

var shellPattern = regexp.MustCompile(`^/[A-Za-z0-9_.\-/]{1,127}$`)

// IsAllowedShell reports whether value is a plain absolute interpreter path.
func IsAllowedShell(value string) bool {
	return shellPattern.MatchString(value)
}

// AssertShellAllowed validates an optional caller-supplied shell.
func AssertShellAllowed(shell string) string {
	if shell == "" {
		return ""
	}
	if !IsAllowedShell(shell) {
		return "shell must be an absolute path to an interpreter, for example /bin/bash."
	}
	return ""
}

// ResolveShell returns shell (or fallback when empty), returning an error if unsafe.
func ResolveShell(fallback, shell string) (string, error) {
	candidate := shell
	if candidate == "" {
		candidate = fallback
	}
	if !IsAllowedShell(candidate) {
		return "", fmt.Errorf("Refusing to build a command with an unsafe shell: %s", candidate)
	}
	return candidate, nil
}

var (
	secretKVRe     = regexp.MustCompile(`(?i)((?:password|passwd|pwd|token|secret|api[-_]?key|access[-_]?key)\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s'"]+)`)
	secretFlagPRe  = regexp.MustCompile(`(-p)("[^"]*"|'[^']*'|[^\s'"]+)`)
	secretHeaderRe = regexp.MustCompile(`(?i)((?:authorization|x-auth-token|x-api-key)\s*:\s*)([^'"\n;&|]+)`)
	secretBearerRe = regexp.MustCompile(`(?i)(\bBearer\s+)([^\s'"]+)`)
)

func replaceSecret(re *regexp.Regexp, input string) string {
	return re.ReplaceAllStringFunc(input, func(match string) string {
		parts := re.FindStringSubmatch(match)
		if len(parts) < 3 {
			return match
		}
		if strings.HasPrefix(parts[2], "***") {
			return match
		}
		return parts[1] + "***"
	})
}

const maxLoggedCommandChars = 200

// RedactCommand masks known secret patterns and truncates to maxChars (default 200).
func RedactCommand(command string, maxChars ...int) string {
	limit := maxLoggedCommandChars
	if len(maxChars) > 0 && maxChars[0] > 0 {
		limit = maxChars[0]
	}

	redacted := command
	redacted = replaceSecret(secretKVRe, redacted)
	redacted = replaceSecret(secretFlagPRe, redacted)
	redacted = replaceSecret(secretHeaderRe, redacted)
	redacted = replaceSecret(secretBearerRe, redacted)

	runes := []rune(redacted)
	if len(runes) <= limit {
		return redacted
	}
	return fmt.Sprintf("%s… [%d more characters]", string(runes[:limit]), len(runes)-limit)
}

// NodeCommand wraps command in `sudo -n /bin/sh -c` when cfg.Sudo is enabled.
func NodeCommand(cfg Config, command string) string {
	if cfg.Sudo {
		return "sudo -n /bin/sh -c " + ShellQuote(command)
	}
	return command
}

// AssertVMIDAllowed validates vmid against positivity and cfg.AllowedVMIDs.
func AssertVMIDAllowed(cfg Config, vmid int) string {
	if vmid <= 0 {
		return "vmid must be a positive integer."
	}
	if len(cfg.AllowedVMIDs) > 0 {
		found := false
		for _, id := range cfg.AllowedVMIDs {
			if id == vmid {
				found = true
				break
			}
		}
		if !found {
			strs := make([]string, len(cfg.AllowedVMIDs))
			for i, id := range cfg.AllowedVMIDs {
				strs[i] = strconv.Itoa(id)
			}
			return fmt.Sprintf("Container %d is not in PROXMOX_SSH_ALLOWED_VMIDS (%s).", vmid, strings.Join(strs, ", "))
		}
	}
	return ""
}

// LXCCommand builds the `pct exec` command for running inside an LXC container.
func LXCCommand(cfg Config, vmid int, command, shell string) (string, error) {
	resolved, err := ResolveShell(cfg.ContainerShell, shell)
	if err != nil {
		return "", err
	}
	return NodeCommand(cfg, fmt.Sprintf("pct exec %d -- %s -c %s", vmid, ShellQuote(resolved), ShellQuote(command))), nil
}

// LXCListEntry represents one row from `pct list`.
type LXCListEntry struct {
	VMID   int    `json:"vmid"`
	Status string `json:"status"`
	Lock   string `json:"lock,omitempty"`
	Name   string `json:"name,omitempty"`
}

var pctHeaderRe = regexp.MustCompile(`^\s*VMID`)

// ParsePctList parses fixed-width `pct list` output using header column offsets.
func ParsePctList(output string) []LXCListEntry {
	rawLines := strings.Split(output, "\n")
	lines := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 || !pctHeaderRe.MatchString(lines[0]) {
		return []LXCListEntry{}
	}

	header := lines[0]
	type col struct {
		name  string
		start int
	}
	colNames := []string{"VMID", "Status", "Lock", "Name"}
	present := make([]col, 0, len(colNames))
	for _, name := range colNames {
		if idx := strings.Index(header, name); idx >= 0 {
			present = append(present, col{name: name, start: idx})
		}
	}

	entries := make([]LXCListEntry, 0, len(lines)-1)
	for _, line := range lines[1:] {
		vals := make(map[string]string, len(present))
		for i, c := range present {
			if c.start >= len(line) {
				vals[c.name] = ""
				continue
			}
			end := len(line)
			if i+1 < len(present) && present[i+1].start < end {
				end = present[i+1].start
			}
			vals[c.name] = strings.TrimSpace(line[c.start:end])
		}
		vmid, err := strconv.Atoi(vals["VMID"])
		if err != nil {
			continue
		}
		entries = append(entries, LXCListEntry{
			VMID:   vmid,
			Status: vals["Status"],
			Lock:   vals["Lock"],
			Name:   vals["Name"],
		})
	}
	return entries
}

// runeCount returns the number of UTF-8 runes in s.
func runeCount(s string) int {
	return utf8.RuneCountInString(s)
}
