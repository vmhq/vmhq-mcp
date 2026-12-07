// Package ssh provides Proxmox node and LXC container command execution over SSH,
// including fail-closed TOFU host-key pinning and detached background jobs.
package ssh

// Config configures SSH access to a Proxmox node.
type Config struct {
	Host             string
	Port             int
	User             string
	HostFingerprint  string // Optional OpenSSH SHA256:<base64> fingerprint
	TimeoutMs        int
	MaxOutputChars   int
	AllowedVMIDs     []int
	Sudo             bool
	ContainerShell   string
	JobDir           string
	JobRetentionDays int
}

// ErrorType classifies normalized SSH execution failures.
type ErrorType string

const (
	ErrMissingCredentials ErrorType = "missing_upstream_credentials"
	ErrInvalidRequest     ErrorType = "invalid_request"
	ErrTimeout            ErrorType = "ssh_timeout"
	ErrAuthFailed         ErrorType = "ssh_auth_failed"
	ErrHostKeyMismatch    ErrorType = "ssh_host_key_mismatch"
	ErrHostKeyStoreFailed ErrorType = "ssh_host_key_store_failed"
	ErrConnectionError    ErrorType = "ssh_connection_error"
)

// ExecOptions configures a single RunCommand call.
type ExecOptions struct {
	Stdin          string
	TimeoutMs      int
	MaxOutputChars int
	Target         string // "node" or "lxc:<vmid>"
	RequestID      string
	Actor          string
}

// TruncatedInfo reports how many output characters were dropped when capped.
type TruncatedInfo struct {
	StdoutDropped int `json:"stdoutDropped"`
	StderrDropped int `json:"stderrDropped"`
}

// ExecSuccess is returned when an SSH command completes (even with non-zero exit).
type ExecSuccess struct {
	OK         bool           `json:"ok"`
	Host       string         `json:"host"`
	User       string         `json:"user"`
	Target     string         `json:"target"`
	Command    string         `json:"command"`
	ExitCode   *int           `json:"exitCode"`
	Signal     string         `json:"signal,omitempty"`
	Stdout     string         `json:"stdout"`
	Stderr     string         `json:"stderr"`
	Truncated  *TruncatedInfo `json:"truncated,omitempty"`
	DurationMs int64          `json:"durationMs"`
}

// ErrorDetail is the inner error object for ExecFailure.
type ErrorDetail struct {
	Type      ErrorType `json:"type"`
	Service   string    `json:"service"`
	Message   string    `json:"message"`
	Retryable bool      `json:"retryable"`
}

// ExecFailure is returned when SSH execution could not run or complete.
type ExecFailure struct {
	Error ErrorDetail `json:"error"`
}

// ExecResult wraps either a Success or a Failure.
type ExecResult struct {
	Success *ExecSuccess
	Failure *ExecFailure
}

// IsFailure reports whether ExecResult represents a failure.
func (r ExecResult) IsFailure() bool {
	return r.Failure != nil
}

// Payload returns the JSON-serializable struct (either *ExecSuccess or *ExecFailure).
func (r ExecResult) Payload() any {
	if r.Failure != nil {
		return r.Failure
	}
	return r.Success
}

// MakeError builds a normalized ExecResult failure.
func MakeError(errType ErrorType, message string, retryable bool) ExecResult {
	return ExecResult{
		Failure: &ExecFailure{
			Error: ErrorDetail{
				Type:      errType,
				Service:   "proxmox_ssh",
				Message:   message,
				Retryable: retryable,
			},
		},
	}
}
