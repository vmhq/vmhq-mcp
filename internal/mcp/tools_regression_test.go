package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/vmhq/vmhq-mcp/internal/endpoints"
	"github.com/vmhq/vmhq-mcp/internal/services"
	"github.com/vmhq/vmhq-mcp/internal/ssh"
)

func TestLXCListNoAllowedContainers(t *testing.T) {
	for _, tier := range []endpoints.ToolTier{endpoints.TierRead, endpoints.TierAdmin} {
		for _, output := range []string{"VMID       Status     Lock         Name\n102        running                 excluded\n", "unrecognized output for excluded container"} {
			srv := NewServer(ServerOptions{Tier: tier, ProxmoxSSH: &ssh.Config{Host: "node", AllowedVMIDs: []int{101}},
				SSHRunner: func(context.Context, ssh.Config, string, ssh.ExecOptions) ssh.ExecResult {
					return ssh.ExecResult{Success: &ssh.ExecSuccess{OK: true, Stdout: output}}
				}})
			res, ok := srv.CallTool(t.Context(), RequestContext{}, "proxmox_lxc_list", nil)
			var list struct {
				Containers []ssh.LXCListEntry
				Raw        json.RawMessage
			}
			if !ok || res.IsError || json.Unmarshal([]byte(res.Content[0].Text), &list) != nil || list.Containers == nil || len(list.Containers) != 0 || list.Raw != nil {
				t.Errorf("%s: expected an empty filtered list without raw output, got %+v", tier, res)
			}
		}
	}
}

func TestReadPingRedirectPolicy(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	svc := services.ServiceDefinition{ID: services.ServiceSearXNG, BaseURL: "https://search.example", PingPath: "/"}
	for _, tc := range []struct {
		location string
		want     []string
		status   string
	}{
		{"/other", []string{"/"}, "error"},
		{"/stats", []string{"/", "/stats"}, "ok"},
	} {
		var paths []string
		srv := NewServer(ServerOptions{Services: []services.ServiceDefinition{svc}, Tier: endpoints.TierRead,
			HTTPTransport: rtFunc(func(req *http.Request) (*http.Response, error) {
				paths = append(paths, req.URL.Path)
				rec := httptest.NewRecorder()
				if req.URL.Path == "/" {
					rec.Header().Set("Location", tc.location)
					rec.WriteHeader(http.StatusFound)
				}
				return rec.Result(), nil
			})})
		res, _ := srv.CallTool(t.Context(), RequestContext{}, "vmhq_status", map[string]any{"ping": true})
		var status struct {
			Ping map[string]struct{ Status string }
		}
		if json.Unmarshal([]byte(res.Content[0].Text), &status) != nil || status.Ping["searxng"].Status != tc.status || !slices.Equal(paths, tc.want) {
			t.Errorf("redirect %s: paths %v, result %+v", tc.location, paths, res)
		}
	}
}

func TestAdGuardStatusPaths(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	for _, base := range []string{"https://dns.example/proxy", "https://dns.example/proxy/control/"} {
		var paths []string
		srv := NewServer(ServerOptions{Tier: endpoints.TierRead,
			Services: []services.ServiceDefinition{{ID: services.ServiceAdGuard, BaseURL: base, PingPath: "/control/status"}},
			HTTPTransport: rtFunc(func(req *http.Request) (*http.Response, error) {
				paths = append(paths, req.URL.RequestURI())
				return httptest.NewRecorder().Result(), nil
			})})
		srv.CallTool(t.Context(), RequestContext{}, "vmhq_status", map[string]any{"ping": true})
		srv.CallTool(t.Context(), RequestContext{}, "adguard_operation", map[string]any{"operationId": "status"})
		for _, path := range []string{"/status", "/control/status"} {
			srv.CallTool(t.Context(), RequestContext{}, "adguard_request", map[string]any{"path": path, "query": map[string]any{"a": "b"}})
		}
		if strings.Join(paths, ",") != "/proxy/control/status,/proxy/control/status,/proxy/control/status?a=b,/proxy/control/status?a=b" {
			t.Errorf("%s: unexpected ping, operation or request paths: %v", base, paths)
		}
	}
}

func TestFilteredLXCListCommandError(t *testing.T) {
	srv := NewServer(ServerOptions{
		Tier:       endpoints.TierRead,
		ProxmoxSSH: &ssh.Config{AllowedVMIDs: []int{101}},
		SSHRunner: func(context.Context, ssh.Config, string, ssh.ExecOptions) ssh.ExecResult {
			return ssh.ExecResult{Success: &ssh.ExecSuccess{OK: false, Stdout: "excluded", Stderr: "excluded"}}
		},
	})
	res, _ := srv.CallTool(t.Context(), RequestContext{}, "proxmox_lxc_list", nil)
	if !res.IsError || strings.Contains(res.Content[0].Text, "excluded") {
		t.Fatalf("unexpected command error: %+v", res)
	}
}

func TestSSHExecAndJobStatus(t *testing.T) {
	for _, tc := range []struct {
		tool, target string
		vmid         int
	}{
		{"proxmox_node_exec", "node", 0},
		{"proxmox_lxc_exec", "lxc:101", 101},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			var last ssh.ExecOptions
			var cmd string
			calls := 0
			srv := NewServer(ServerOptions{
				Tier:       endpoints.TierAdmin,
				ProxmoxSSH: &ssh.Config{Host: "node", AllowedVMIDs: []int{101}, ContainerShell: "/bin/sh", JobDir: "/jobs"},
				SSHRunner: func(_ context.Context, _ ssh.Config, command string, opts ssh.ExecOptions) ssh.ExecResult {
					calls++
					last, cmd = opts, command
					if opts.Target != tc.target || opts.RequestID != "r" || opts.Actor != "user" {
						t.Errorf("missing execution context: %+v", opts)
					}
					if strings.Contains(command, "pct exec 101") != (tc.vmid != 0) {
						t.Errorf("wrong target: %s", command)
					}
					return ssh.ExecResult{Success: &ssh.ExecSuccess{OK: true, Stdout: "state=finished\nexitCode=0\nlogBytes=4\n---vmhq-job-log---\ndone"}}
				},
			})
			ctx := RequestContext{RequestID: "r", Actor: "user"}
			args := map[string]any{"command": "cat", "stdin": "input", "timeoutMs": 1234, "maxLength": 2000}
			if tc.vmid != 0 {
				args["vmid"] = tc.vmid
			}
			res, _ := srv.CallTool(t.Context(), ctx, tc.tool, args)
			if res.IsError || calls != 1 || last.Stdin != "input" || last.TimeoutMs != 1234 || last.MaxOutputChars != 2000 {
				t.Fatalf("foreground: %+v %+v", last, res)
			}
			args["background"] = true
			res, _ = srv.CallTool(t.Context(), ctx, tc.tool, args)
			if !res.IsError || calls != 1 {
				t.Fatal("detached jobs must reject stdin before dispatch")
			}
			delete(args, "stdin")
			res, _ = srv.CallTool(t.Context(), ctx, tc.tool, args)
			var job struct{ JobID, Target, Mode string }
			if res.IsError || json.Unmarshal([]byte(res.Content[0].Text), &job) != nil || job.Mode != "background" || job.Target != tc.target || !ssh.JobIDPattern.MatchString(job.JobID) || !strings.Contains(cmd, job.JobID) {
				t.Fatalf("background: %+v", res)
			}
			statusArgs := map[string]any{"jobId": job.JobID, "tailLines": 5}
			if tc.vmid != 0 {
				statusArgs["vmid"] = tc.vmid
			}
			res, _ = srv.CallTool(t.Context(), ctx, "proxmox_job_status", statusArgs)
			var status struct{ State, Log, Target string }
			if res.IsError || json.Unmarshal([]byte(res.Content[0].Text), &status) != nil || status.State != "finished" || status.Log != "done" || status.Target != tc.target || !strings.Contains(cmd, "tail -n 5") {
				t.Fatalf("status: %+v", res)
			}
			statusArgs["vmid"] = 102
			res, _ = srv.CallTool(t.Context(), ctx, "proxmox_job_status", statusArgs)
			if !res.IsError || calls != 3 {
				t.Fatal("disallowed job target reached runner")
			}
		})
	}
}
