package ssh

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

func TestShellHelpersAndRedaction(t *testing.T) {
	if got := ShellQuote("a'b"); got != `'a'\''b'` {
		t.Fatalf("unexpected ShellQuote: %s", got)
	}

	if !IsAllowedShell("/bin/sh") || !IsAllowedShell("/usr/bin/bash") {
		t.Fatal("expected standard shells allowed")
	}
	for _, bad := range []string{"sh", "/bin/sh -c id", "/bin/sh;id", "/bin/sh\n"} {
		if IsAllowedShell(bad) {
			t.Fatalf("expected unsafe shell %q rejected", bad)
		}
	}

	redacted := RedactCommand(`curl -H "Authorization: Bearer supersecret" -H "X-Auth-Token: tok123" && mysql -pmyPass --password="abc"`)
	for _, leaked := range []string{"supersecret", "tok123", "myPass", "abc"} {
		if strings.Contains(redacted, leaked) {
			t.Fatalf("secret %q leaked in %q", leaked, redacted)
		}
	}
	// Truncation to 200 chars.
	longCmd := strings.Repeat("x", 250)
	trunc := RedactCommand(longCmd)
	if !strings.Contains(trunc, "[50 more characters]") {
		t.Fatalf("expected truncation note, got %q", trunc)
	}

	pctOut := "VMID       Status     Lock         Name                \n101        running                 miniflux            \n102        stopped    backup       dns                 \n"
	parsed := ParsePctList(pctOut)
	if len(parsed) != 2 || parsed[0].VMID != 101 || parsed[0].Name != "miniflux" || parsed[0].Lock != "" ||
		parsed[1].VMID != 102 || parsed[1].Lock != "backup" || parsed[1].Name != "dns" {
		t.Fatalf("unexpected pct list parse: %+v", parsed)
	}
}

func TestJobScriptsAndParser(t *testing.T) {
	cfg := Config{JobDir: "/var/log/vmhq-mcp/", JobRetentionDays: 30, ContainerShell: "/bin/sh"}
	id := NewJobID()
	if !JobIDPattern.MatchString(id) {
		t.Fatalf("invalid generated job id: %q", id)
	}

	script, err := BackgroundScript(cfg, "echo hi", id, "/bin/bash")
	if err != nil {
		t.Fatalf("BackgroundScript failed: %v", err)
	}
	if !strings.Contains(script, "setsid") || !strings.Contains(script, "find '/var/log/vmhq-mcp'") {
		t.Fatalf("unexpected background script: %s", script)
	}

	out := "state=finished\nexitCode=0\nlogBytes=12\n---vmhq-job-log---\nhello world\n"
	st := ParseJobStatus(id, out)
	if st.State != JobFinished || st.ExitCode == nil || *st.ExitCode != 0 || st.LogBytes == nil || *st.LogBytes != 12 || st.Log != "hello world\n" {
		t.Fatalf("unexpected parsed job status: %+v", st)
	}
}

func TestKnownHostsFailClosed(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	path := filepath.Join(t.TempDir(), "known-hosts.json")
	t.Setenv("PROXMOX_SSH_KNOWN_HOSTS_PATH", path)

	// Missing file -> empty, no error.
	fp, err := KnownHostKey("192.168.1.10", 22)
	if err != nil || fp != "" {
		t.Fatalf("expected empty on missing file, got %q err=%v", fp, err)
	}

	// Pin and read back.
	if err := RememberHostKey("192.168.1.10", 22, "SHA256:abcdef", gossh.KeyAlgoED25519); err != nil {
		t.Fatalf("RememberHostKey failed: %v", err)
	}
	fp, err = KnownHostKey("192.168.1.10", 22)
	if err != nil || fp != "SHA256:abcdef" {
		t.Fatalf("expected pinned fingerprint, got %q err=%v", fp, err)
	}
	entry, ok, err := KnownHost("192.168.1.10", 22)
	if err != nil || !ok || entry.Fingerprint != "SHA256:abcdef" || entry.KeyType != gossh.KeyAlgoED25519 {
		t.Fatalf("expected pinned entry with keyType, got %+v ok=%v err=%v", entry, ok, err)
	}

	// Corrupt store fails closed.
	if err := os.WriteFile(path, []byte("{bad-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := KnownHostKey("192.168.1.10", 22); err == nil {
		t.Fatal("expected corrupt store to fail closed")
	}

	// Invalid keyType whitespace fails closed.
	if err := os.WriteFile(path, []byte(`{"192.168.1.10:22":{"fingerprint":"SHA256:abcdef","keyType":"ssh-ed25519 extra","firstSeenAt":"2026-08-30T00:00:00Z"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := KnownHost("192.168.1.10", 22); err == nil {
		t.Fatal("expected invalid keyType to fail closed")
	}
}

// startTestSSHServerWithHostKeys spawns a local in-process SSH server with the given host signers.
func startTestSSHServerWithHostKeys(t *testing.T, hostSigners []gossh.Signer, handler func(cmd string, stdin string) (stdout, stderr string, exit int)) (host string, port int, clientKeyPEM string) {
	t.Helper()

	_, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, err := gossh.NewSignerFromKey(clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	pemBlock, err := gossh.MarshalPrivateKey(clientPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	clientKeyPEM = string(pem.EncodeToMemory(pemBlock))

	srvCfg := &gossh.ServerConfig{
		PublicKeyCallback: func(_ gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			if string(key.Marshal()) == string(clientSigner.PublicKey().Marshal()) {
				return &gossh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unknown key")
		},
	}
	for _, hs := range hostSigners {
		srvCfg.AddHostKey(hs)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, chans, reqs, err := gossh.NewServerConn(c, srvCfg)
				if err != nil {
					return
				}
				go gossh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(gossh.UnknownChannelType, "unknown")
						continue
					}
					ch, chReqs, err := newChan.Accept()
					if err != nil {
						continue
					}
					go func(channel gossh.Channel, in <-chan *gossh.Request) {
						defer channel.Close()
						for req := range in {
							if req.Type == "exec" {
								var payload struct{ Command string }
								_ = gossh.Unmarshal(req.Payload, &payload)
								_ = req.Reply(true, nil)
								inBytes, _ := io.ReadAll(channel)
								out, errOut, code := handler(payload.Command, string(inBytes))
								if out != "" {
									_, _ = channel.Write([]byte(out))
								}
								if errOut != "" {
									_, _ = channel.Stderr().Write([]byte(errOut))
								}
								var status [4]byte
								binary.BigEndian.PutUint32(status[:], uint32(code))
								_, _ = channel.SendRequest("exit-status", false, status[:])
								return
							}
							_ = req.Reply(false, nil)
						}
					}(ch, chReqs)
				}
			}(conn)
		}
	}()

	h, pStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(pStr)
	return h, p, clientKeyPEM
}

// startTestSSHServer spawns a local in-process SSH server for end-to-end RunCommand tests.
func startTestSSHServer(t *testing.T, handler func(cmd string, stdin string) (stdout, stderr string, exit int)) (host string, port int, hostFP string, clientKeyPEM string) {
	t.Helper()

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := gossh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	hostFP = HostKeyFingerprint(hostSigner.PublicKey().Marshal())
	host, port, clientKeyPEM = startTestSSHServerWithHostKeys(t, []gossh.Signer{hostSigner}, handler)
	return host, port, hostFP, clientKeyPEM
}

func TestRunCommandEndToEnd(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	khPath := filepath.Join(t.TempDir(), "known-hosts.json")
	t.Setenv("PROXMOX_SSH_KNOWN_HOSTS_PATH", khPath)
	t.Setenv("PROXMOX_SSH_KEY_PATH", "")
	t.Setenv("PROXMOX_SSH_PASSWORD", "")

	host, port, fp, keyPEM := startTestSSHServer(t, func(cmd, stdin string) (string, string, int) {
		switch cmd {
		case "echo-stdin":
			return "got:" + stdin, "", 0
		case "big":
			return strings.Repeat("A", 50), strings.Repeat("E", 40), 2
		case "slow":
			time.Sleep(500 * time.Millisecond)
			return "late", "", 0
		default:
			return "ok", "", 0
		}
	})

	// Missing credentials error.
	t.Setenv("PROXMOX_SSH_KEY", "")
	cfg := Config{Host: host, Port: port, User: "root", TimeoutMs: 5000, MaxOutputChars: 1000, ContainerShell: "/bin/sh"}
	res := RunCommand(context.Background(), cfg, "echo-stdin", ExecOptions{})
	if !res.IsFailure() || res.Failure.Error.Type != ErrMissingCredentials {
		t.Fatalf("expected missing credentials, got %+v", res)
	}

	// TOFU first use succeeds and pins key; stdin works.
	t.Setenv("PROXMOX_SSH_KEY", keyPEM)
	res = RunCommand(context.Background(), cfg, "echo-stdin", ExecOptions{Stdin: "hello"})
	if res.IsFailure() || !res.Success.OK || res.Success.Stdout != "got:hello" {
		t.Fatalf("expected TOFU exec success, got %+v", res)
	}

	// Explicit wrong fingerprint fails with ssh_host_key_mismatch.
	wrongCfg := cfg
	wrongCfg.HostFingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	res = RunCommand(context.Background(), wrongCfg, "echo-stdin", ExecOptions{})
	if !res.IsFailure() || res.Failure.Error.Type != ErrHostKeyMismatch {
		t.Fatalf("expected ssh_host_key_mismatch, got %+v", res)
	}

	// Explicit matching fingerprint + output truncation + non-zero exit.
	pinnedCfg := cfg
	pinnedCfg.HostFingerprint = fp
	res = RunCommand(context.Background(), pinnedCfg, "big", ExecOptions{MaxOutputChars: 10})
	if res.IsFailure() || res.Success.OK || res.Success.ExitCode == nil || *res.Success.ExitCode != 2 {
		t.Fatalf("expected exit code 2, got %+v", res)
	}
	if res.Success.Truncated == nil || res.Success.Truncated.StdoutDropped != 40 || res.Success.Truncated.StderrDropped != 30 {
		t.Fatalf("unexpected truncation: %+v", res.Success.Truncated)
	}

	// Timeout aborts command.
	res = RunCommand(context.Background(), pinnedCfg, "slow", ExecOptions{TimeoutMs: 120})
	if !res.IsFailure() || res.Failure.Error.Type != ErrTimeout {
		t.Fatalf("expected ssh_timeout, got %+v", res)
	}

	// Corrupt TOFU store fails closed with ssh_host_key_store_failed.
	_ = os.WriteFile(khPath, []byte("not-json"), 0o600)
	res = RunCommand(context.Background(), cfg, "echo-stdin", ExecOptions{})
	if !res.IsFailure() || res.Failure.Error.Type != ErrHostKeyStoreFailed {
		t.Fatalf("expected ssh_host_key_store_failed, got %+v", res)
	}
}

func TestHostKeyAlgorithmNegotiation(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	t.Setenv("PROXMOX_SSH_KEY_PATH", "")
	t.Setenv("PROXMOX_SSH_PASSWORD", "")

	// Generate ECDSA, RSA, and ED25519 host keys; register ECDSA and RSA before ED25519
	// so golang.org/x/crypto/ssh's default HostKeyAlgorithms would negotiate ECDSA.
	ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaSigner, err := gossh.NewSignerFromKey(ecdsaPriv)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaFP := HostKeyFingerprint(ecdsaSigner.PublicKey().Marshal())

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaSigner, err := gossh.NewSignerFromKey(rsaPriv)
	if err != nil {
		t.Fatal(err)
	}
	rsaFP := HostKeyFingerprint(rsaSigner.PublicKey().Marshal())

	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSigner, err := gossh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	edFP := HostKeyFingerprint(edSigner.PublicKey().Marshal())

	host, port, keyPEM := startTestSSHServerWithHostKeys(
		t,
		[]gossh.Signer{ecdsaSigner, rsaSigner, edSigner},
		func(cmd, _ string) (string, string, int) {
			return "ok:" + cmd, "", 0
		},
	)
	t.Setenv("PROXMOX_SSH_KEY", keyPEM)

	cfg := Config{Host: host, Port: port, User: "root", TimeoutMs: 5000, MaxOutputChars: 1000, ContainerShell: "/bin/sh"}
	hostKey := HostKeyFor(host, port)

	t.Run("legacy known-hosts without keyType matches ED25519 and backfills keyType", func(t *testing.T) {
		khPath := filepath.Join(t.TempDir(), "known-hosts.json")
		t.Setenv("PROXMOX_SSH_KNOWN_HOSTS_PATH", khPath)

		legacyFirstSeen := "2026-08-30T12:00:00Z"
		legacy := map[string]map[string]string{
			hostKey: {
				"fingerprint": edFP,
				"firstSeenAt": legacyFirstSeen,
			},
		}
		raw, _ := json.Marshal(legacy)
		if err := os.WriteFile(khPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}

		res := RunCommand(context.Background(), cfg, "pct list", ExecOptions{})
		if res.IsFailure() || !res.Success.OK || res.Success.Stdout != "ok:pct list" {
			t.Fatalf("expected legacy ED25519 pin to connect, got %+v", res)
		}

		entry, ok, err := KnownHost(host, port)
		if err != nil || !ok {
			t.Fatalf("expected known host entry, got ok=%v err=%v", ok, err)
		}
		if entry.Fingerprint != edFP || entry.FirstSeenAt != legacyFirstSeen || entry.KeyType != gossh.KeyAlgoED25519 {
			t.Fatalf("unexpected backfilled entry: %+v", entry)
		}

		// Subsequent connection uses the pinned keyType directly.
		res = RunCommand(context.Background(), cfg, "second", ExecOptions{})
		if res.IsFailure() || !res.Success.OK || res.Success.Stdout != "ok:second" {
			t.Fatalf("expected second connection with pinned keyType to succeed, got %+v", res)
		}
	})

	t.Run("mismatched fingerprint fails with ssh_host_key_mismatch and preserves store", func(t *testing.T) {
		khPath := filepath.Join(t.TempDir(), "known-hosts.json")
		t.Setenv("PROXMOX_SSH_KNOWN_HOSTS_PATH", khPath)

		wrongFP := "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		orig := map[string]KnownHostEntry{
			hostKey: {
				Fingerprint: wrongFP,
				FirstSeenAt: "2026-08-30T12:00:00Z",
			},
		}
		raw, _ := json.Marshal(orig)
		if err := os.WriteFile(khPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}

		res := RunCommand(context.Background(), cfg, "pct list", ExecOptions{})
		if !res.IsFailure() || res.Failure.Error.Type != ErrHostKeyMismatch {
			t.Fatalf("expected ssh_host_key_mismatch, got %+v", res)
		}

		entry, ok, err := KnownHost(host, port)
		if err != nil || !ok || entry.Fingerprint != wrongFP || entry.KeyType != "" {
			t.Fatalf("expected store unchanged after mismatch, got %+v ok=%v err=%v", entry, ok, err)
		}
	})

	t.Run("pinned ECDSA keyType negotiates ECDSA even when ED25519 is offered", func(t *testing.T) {
		khPath := filepath.Join(t.TempDir(), "known-hosts.json")
		t.Setenv("PROXMOX_SSH_KNOWN_HOSTS_PATH", khPath)

		if err := RememberHostKey(host, port, ecdsaFP, gossh.KeyAlgoECDSA256); err != nil {
			t.Fatal(err)
		}
		res := RunCommand(context.Background(), cfg, "ecdsa-check", ExecOptions{})
		if res.IsFailure() || !res.Success.OK || res.Success.Stdout != "ok:ecdsa-check" {
			t.Fatalf("expected pinned ECDSA connection to succeed, got %+v", res)
		}
	})

	t.Run("pinned RSA keyType negotiates RSA even when ED25519 and ECDSA are offered", func(t *testing.T) {
		khPath := filepath.Join(t.TempDir(), "known-hosts.json")
		t.Setenv("PROXMOX_SSH_KNOWN_HOSTS_PATH", khPath)

		if err := RememberHostKey(host, port, rsaFP, gossh.KeyAlgoRSA); err != nil {
			t.Fatal(err)
		}
		res := RunCommand(context.Background(), cfg, "rsa-check", ExecOptions{})
		if res.IsFailure() || !res.Success.OK || res.Success.Stdout != "ok:rsa-check" {
			t.Fatalf("expected pinned RSA connection to succeed, got %+v", res)
		}
	})

	t.Run("pinned ED25519 refuses ECDSA-only server without falling back", func(t *testing.T) {
		ecdsaOnlyHost, ecdsaOnlyPort, ecdsaOnlyKeyPEM := startTestSSHServerWithHostKeys(
			t,
			[]gossh.Signer{ecdsaSigner},
			func(cmd, _ string) (string, string, int) {
				return "ok:" + cmd, "", 0
			},
		)
		t.Setenv("PROXMOX_SSH_KEY", ecdsaOnlyKeyPEM)

		khPath := filepath.Join(t.TempDir(), "known-hosts.json")
		t.Setenv("PROXMOX_SSH_KNOWN_HOSTS_PATH", khPath)

		if err := RememberHostKey(ecdsaOnlyHost, ecdsaOnlyPort, edFP, gossh.KeyAlgoED25519); err != nil {
			t.Fatal(err)
		}
		ecdsaCfg := Config{Host: ecdsaOnlyHost, Port: ecdsaOnlyPort, User: "root", TimeoutMs: 5000, MaxOutputChars: 1000, ContainerShell: "/bin/sh"}
		res := RunCommand(context.Background(), ecdsaCfg, "pct list", ExecOptions{})
		if !res.IsFailure() || res.Failure.Error.Type != ErrHostKeyMismatch {
			t.Fatalf("expected ssh_host_key_mismatch when server lacks pinned keyType, got %+v", res)
		}

		entry, ok, err := KnownHost(ecdsaOnlyHost, ecdsaOnlyPort)
		if err != nil || !ok || entry.Fingerprint != edFP || entry.KeyType != gossh.KeyAlgoED25519 {
			t.Fatalf("expected pinned ED25519 entry preserved, got %+v ok=%v err=%v", entry, ok, err)
		}
	})

	t.Run("fresh TOFU prefers ED25519 and persists keyType", func(t *testing.T) {
		t.Setenv("PROXMOX_SSH_KEY", keyPEM)
		khPath := filepath.Join(t.TempDir(), "known-hosts.json")
		t.Setenv("PROXMOX_SSH_KNOWN_HOSTS_PATH", khPath)

		res := RunCommand(context.Background(), cfg, "tofu", ExecOptions{})
		if res.IsFailure() || !res.Success.OK || res.Success.Stdout != "ok:tofu" {
			t.Fatalf("expected fresh TOFU connection to succeed, got %+v", res)
		}

		entry, ok, err := KnownHost(host, port)
		if err != nil || !ok {
			t.Fatalf("expected persisted TOFU entry, got ok=%v err=%v", ok, err)
		}
		if entry.Fingerprint != edFP || entry.KeyType != gossh.KeyAlgoED25519 {
			t.Fatalf("expected ED25519 fingerprint and keyType, got %+v", entry)
		}
	})
}
