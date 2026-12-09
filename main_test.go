package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestNormalizedVersion(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{in: "dev", want: "dev"},
		{in: "1.2.3", want: "v1.2.3"},
		{in: "v1.2.3", want: "v1.2.3"},
		{in: "0.1.0-rc1", want: "v0.1.0-rc1"},
	}
	for _, tc := range tests {
		if got := normalizedVersion(tc.in); got != tc.want {
			t.Errorf("normalizedVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestReorderArgs(t *testing.T) {
	valueFlags := map[string]bool{"timeout": true, "cache-dir": true}
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "flag after positional",
			in:   []string{"example.com", "--json"},
			want: []string{"--json", "example.com"},
		},
		{
			name: "value flag after positional",
			in:   []string{"example.com", "--timeout", "5s", "--json"},
			want: []string{"--timeout", "5s", "--json", "example.com"},
		},
		{
			name: "equals value flag after positional",
			in:   []string{"example.com", "--cache-dir=/tmp/c", "--offline"},
			want: []string{"--cache-dir=/tmp/c", "--offline", "example.com"},
		},
		{
			name: "double dash stops reordering",
			in:   []string{"--json", "--", "-weird"},
			want: []string{"--json", "--", "-weird"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := reorderArgs(tc.in, valueFlags)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("reorderArgs(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestCLIVersionHelpAndExitCodes(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "no args usage", args: nil, wantCode: exitUsage, wantStderr: "Usage: domobs"},
		{name: "version subcommand", args: []string{"version"}, wantCode: exitOK, wantStdout: "domobs version"},
		{name: "--version flag", args: []string{"--version"}, wantCode: exitOK, wantStdout: "domobs version"},
		{name: "-v flag", args: []string{"-v"}, wantCode: exitOK, wantStdout: "domobs version"},
		{name: "help root", args: []string{"help"}, wantCode: exitOK, wantStdout: "Usage: domobs"},
		{name: "help tls", args: []string{"help", "tls"}, wantCode: exitOK, wantStdout: "--no-color"},
		{name: "help cert", args: []string{"help", "cert"}, wantCode: exitOK, wantStdout: "--no-color"},
		{name: "help pqc", args: []string{"help", "pqc"}, wantCode: exitOK, wantStdout: "--no-color"},
		{name: "tls --help", args: []string{"tls", "--help"}, wantCode: exitOK, wantStderr: "Usage: domobs tls"},
		{name: "cert --help", args: []string{"cert", "--help"}, wantCode: exitOK, wantStderr: "Usage: domobs cert"},
		{name: "pqc --help", args: []string{"pqc", "--help"}, wantCode: exitOK, wantStderr: "Usage: domobs pqc"},
		{name: "unknown command", args: []string{"bogus"}, wantCode: exitUsage, wantStderr: "unknown command"},
		{name: "help unknown command", args: []string{"help", "bogus"}, wantCode: exitUsage, wantStderr: "unknown command"},
		{name: "tls missing target", args: []string{"tls"}, wantCode: exitUsage, wantStderr: "missing required"},
		{name: "tls extra args", args: []string{"tls", "a.example", "b.example"}, wantCode: exitUsage, wantStderr: "extra argument"},
		{name: "tls invalid target", args: []string{"tls", "ftp://example.com"}, wantCode: exitUsage, wantStderr: "invalid target"},
		{name: "tls negative timeout", args: []string{"tls", "--timeout", "-1s", "example.com"}, wantCode: exitUsage, wantStderr: "--timeout must be greater than 0"},
		{name: "cert unknown flag", args: []string{"cert", "--nope", "example.com"}, wantCode: exitUsage},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, &stdout, &stderr)
			if code != tc.wantCode {
				t.Fatalf("run(%v) code = %d, want %d (stdout=%q stderr=%q)", tc.args, code, tc.wantCode, stdout.String(), stderr.String())
			}
			if tc.wantStdout != "" && !strings.Contains(stdout.String(), tc.wantStdout) {
				t.Errorf("stdout = %q, want substring %q", stdout.String(), tc.wantStdout)
			}
			if tc.wantStderr != "" && !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Errorf("stderr = %q, want substring %q", stderr.String(), tc.wantStderr)
			}
		})
	}
}

func startLocalTLSServer(t *testing.T) (string, func()) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestEndToEndLocalTLSServer(t *testing.T) {
	addr, cleanup := startLocalTLSServer(t)
	defer cleanup()

	cacheDir := t.TempDir()

	t.Run("tls human output", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"tls", "--no-color", "--timeout", "5s", addr}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("tls failed: code=%d stderr=%q", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "domobs tls") || !strings.Contains(stdout.String(), "Protocols") {
			t.Errorf("unexpected tls stdout: %q", stdout.String())
		}
		if strings.Contains(stdout.String(), "\x1b[") {
			t.Errorf("unexpected ANSI escapes in --no-color output: %q", stdout.String())
		}
	})

	t.Run("cert --offline human output", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"cert", "--no-color", "--offline", "--cache-dir", cacheDir, "--timeout", "5s", addr}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("cert failed: code=%d stderr=%q", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "domobs cert") || !strings.Contains(stdout.String(), "Presented Chain") {
			t.Errorf("unexpected cert stdout: %q", stdout.String())
		}
	})

	t.Run("pqc --offline --json output with flag after target", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"pqc", addr, "--offline", "--cache-dir", cacheDir, "--timeout", "5s", "--json"}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("pqc failed: code=%d stderr=%q", code, stderr.String())
		}
		var parsed map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
			t.Fatalf("pqc JSON unmarshal failed: %v\noutput:\n%s", err, stdout.String())
		}
		if parsed["type"] != "pqc" {
			t.Errorf("type = %v, want pqc", parsed["type"])
		}
	})
}

func TestConnectionRefusedReturnsExitRuntime(t *testing.T) {
	// Bind and immediately close a loopback listener to obtain a closed port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	var stdout, stderr bytes.Buffer
	code := run([]string{"tls", "--timeout", "2s", closedAddr}, &stdout, &stderr)
	if code != exitRuntime {
		t.Fatalf("expected exitRuntime (%d) for connection refused, got %d (stdout=%q stderr=%q)", exitRuntime, code, stdout.String(), stderr.String())
	}
	if stderr.Len() == 0 {
		t.Error("expected error message on stderr")
	}
}
