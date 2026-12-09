package target

import (
	"strings"
	"testing"
)

func TestParseValid(t *testing.T) {
	tests := []struct {
		name         string
		raw          string
		defaultPort  int
		wantHost     string
		wantASCII    string
		wantPort     int
		wantExplicit bool
		wantAddr     string
		wantIsURL    bool
		wantScheme   string
		wantPath     string
		wantQuery    string
		wantIsIP     bool
	}{
		{
			name:        "bare domain default port 443",
			raw:         "example.com",
			defaultPort: 0,
			wantHost:    "example.com",
			wantASCII:   "example.com",
			wantPort:    443,
			wantAddr:    "example.com:443",
		},
		{
			name:        "bare domain with custom default port",
			raw:         "example.com",
			defaultPort: 8443,
			wantHost:    "example.com",
			wantASCII:   "example.com",
			wantPort:    8443,
			wantAddr:    "example.com:8443",
		},
		{
			name:        "subdomain preserved and lowercased",
			raw:         "API.Sub.Example.COM",
			defaultPort: 443,
			wantHost:    "api.sub.example.com",
			wantASCII:   "api.sub.example.com",
			wantPort:    443,
			wantAddr:    "api.sub.example.com:443",
		},
		{
			name:        "FQDN trailing dot stripped",
			raw:         "example.com.",
			defaultPort: 443,
			wantHost:    "example.com",
			wantASCII:   "example.com",
			wantPort:    443,
			wantAddr:    "example.com:443",
		},
		{
			name:        "leading and trailing whitespace trimmed",
			raw:         "  example.com  ",
			defaultPort: 443,
			wantHost:    "example.com",
			wantASCII:   "example.com",
			wantPort:    443,
			wantAddr:    "example.com:443",
		},
		{
			name:         "host:port explicit",
			raw:          "example.com:8443",
			defaultPort:  443,
			wantHost:     "example.com",
			wantASCII:    "example.com",
			wantPort:     8443,
			wantExplicit: true,
			wantAddr:     "example.com:8443",
		},
		{
			name:         "host:443 explicit default port",
			raw:          "example.com:443",
			defaultPort:  443,
			wantHost:     "example.com",
			wantASCII:    "example.com",
			wantPort:     443,
			wantExplicit: true,
			wantAddr:     "example.com:443",
		},
		{
			name:        "https URL with path and query",
			raw:         "https://example.com/path?q=1",
			defaultPort: 443,
			wantHost:    "example.com",
			wantASCII:   "example.com",
			wantPort:    443,
			wantAddr:    "example.com:443",
			wantIsURL:   true,
			wantScheme:  "https",
			wantPath:    "/path",
			wantQuery:   "q=1",
		},
		{
			name:         "https URL with explicit port and trailing slash",
			raw:          "https://example.com:8443/",
			defaultPort:  443,
			wantHost:     "example.com",
			wantASCII:    "example.com",
			wantPort:     8443,
			wantExplicit: true,
			wantAddr:     "example.com:8443",
			wantIsURL:    true,
			wantScheme:   "https",
			wantPath:     "/",
		},
		{
			name:        "http URL scheme accepted",
			raw:         "http://sub.example.com/status",
			defaultPort: 443,
			wantHost:    "sub.example.com",
			wantASCII:   "sub.example.com",
			wantPort:    443,
			wantAddr:    "sub.example.com:443",
			wantIsURL:   true,
			wantScheme:  "http",
			wantPath:    "/status",
		},
		{
			name:         "tls URL scheme accepted",
			raw:          "tls://mail.example.com:465",
			defaultPort:  443,
			wantHost:     "mail.example.com",
			wantASCII:    "mail.example.com",
			wantPort:     465,
			wantExplicit: true,
			wantAddr:     "mail.example.com:465",
			wantIsURL:    true,
			wantScheme:   "tls",
		},
		{
			name:        "bare IPv4 address",
			raw:         "192.0.2.10",
			defaultPort: 443,
			wantHost:    "192.0.2.10",
			wantASCII:   "192.0.2.10",
			wantPort:    443,
			wantAddr:    "192.0.2.10:443",
			wantIsIP:    true,
		},
		{
			name:         "IPv4 with explicit port",
			raw:          "127.0.0.1:8443",
			defaultPort:  443,
			wantHost:     "127.0.0.1",
			wantASCII:    "127.0.0.1",
			wantPort:     8443,
			wantExplicit: true,
			wantAddr:     "127.0.0.1:8443",
			wantIsIP:     true,
		},
		{
			name:        "bare unbracketed IPv6 address",
			raw:         "::1",
			defaultPort: 443,
			wantHost:    "::1",
			wantASCII:   "::1",
			wantPort:    443,
			wantAddr:    "[::1]:443",
			wantIsIP:    true,
		},
		{
			name:        "bracketed IPv6 address without port",
			raw:         "[::1]",
			defaultPort: 443,
			wantHost:    "::1",
			wantASCII:   "::1",
			wantPort:    443,
			wantAddr:    "[::1]:443",
			wantIsIP:    true,
		},
		{
			name:         "bracketed IPv6 with explicit port",
			raw:          "[::1]:8443",
			defaultPort:  443,
			wantHost:     "::1",
			wantASCII:    "::1",
			wantPort:     8443,
			wantExplicit: true,
			wantAddr:     "[::1]:8443",
			wantIsIP:     true,
		},
		{
			name:         "https URL with bracketed IPv6 and port",
			raw:          "https://[2001:db8::1]:9443/v1",
			defaultPort:  443,
			wantHost:     "2001:db8::1",
			wantASCII:    "2001:db8::1",
			wantPort:     9443,
			wantExplicit: true,
			wantAddr:     "[2001:db8::1]:9443",
			wantIsURL:    true,
			wantScheme:   "https",
			wantPath:     "/v1",
			wantIsIP:     true,
		},
		{
			name:        "IDN domain normalized to punycode",
			raw:         "bücher.example",
			defaultPort: 443,
			wantHost:    "bücher.example",
			wantASCII:   "xn--bcher-kva.example",
			wantPort:    443,
			wantAddr:    "xn--bcher-kva.example:443",
		},
		{
			name:         "IDN domain in URL with explicit port",
			raw:          "https://bücher.example:8443/shop",
			defaultPort:  443,
			wantHost:     "bücher.example",
			wantASCII:    "xn--bcher-kva.example",
			wantPort:     8443,
			wantExplicit: true,
			wantAddr:     "xn--bcher-kva.example:8443",
			wantIsURL:    true,
			wantScheme:   "https",
			wantPath:     "/shop",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(tc.raw, tc.defaultPort)
			if err != nil {
				t.Fatalf("Parse(%q, %d) unexpected error: %v", tc.raw, tc.defaultPort, err)
			}
			if got.Raw != tc.raw {
				t.Errorf("Raw = %q, want %q", got.Raw, tc.raw)
			}
			if got.Host != tc.wantHost {
				t.Errorf("Host = %q, want %q", got.Host, tc.wantHost)
			}
			if got.ASCIIHost != tc.wantASCII {
				t.Errorf("ASCIIHost = %q, want %q", got.ASCIIHost, tc.wantASCII)
			}
			if got.Port != tc.wantPort {
				t.Errorf("Port = %d, want %d", got.Port, tc.wantPort)
			}
			if got.ExplicitPort != tc.wantExplicit {
				t.Errorf("ExplicitPort = %v, want %v", got.ExplicitPort, tc.wantExplicit)
			}
			if got.Address != tc.wantAddr {
				t.Errorf("Address = %q, want %q", got.Address, tc.wantAddr)
			}
			if got.IsURL != tc.wantIsURL {
				t.Errorf("IsURL = %v, want %v", got.IsURL, tc.wantIsURL)
			}
			if got.Scheme != tc.wantScheme {
				t.Errorf("Scheme = %q, want %q", got.Scheme, tc.wantScheme)
			}
			if got.Path != tc.wantPath {
				t.Errorf("Path = %q, want %q", got.Path, tc.wantPath)
			}
			if got.Query != tc.wantQuery {
				t.Errorf("Query = %q, want %q", got.Query, tc.wantQuery)
			}
			if got.IsIP != tc.wantIsIP {
				t.Errorf("IsIP = %v, want %v", got.IsIP, tc.wantIsIP)
			}
		})
	}
}

func TestParseInvalid(t *testing.T) {
	tests := []struct {
		name        string
		raw         string
		defaultPort int
		wantErrSub  string
	}{
		{name: "empty string", raw: "", defaultPort: 443, wantErrSub: "empty"},
		{name: "whitespace only", raw: "   \t  ", defaultPort: 443, wantErrSub: "empty"},
		{name: "embedded space", raw: "example .com", defaultPort: 443, wantErrSub: "whitespace"},
		{name: "control character", raw: "example.com\x00", defaultPort: 443, wantErrSub: "control"},
		{name: "DEL control character", raw: "example.com\x7f", defaultPort: 443, wantErrSub: "control"},
		{name: "invalid default port negative", raw: "example.com", defaultPort: -1, wantErrSub: "invalid default port"},
		{name: "invalid default port too high", raw: "example.com", defaultPort: 70000, wantErrSub: "invalid default port"},
		{name: "port 0", raw: "example.com:0", defaultPort: 443, wantErrSub: "out of range"},
		{name: "port 70000", raw: "example.com:70000", defaultPort: 443, wantErrSub: "out of range"},
		{name: "non-numeric port", raw: "example.com:abc", defaultPort: 443, wantErrSub: "numeric"},
		{name: "empty port after colon", raw: "example.com:", defaultPort: 443, wantErrSub: "empty port"},
		{name: "URL empty port", raw: "https://example.com:", defaultPort: 443, wantErrSub: "empty port"},
		{name: "missing host with port", raw: ":443", defaultPort: 443, wantErrSub: "missing host"},
		{name: "unsupported scheme ftp", raw: "ftp://example.com", defaultPort: 443, wantErrSub: "unsupported URL scheme"},
		{name: "unsupported scheme file", raw: "file:///etc/hosts", defaultPort: 443, wantErrSub: "unsupported URL scheme"},
		{name: "URL with userinfo", raw: "https://user:pass@example.com", defaultPort: 443, wantErrSub: "userinfo"},
		{name: "bare target with userinfo", raw: "user@example.com", defaultPort: 443, wantErrSub: "malformed"},
		{name: "bare target with path", raw: "example.com/path", defaultPort: 443, wantErrSub: "malformed"},
		{name: "bare target with query", raw: "example.com?q=1", defaultPort: 443, wantErrSub: "malformed"},
		{name: "bare target with fragment", raw: "example.com#frag", defaultPort: 443, wantErrSub: "malformed"},
		{name: "URL missing host", raw: "https:///path", defaultPort: 443, wantErrSub: "missing host"},
		{name: "leading dot hostname", raw: ".example.com", defaultPort: 443, wantErrSub: "start with a dot"},
		{name: "double trailing dot", raw: "example.com..", defaultPort: 443, wantErrSub: "trailing dot"},
		{name: "empty label double dot", raw: "a..example.com", defaultPort: 443, wantErrSub: "empty label"},
		{name: "label starts with hyphen", raw: "-bad.example.com", defaultPort: 443, wantErrSub: "invalid label"},
		{name: "label ends with hyphen", raw: "bad-.example.com", defaultPort: 443, wantErrSub: "invalid label"},
		{name: "bracketed non-IPv6", raw: "[example.com]:443", defaultPort: 443, wantErrSub: "invalid IPv6"},
		{name: "bracketed IPv4 in URL", raw: "https://[127.0.0.1]:443/", defaultPort: 443, wantErrSub: "invalid IP-literal"},
		{name: "unclosed bracket", raw: "[::1", defaultPort: 443, wantErrSub: "invalid bracketed"},
		{name: "IPv6 zone identifier", raw: "fe80::1%eth0", defaultPort: 443, wantErrSub: "zone"},
		{name: "trailing garbage after port", raw: "example.com:443foo", defaultPort: 443, wantErrSub: "numeric"},
		{name: "multiple colons non-IPv6", raw: "example.com:443:8443", defaultPort: 443, wantErrSub: "invalid host:port"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(tc.raw, tc.defaultPort)
			if err == nil {
				t.Fatalf("Parse(%q, %d) expected error, got %+v", tc.raw, tc.defaultPort, got)
			}
			if tc.wantErrSub != "" && !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErrSub)) {
				t.Errorf("Parse(%q, %d) error = %q, want substring %q", tc.raw, tc.defaultPort, err.Error(), tc.wantErrSub)
			}
		})
	}
}
