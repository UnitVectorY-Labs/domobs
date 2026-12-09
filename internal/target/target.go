// Package target parses and normalizes domain, host:port, IP, and URL targets
// for network observation commands.
package target

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

// DefaultTLSPort is the standard port used when none is specified.
const DefaultTLSPort = 443

// Target represents a parsed, normalized observation target.
type Target struct {
	Raw          string `json:"raw"`
	Host         string `json:"host"`
	ASCIIHost    string `json:"ascii_host"`
	Port         int    `json:"port"`
	Scheme       string `json:"scheme,omitempty"`
	Path         string `json:"path,omitempty"`
	Query        string `json:"query,omitempty"`
	Address      string `json:"address"`
	ExplicitPort bool   `json:"explicit_port"`
	IsURL        bool   `json:"is_url"`
	IsIP         bool   `json:"is_ip"`
}

// Parse parses raw into a normalized Target. If no port is specified in raw,
// defaultPort is used (or DefaultTLSPort if defaultPort is 0).
func Parse(raw string, defaultPort int) (*Target, error) {
	if defaultPort == 0 {
		defaultPort = DefaultTLSPort
	}
	if defaultPort < 1 || defaultPort > 65535 {
		return nil, fmt.Errorf("invalid default port: %d", defaultPort)
	}

	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("target must not be empty")
	}

	for _, r := range trimmed {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return nil, fmt.Errorf("target %q contains invalid whitespace or control character", raw)
		}
	}

	t := &Target{
		Raw:  raw,
		Port: defaultPort,
	}

	var hostPart string
	var portPart string

	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid URL target %q: %w", raw, err)
		}

		scheme := strings.ToLower(u.Scheme)
		switch scheme {
		case "http", "https", "tls":
		default:
			return nil, fmt.Errorf("unsupported URL scheme %q (supported: http, https, tls)", u.Scheme)
		}

		if u.User != nil {
			return nil, fmt.Errorf("target URL %q must not contain userinfo", raw)
		}
		if u.Host == "" {
			return nil, fmt.Errorf("target URL %q is missing host", raw)
		}
		if strings.HasSuffix(u.Host, ":") {
			return nil, fmt.Errorf("target URL %q has empty port", raw)
		}

		hostPart = u.Hostname()
		portPart = u.Port()
		if hostPart == "" {
			return nil, fmt.Errorf("target URL %q is missing host", raw)
		}
		// If the URL host used brackets (e.g. [host]), it must be a valid IPv6 address.
		if strings.HasPrefix(u.Host, "[") {
			addr, err := netip.ParseAddr(hostPart)
			if err != nil || !addr.Is6() {
				return nil, fmt.Errorf("invalid bracketed IPv6 host %q in URL", hostPart)
			}
		}

		t.IsURL = true
		t.Scheme = scheme
		t.Path = u.Path
		t.Query = u.RawQuery
	} else {
		// Reject URL-like paths, queries, fragments, or userinfo when no scheme is present.
		if strings.ContainsAny(trimmed, "/?#@") {
			return nil, fmt.Errorf("malformed target %q: unexpected path, query, fragment, or userinfo without scheme", raw)
		}

		if strings.HasPrefix(trimmed, "[") {
			// Bracketed IPv6 literal with optional :port.
			if strings.HasSuffix(trimmed, "]") {
				hostPart = trimmed[1 : len(trimmed)-1]
			} else {
				var err error
				hostPart, portPart, err = net.SplitHostPort(trimmed)
				if err != nil {
					return nil, fmt.Errorf("invalid bracketed host/port %q: %w", raw, err)
				}
				if portPart == "" {
					return nil, fmt.Errorf("target %q has empty port", raw)
				}
			}
			addr, err := netip.ParseAddr(hostPart)
			if err != nil || !addr.Is6() {
				return nil, fmt.Errorf("invalid IPv6 address %q", hostPart)
			}
		} else if addr, err := netip.ParseAddr(trimmed); err == nil {
			// Bare IPv4 or unbracketed IPv6 address.
			hostPart = addr.String()
		} else if strings.Contains(trimmed, ":") {
			var err error
			hostPart, portPart, err = net.SplitHostPort(trimmed)
			if err != nil {
				return nil, fmt.Errorf("invalid host:port %q: %w", raw, err)
			}
			if hostPart == "" {
				return nil, fmt.Errorf("target %q is missing host", raw)
			}
			if portPart == "" {
				return nil, fmt.Errorf("target %q has empty port", raw)
			}
		} else {
			hostPart = trimmed
		}
	}

	if portPart != "" {
		port, err := parsePort(portPart)
		if err != nil {
			return nil, fmt.Errorf("invalid port in target %q: %w", raw, err)
		}
		t.Port = port
		t.ExplicitPort = true
	}

	if addr, err := netip.ParseAddr(hostPart); err == nil {
		if addr.Zone() != "" {
			return nil, fmt.Errorf("IPv6 zone identifiers are not supported in target %q", raw)
		}
		t.IsIP = true
		t.Host = addr.String()
		t.ASCIIHost = addr.String()
	} else {
		asciiHost, displayHost, err := normalizeDomain(hostPart)
		if err != nil {
			return nil, fmt.Errorf("invalid host %q: %w", hostPart, err)
		}
		t.Host = displayHost
		t.ASCIIHost = asciiHost
	}

	t.Address = net.JoinHostPort(t.ASCIIHost, strconv.Itoa(t.Port))
	return t, nil
}

func parsePort(s string) (int, error) {
	if s == "" {
		return 0, errors.New("empty port")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("port %q must be numeric", s)
		}
	}
	port, err := strconv.Atoi(s)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("port %q out of range (1-65535)", s)
	}
	return port, nil
}

func normalizeDomain(host string) (asciiHost string, displayHost string, err error) {
	if host == "" {
		return "", "", errors.New("empty hostname")
	}
	if strings.HasPrefix(host, ".") {
		return "", "", errors.New("hostname must not start with a dot")
	}
	// Strip a single trailing dot (FQDN form), but reject double dots.
	if strings.HasSuffix(host, ".") {
		host = strings.TrimSuffix(host, ".")
		if host == "" || strings.HasSuffix(host, ".") {
			return "", "", errors.New("invalid trailing dot in hostname")
		}
	}
	if strings.Contains(host, "..") {
		return "", "", errors.New("hostname contains empty label")
	}

	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return "", "", fmt.Errorf("IDNA conversion failed: %w", err)
	}
	ascii = strings.ToLower(ascii)

	if err := validateASCIIHostname(ascii); err != nil {
		return "", "", err
	}

	unicodeHost, err := idna.Lookup.ToUnicode(ascii)
	if err != nil {
		unicodeHost = strings.ToLower(host)
	}

	return ascii, unicodeHost, nil
}

func validateASCIIHostname(host string) error {
	if len(host) == 0 || len(host) > 253 {
		return fmt.Errorf("hostname length %d out of bounds (1-253)", len(host))
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("invalid label length in hostname %q", host)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("hostname label %q must not start or end with a hyphen", label)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isLower := c >= 'a' && c <= 'z'
			isDigit := c >= '0' && c <= '9'
			if !isLower && !isDigit && c != '-' {
				return fmt.Errorf("hostname label %q contains invalid character %q", label, c)
			}
		}
	}
	return nil
}
