package kawauso

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// MaxResponseBytes caps all HTTP response body reads to 2 MiB to prevent client OOM.
const MaxResponseBytes int64 = 2 * 1024 * 1024

// ValidateBaseURL enforces https://, http://*.onion, or explicit loopback http:// schemes.
func ValidateBaseURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid baseURL: %w", err)
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return "", errors.New("invalid baseURL: missing host")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		return trimmed, nil
	case "http":
		if strings.HasSuffix(host, ".onion") || host == "127.0.0.1" || host == "localhost" || host == "::1" {
			return trimmed, nil
		}
		return "", fmt.Errorf("unsupported http:// host %q (only .onion or loopback permitted)", host)
	default:
		return "", fmt.Errorf("unsupported URL scheme %q (expected https:// or http://*.onion)", parsed.Scheme)
	}
}

// ValidateTorSocks5Proxy ensures the proxy URL uses socks5h:// (remote DNS resolution) with host and port.
func ValidateTorSocks5Proxy(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid Tor SOCKS5h proxy URL: %w", err)
	}
	if strings.ToLower(parsed.Scheme) != "socks5h" {
		return nil, errors.New("Tor proxy must use socks5h:// scheme to prevent local DNS leaks")
	}
	if parsed.Hostname() == "" || parsed.Port() == "" {
		return nil, errors.New("Tor SOCKS5h proxy URL must include host and port")
	}
	return parsed, nil
}

// SOCKS5hDialer implements RFC 1928 SOCKS5 with ATYP=0x03 remote domain resolution (zero local DNS leaks).
type SOCKS5hDialer struct {
	proxyAddr string
	username  string
	password  string
	hasAuth   bool
	dialer    net.Dialer
}

// NewSOCKS5hDialer validates a socks5h:// URL and returns a stdlib-only Tor SOCKS5h dialer.
func NewSOCKS5hDialer(proxyURL string) (*SOCKS5hDialer, error) {
	parsed, err := ValidateTorSocks5Proxy(proxyURL)
	if err != nil {
		return nil, err
	}
	d := &SOCKS5hDialer{
		proxyAddr: net.JoinHostPort(parsed.Hostname(), parsed.Port()),
		dialer:    net.Dialer{Timeout: 15 * time.Second},
	}
	if parsed.User != nil {
		d.username = parsed.User.Username()
		d.password, _ = parsed.User.Password()
		d.hasAuth = true
		if len(d.username) > 255 || len(d.password) > 255 {
			return nil, errors.New("SOCKS5h proxy credentials exceed RFC 1929 255-byte limit")
		}
	}
	return d, nil
}

// DialContext connects through the SOCKS5h proxy, sending hostnames verbatim (ATYP=0x03).
func (d *SOCKS5hDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("SOCKS5h only supports tcp connections, got %q", network)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", addr, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}

	conn, err := d.dialer.DialContext(ctx, "tcp", d.proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial SOCKS5h proxy %s: %w", d.proxyAddr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	}

	if err := d.handshake(conn, host, uint16(portNum)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (d *SOCKS5hDialer) handshake(conn net.Conn, host string, port uint16) error {
	var greet []byte
	if d.hasAuth {
		greet = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greet = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greet); err != nil {
		return fmt.Errorf("SOCKS5h greeting write: %w", err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return fmt.Errorf("SOCKS5h method read: %w", err)
	}
	if methodResp[0] != 0x05 {
		return fmt.Errorf("unexpected SOCKS version %d", methodResp[0])
	}
	switch methodResp[1] {
	case 0x00:
		// no authentication required
	case 0x02:
		if !d.hasAuth {
			return errors.New("SOCKS5h proxy requires username/password authentication")
		}
		authBuf := make([]byte, 0, 3+len(d.username)+len(d.password))
		authBuf = append(authBuf, 0x01, byte(len(d.username)))
		authBuf = append(authBuf, d.username...)
		authBuf = append(authBuf, byte(len(d.password)))
		authBuf = append(authBuf, d.password...)
		if _, err := conn.Write(authBuf); err != nil {
			return fmt.Errorf("SOCKS5h auth write: %w", err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return fmt.Errorf("SOCKS5h auth read: %w", err)
		}
		if authResp[1] != 0x00 {
			return errors.New("SOCKS5h username/password authentication failed")
		}
	default:
		return fmt.Errorf("SOCKS5h proxy rejected authentication methods (0x%02x)", methodResp[1])
	}

	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00) // VER=5, CMD=CONNECT, RSV=0
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return errors.New("SOCKS5h domain hostname length out of range")
		}
		req = append(req, 0x03, byte(len(host))) // ATYP=0x03 remote DNS resolution
		req = append(req, host...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], port)
	req = append(req, portBytes[:]...)

	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("SOCKS5h connect write: %w", err)
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fmt.Errorf("SOCKS5h connect reply read: %w", err)
	}
	if hdr[0] != 0x05 {
		return fmt.Errorf("unexpected SOCKS5h reply version %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("SOCKS5h CONNECT failed with reply code 0x%02x", hdr[1])
	}

	var drainLen int
	switch hdr[3] {
	case 0x01:
		drainLen = 4 + 2
	case 0x04:
		drainLen = 16 + 2
	case 0x03:
		var domLen [1]byte
		if _, err := io.ReadFull(conn, domLen[:]); err != nil {
			return fmt.Errorf("SOCKS5h reply domain length: %w", err)
		}
		drainLen = int(domLen[0]) + 2
	default:
		return fmt.Errorf("unsupported SOCKS5h reply ATYP 0x%02x", hdr[3])
	}
	drain := make([]byte, drainLen)
	if _, err := io.ReadFull(conn, drain); err != nil {
		return fmt.Errorf("SOCKS5h reply drain: %w", err)
	}
	return nil
}

func disableRedirects(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

func cloneWithNoRedirects(hc *http.Client) *http.Client {
	cloned := *hc
	if cloned.CheckRedirect == nil {
		cloned.CheckRedirect = disableRedirects
	}
	return &cloned
}

// NewSOCKS5hHTTPClient builds an *http.Client that routes all traffic through a socks5h:// proxy.
func NewSOCKS5hHTTPClient(proxyURL string, timeout time.Duration) (*http.Client, error) {
	dialer, err := NewSOCKS5hDialer(proxyURL)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	transport := &http.Transport{
		DialContext:         dialer.DialContext,
		Proxy:               nil, // never consult clearnet HTTP_PROXY/NO_PROXY env vars
		TLSHandshakeTimeout: 15 * time.Second,
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: disableRedirects,
	}, nil
}

func readBoundedBody(r io.Reader, maxBytes int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("HTTP response body exceeded maximum allowed size (%d bytes)", maxBytes)
	}
	return raw, nil
}
