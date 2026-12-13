package kawauso

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// DefaultAPIURL is the default Kawauso production API base URL used when KAWAUSO_API_URL is unset.
const DefaultAPIURL = "https://api.kawauso.cash"

func normalizePayoutAddresses(raw map[string]string) map[string]string {
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		coin := strings.ToUpper(strings.TrimSpace(k))
		addr := strings.TrimSpace(v)
		if coin != "" && addr != "" {
			out[coin] = addr
		}
	}
	return out
}

func parseApprovedBinaryHashesEnv(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	var hashes []string
	for _, part := range strings.Split(trimmed, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		clean := strings.TrimPrefix(strings.ToLower(item), "0x")
		if len(clean) != sha256HexLen {
			return nil, fmt.Errorf("invalid SHA-256 hash in KAWAUSO_APPROVED_BINARY_HASHES: %q", item)
		}
		if _, err := hex.DecodeString(clean); err != nil {
			return nil, fmt.Errorf("invalid SHA-256 hash in KAWAUSO_APPROVED_BINARY_HASHES: %q", item)
		}
		hashes = append(hashes, clean)
	}
	if len(hashes) == 0 {
		return nil, errors.New("KAWAUSO_APPROVED_BINARY_HASHES was set but contained no valid SHA-256 hashes")
	}
	return hashes, nil
}

// FromEnv constructs a Client from standard environment variables:
//   - KAWAUSO_API_URL (default https://api.kawauso.cash, validated fail-closed)
//   - TOR_SOCKS5_PROXY (fallback KAWAUSO_TOR_PROXY, validated socks5h://)
//   - KAWAUSO_APPROVED_BINARY_HASHES (comma-separated 64-char SHA-256 hex hashes; auto-enables attestation)
//   - KAWAUSO_PAYOUT_XMR, KAWAUSO_PAYOUT_ZEC, KAWAUSO_PAYOUT_USDC (optional default payout addresses)
func FromEnv(overrides ...ClientOptions) (*Client, error) {
	return FromEnvWithLookup(os.Getenv, overrides...)
}

// FromEnvWithLookup constructs a Client using a custom environment lookup function.
func FromEnvWithLookup(lookup func(string) string, overrides ...ClientOptions) (*Client, error) {
	var opts ClientOptions
	if len(overrides) > 0 {
		opts = overrides[0]
	}
	if strings.TrimSpace(opts.BaseURL) == "" {
		if envURL := strings.TrimSpace(lookup("KAWAUSO_API_URL")); envURL != "" {
			opts.BaseURL = envURL
		} else {
			opts.BaseURL = DefaultAPIURL
		}
	}
	if strings.TrimSpace(opts.TorSocks5Proxy) == "" {
		if proxy := strings.TrimSpace(lookup("TOR_SOCKS5_PROXY")); proxy != "" {
			opts.TorSocks5Proxy = proxy
		} else if fallback := strings.TrimSpace(lookup("KAWAUSO_TOR_PROXY")); fallback != "" {
			opts.TorSocks5Proxy = fallback
		}
	}
	if len(opts.ApprovedBinaryHashes) == 0 {
		hashes, err := parseApprovedBinaryHashesEnv(lookup("KAWAUSO_APPROVED_BINARY_HASHES"))
		if err != nil {
			return nil, err
		}
		if len(hashes) > 0 {
			opts.ApprovedBinaryHashes = hashes
		}
	}

	payouts := make(map[string]string)
	for _, pair := range [][2]string{
		{"XMR", "KAWAUSO_PAYOUT_XMR"},
		{"ZEC", "KAWAUSO_PAYOUT_ZEC"},
		{"USDC", "KAWAUSO_PAYOUT_USDC"},
	} {
		if addr := strings.TrimSpace(lookup(pair[1])); addr != "" {
			payouts[pair[0]] = addr
		}
	}
	for k, v := range normalizePayoutAddresses(opts.DefaultPayoutAddresses) {
		payouts[k] = v
	}
	opts.DefaultPayoutAddresses = payouts

	client := NewClient(opts)
	if client.initErr != nil {
		return nil, client.initErr
	}
	return client, nil
}
