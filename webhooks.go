package kawauso

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// DefaultWebhookMaxAgeSecs is the default 5-minute replay tolerance window for webhook signatures.
const DefaultWebhookMaxAgeSecs int64 = 300

// ErrEmptySecret is returned when signing with an empty webhook secret.
var ErrEmptySecret = errors.New("webhook secret must not be empty")

// SignWebhook computes lowercase hex HMAC-SHA256(secret, "{timestamp}.{rawBody}").
func SignWebhook(timestamp int64, rawBody []byte, secret string) (string, error) {
	if secret == "" {
		return "", ErrEmptySecret
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// FormatSignatureHeader formats an X-PrivacyPay-Signature header as t=<ts>,v1=<hex>.
func FormatSignatureHeader(timestamp int64, signatureHex string) string {
	return fmt.Sprintf("t=%d,v1=%s", timestamp, strings.ToLower(strings.TrimSpace(signatureHex)))
}

// ParseSignatureHeader extracts an optional timestamp and v1 signature hex from a header or raw hex.
func ParseSignatureHeader(signatureHeader string) (parsedTS string, v1Hex string) {
	trimmed := strings.TrimSpace(signatureHeader)
	if !strings.Contains(trimmed, "v1=") {
		return "", strings.ToLower(trimmed)
	}
	for _, part := range strings.Split(trimmed, ",") {
		item := strings.TrimSpace(part)
		if strings.HasPrefix(item, "t=") {
			parsedTS = strings.TrimSpace(strings.TrimPrefix(item, "t="))
		} else if strings.HasPrefix(item, "v1=") {
			v1Hex = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(item, "v1=")))
		}
	}
	return parsedTS, v1Hex
}

// VerifyWebhookSignature verifies X-PrivacyPay-Signature in constant time with a 300-second replay window.
// Accepts either a raw hex digest or a structured `t=<ts>,v1=<hex>` header.
func VerifyWebhookSignature(timestamp string, rawBody []byte, signatureHeader string, secret string) bool {
	return VerifyWebhookSignatureWithTolerance(
		timestamp,
		rawBody,
		signatureHeader,
		secret,
		DefaultWebhookMaxAgeSecs,
		time.Now().Unix(),
	)
}

// VerifyWebhookSignatureWithTolerance verifies X-PrivacyPay-Signature in constant time with configurable
// replay tolerance (`maxAgeSecs <= 0` disables freshness checks for historical test fixtures).
func VerifyWebhookSignatureWithTolerance(
	timestamp string,
	rawBody []byte,
	signatureHeader string,
	secret string,
	maxAgeSecs int64,
	nowUnix int64,
) bool {
	ts := strings.TrimSpace(timestamp)
	if secret == "" || ts == "" || strings.TrimSpace(signatureHeader) == "" {
		return false
	}
	tsInt, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || tsInt <= 0 {
		return false
	}
	headerTS, cleanedSig := ParseSignatureHeader(signatureHeader)
	if headerTS != "" && headerTS != ts {
		return false
	}
	if maxAgeSecs > 0 {
		diff := nowUnix - tsInt
		if diff < 0 {
			diff = -diff
		}
		if diff > maxAgeSecs {
			return false
		}
	}
	gotBytes, err := hex.DecodeString(cleanedSig)
	if err != nil || len(gotBytes) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	expected := mac.Sum(nil)
	return hmac.Equal(expected, gotBytes)
}
