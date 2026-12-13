package kawauso

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// MaxWebhookBodyBytes is the hard 2 MiB maximum webhook request payload size.
const MaxWebhookBodyBytes = 2 << 20

var (
	// ErrWebhookPayloadTooLarge is returned when a webhook payload exceeds 2 MiB.
	ErrWebhookPayloadTooLarge = errors.New("webhook payload exceeds 2 MiB maximum size")
	// ErrWebhookUnauthorized is returned when headers are missing, signature fails, or timestamp is outside replay window.
	ErrWebhookUnauthorized = errors.New("invalid webhook signature or timestamp")
	// ErrWebhookInvalidPayload is returned when the verified webhook body is malformed JSON or missing required fields.
	ErrWebhookInvalidPayload = errors.New("invalid webhook event payload")
)

func extractHeaderCaseInsensitive(headers http.Header, target string) (string, bool) {
	var found string
	matched := 0
	for k, vals := range headers {
		if !strings.EqualFold(k, target) {
			continue
		}
		if len(vals) != 1 {
			return "", false
		}
		val := strings.TrimSpace(vals[0])
		if val == "" {
			return "", false
		}
		found = val
		matched++
	}
	return found, matched == 1
}

func validateWebhookEvent(evt *PaymentWebhookEvent) error {
	if strings.TrimSpace(evt.EventID) == "" {
		return fmt.Errorf("%w: event_id must not be empty", ErrWebhookInvalidPayload)
	}
	switch evt.EventType {
	case "payment_detected", "payment_confirmed", "payment_spendable":
	default:
		return fmt.Errorf("%w: unsupported event_type %q", ErrWebhookInvalidPayload, evt.EventType)
	}
	if strings.TrimSpace(evt.SwapID) == "" {
		return fmt.Errorf("%w: swap_id must not be empty", ErrWebhookInvalidPayload)
	}
	switch evt.SettlementRail {
	case "native_xmr", "private_usdc", "universal_private":
	default:
		return fmt.Errorf("%w: unsupported settlement_rail %q", ErrWebhookInvalidPayload, evt.SettlementRail)
	}
	if strings.TrimSpace(evt.Asset) == "" || strings.TrimSpace(evt.Amount) == "" {
		return fmt.Errorf("%w: asset and amount must not be empty", ErrWebhookInvalidPayload)
	}
	return nil
}

// VerifyWebhookRequest enforces the 2 MiB body cap, extracts X-PrivacyPay-Timestamp and
// X-PrivacyPay-Signature case-insensitively, verifies HMAC-SHA256 + replay window, and parses JSON.
// Optional maxAgeSecs defaults to DefaultWebhookMaxAgeSecs (300s).
func VerifyWebhookRequest(
	rawBody []byte,
	headers http.Header,
	secret string,
	maxAgeSecs ...int64,
) (*PaymentWebhookEvent, error) {
	age := DefaultWebhookMaxAgeSecs
	if len(maxAgeSecs) > 0 {
		age = maxAgeSecs[0]
	}
	return VerifyWebhookRequestAt(rawBody, headers, secret, age, time.Now().Unix())
}

// VerifyWebhookRequestAt is the deterministic variant of VerifyWebhookRequest accepting nowUnix.
func VerifyWebhookRequestAt(
	rawBody []byte,
	headers http.Header,
	secret string,
	maxAgeSecs int64,
	nowUnix int64,
) (*PaymentWebhookEvent, error) {
	if len(rawBody) > MaxWebhookBodyBytes {
		return nil, ErrWebhookPayloadTooLarge
	}
	ts, okTS := extractHeaderCaseInsensitive(headers, "X-PrivacyPay-Timestamp")
	sig, okSig := extractHeaderCaseInsensitive(headers, "X-PrivacyPay-Signature")
	if !okTS || !okSig {
		return nil, fmt.Errorf("%w: missing X-PrivacyPay-Timestamp or X-PrivacyPay-Signature", ErrWebhookUnauthorized)
	}
	if !VerifyWebhookSignatureWithTolerance(ts, rawBody, sig, secret, maxAgeSecs, nowUnix) {
		return nil, ErrWebhookUnauthorized
	}
	var event PaymentWebhookEvent
	if err := json.Unmarshal(rawBody, &event); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWebhookInvalidPayload, err)
	}
	if err := validateWebhookEvent(&event); err != nil {
		return nil, err
	}
	return &event, nil
}

// NewWebhookHandler returns a zero-dependency net/http Handler that enforces a 2 MiB body cap via
// http.MaxBytesReader, verifies Kawauso HMAC signatures, and dispatches typed PaymentWebhookEvents.
func NewWebhookHandler(secret string, onEvent func(PaymentWebhookEvent) error) http.Handler {
	return newWebhookHandlerWithClock(secret, onEvent, func() int64 { return time.Now().Unix() })
}

func newWebhookHandlerWithClock(
	secret string,
	onEvent func(PaymentWebhookEvent) error,
	nowFn func() int64,
) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = w.Write([]byte(`{"error":"method not allowed"}`))
			return
		}
		limited := http.MaxBytesReader(w, r.Body, MaxWebhookBodyBytes)
		rawBody, err := io.ReadAll(limited)
		if err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				_, _ = w.Write([]byte(`{"error":"webhook payload exceeds 2 MiB"}`))
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"failed to read request body"}`))
			return
		}
		event, err := VerifyWebhookRequestAt(rawBody, r.Header, secret, DefaultWebhookMaxAgeSecs, nowFn())
		if err != nil {
			switch {
			case errors.Is(err, ErrWebhookPayloadTooLarge):
				w.WriteHeader(http.StatusRequestEntityTooLarge)
			case errors.Is(err, ErrWebhookUnauthorized):
				w.WriteHeader(http.StatusUnauthorized)
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		if onEvent != nil {
			if err := onEvent(*event); err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"webhook handler error"}`))
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "event_id": event.EventID})
	})
}
