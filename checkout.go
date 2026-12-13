package kawauso

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// DefaultCheckoutExpiresInSecs is the default 30-minute expiry for blind checkout links.
const DefaultCheckoutExpiresInSecs uint64 = 1800

// CheckoutFragmentPayload is the stateless invoice payload carried inside window.location.hash.
type CheckoutFragmentPayload struct {
	Destination          string `json:"destination"`
	Amount               string `json:"amount"`
	SettlementRail       string `json:"settlement_rail"`
	Asset                string `json:"asset"`
	EncryptedOrderRef    string `json:"encrypted_order_ref"`
	MerchantPubkeyHybrid string `json:"merchant_pubkey_hybrid"`
	MerchantSigHybrid    string `json:"merchant_sig_hybrid"`
	Mode                 string `json:"mode"`
	ExpiresAtUnix        uint64 `json:"expires_at_unix"`
}

// CreateCheckoutLinkRequest configures CreateCheckoutLink.
type CreateCheckoutLinkRequest struct {
	BaseURL              string
	Destination          string
	Amount               string
	ReceiveCoin          string
	Mode                 string
	ExpiresInSecs        uint64
	EncryptedOrderRef    string
	MerchantPubkeyHybrid string
	MerchantSigHybrid    string
	NowUnix              int64
}

// CheckoutLink holds the generated `/pay#<b64u>` URL and decoded CheckoutFragmentPayload.
type CheckoutLink struct {
	URL      string
	Fragment CheckoutFragmentPayload
}

// CreateCheckoutLink generates a blind `/pay#<b64u>` URL in one call.
// Auto-maps ReceiveCoin (XMR, ZEC, USDC) to (settlement_rail, asset) and expires_at_unix = now + expiresInSecs.
func CreateCheckoutLink(req CreateCheckoutLinkRequest) (*CheckoutLink, error) {
	dest := strings.TrimSpace(req.Destination)
	if dest == "" {
		return nil, errors.New("destination must not be empty")
	}
	amount := strings.TrimSpace(req.Amount)
	if !isPositiveDecimal(amount) {
		return nil, errors.New("amount must be a positive finite decimal")
	}
	asset := strings.ToUpper(strings.TrimSpace(req.ReceiveCoin))
	var rail string
	switch asset {
	case "XMR":
		rail = "native_xmr"
	case "ZEC":
		rail = "universal_private"
	case "USDC":
		rail = "private_usdc"
	default:
		return nil, fmt.Errorf("unsupported checkout receiveCoin: %q (expected XMR, ZEC, or USDC)", req.ReceiveCoin)
	}
	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		mode = "stream"
	}
	if mode != "stream" && mode != "deep_pool" {
		return nil, fmt.Errorf("unsupported mode: %q", mode)
	}
	expiresIn := req.ExpiresInSecs
	if expiresIn == 0 {
		expiresIn = DefaultCheckoutExpiresInSecs
	}
	now := req.NowUnix
	if now <= 0 {
		now = time.Now().Unix()
	}
	fragment := CheckoutFragmentPayload{
		Destination:          dest,
		Amount:               amount,
		SettlementRail:       rail,
		Asset:                asset,
		EncryptedOrderRef:    req.EncryptedOrderRef,
		MerchantPubkeyHybrid: req.MerchantPubkeyHybrid,
		MerchantSigHybrid:    req.MerchantSigHybrid,
		Mode:                 mode,
		ExpiresAtUnix:        uint64(now) + expiresIn,
	}
	rawJSON, err := json.Marshal(fragment)
	if err != nil {
		return nil, fmt.Errorf("marshal checkout fragment: %w", err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(rawJSON)
	prefix := "/pay"
	if strings.TrimSpace(req.BaseURL) != "" {
		cleanBase, err := ValidateBaseURL(req.BaseURL)
		if err != nil {
			return nil, err
		}
		prefix = cleanBase + "/pay"
	}
	return &CheckoutLink{
		URL:      prefix + "#" + encoded,
		Fragment: fragment,
	}, nil
}

// DecodeCheckoutFragment decodes a `/pay#<b64u>` URL or raw base64url fragment.
func DecodeCheckoutFragment(urlOrHash string) (*CheckoutFragmentPayload, error) {
	raw := urlOrHash
	if idx := strings.LastIndexByte(urlOrHash, '#'); idx != -1 {
		raw = urlOrHash[idx+1:]
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("checkout fragment must not be empty")
	}
	bytes, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(raw, "="))
	if err != nil {
		return nil, fmt.Errorf("decode base64url fragment: %w", err)
	}
	var payload CheckoutFragmentPayload
	if err := json.Unmarshal(bytes, &payload); err != nil {
		return nil, fmt.Errorf("decode checkout fragment JSON: %w", err)
	}
	return &payload, nil
}

// CreateCheckoutLink generates a checkout link using the client's BaseURL and default payout address when omitted.
func (c *Client) CreateCheckoutLink(req CreateCheckoutLinkRequest) (*CheckoutLink, error) {
	if strings.TrimSpace(req.BaseURL) == "" {
		req.BaseURL = c.baseURL
	}
	if strings.TrimSpace(req.Destination) == "" {
		req.Destination = c.DefaultPayoutAddress(req.ReceiveCoin)
	}
	return CreateCheckoutLink(req)
}
