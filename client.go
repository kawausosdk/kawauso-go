package kawauso

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultPowBits is the default Proof-of-Work difficulty when X-Kawauso-Pow-Bits is absent.
	DefaultPowBits = 16
	// DefaultAttestationCacheTTL is the default 30-minute re-attestation cache TTL.
	DefaultAttestationCacheTTL = 30 * time.Minute
)

// APIError is returned when the Kawauso API responds with a non-2xx status code.
type APIError struct {
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("kawauso API %d: %s", e.StatusCode, e.Body)
}

// NodeAttestationError is returned when automatic node integrity attestation fails.
type NodeAttestationError struct {
	Verdict NodeIntegrityVerdict
}

func (e *NodeAttestationError) Error() string {
	reasons := strings.Join(e.Verdict.Reasons, "; ")
	if reasons == "" {
		reasons = "unknown attestation failure"
	}
	return fmt.Sprintf("node attestation failed for %s: %s", e.Verdict.BaseURL, reasons)
}

// DeepPoolAcknowledgmentRequiredError is returned when Deep Pool mode requires explicit acknowledgment.
type DeepPoolAcknowledgmentRequiredError struct {
	RequestID  string
	Disclosure DeepPoolDisclosure
}

func (e *DeepPoolAcknowledgmentRequiredError) Error() string {
	summary := strings.TrimSpace(e.Disclosure.Summary)
	if summary == "" {
		summary = e.Disclosure.SettlementWindow
	}
	return fmt.Sprintf("deep pool settlement acknowledgment required (set AcknowledgeDeepPool: true to proceed): %s", summary)
}

// DeepPoolDisclosure describes the Deep Pool settlement window and freeze protection terms.
type DeepPoolDisclosure struct {
	SettlementWindow       string `json:"settlement_window"`
	RequiresAcknowledgment bool   `json:"requires_acknowledgment"`
	FreezeProtection       string `json:"freeze_protection"`
	Summary                string `json:"summary"`
}

// AuthChallengeRequest is the request body for POST /v1/auth/challenge.
type AuthChallengeRequest struct {
	Ed25519Pubkey string `json:"ed25519_pubkey"`
	MLDSAPubkey   string `json:"ml_dsa_pubkey"`
}

// AuthChallengeResponse is returned by POST /v1/auth/challenge.
type AuthChallengeResponse struct {
	Nonce           string `json:"nonce"`
	ChallengeDomain string `json:"challenge_domain"`
	ExpiresAtUnix   uint64 `json:"expires_at_unix"`
}

// AuthVerifyRequest is the request body for POST /v1/auth/verify.
type AuthVerifyRequest struct {
	Nonce         string `json:"nonce"`
	Ed25519Pubkey string `json:"ed25519_pubkey"`
	MLDSAPubkey   string `json:"ml_dsa_pubkey"`
	Ed25519Sig    string `json:"ed25519_sig"`
	MLDSASig      string `json:"ml_dsa_sig"`
}

// AuthVerifyResponse is returned by POST /v1/auth/verify.
type AuthVerifyResponse struct {
	SessionToken  string `json:"session_token"`
	ExpiresAtUnix uint64 `json:"expires_at_unix"`
}

// QuoteRequest is the request body for POST /v1/quotes.
type QuoteRequest struct {
	SourceChain      string  `json:"source_chain"`
	SourceAsset      string  `json:"source_asset"`
	DestinationChain string  `json:"destination_chain"`
	DestinationAsset string  `json:"destination_asset"`
	AmountIn         string  `json:"amount_in"`
	SettlementRail   string  `json:"settlement_rail"`
	Mode             string  `json:"mode"`
	SlippageBps             *uint16 `json:"slippage_bps,omitempty"`
	PrivacyPool             string  `json:"privacy_pool,omitempty"`
	AllowCustodialExchanges bool    `json:"allow_custodial_exchanges,omitempty"`
}

// QuoteCandidate represents a single candidate swap or bridge route.
type QuoteCandidate struct {
	Provider                 string  `json:"provider"`
	RouteID                  string  `json:"route_id"`
	PairClass                string  `json:"pair_class"`
	AmountOut                string  `json:"amount_out"`
	MinAmountOut             string  `json:"min_amount_out"`
	EstimatedDurationSecs    uint32  `json:"estimated_duration_secs"`
	AffiliateFeeBps          uint16  `json:"affiliate_fee_bps"`
	PositiveSlippageSplitBps uint16  `json:"positive_slippage_split_bps"`
	GasEstimateUSD           *string `json:"gas_estimate_usd,omitempty"`
	RequiresTor              bool    `json:"requires_tor"`
	SelectedPool             *string `json:"selected_pool,omitempty"`
	PoolTVLUSD               *string `json:"pool_tvl_usd,omitempty"`
	PoolProtocolFeeBps       *uint16 `json:"pool_protocol_fee_bps,omitempty"`
	OverflowReason           *string `json:"overflow_reason,omitempty"`
	CustodyClass             *string `json:"custody_class,omitempty"`
	RefundGuarantee          *string `json:"refund_guarantee,omitempty"`
}

// UnifiedQuoteResponse is returned by POST /v1/quotes.
type UnifiedQuoteResponse struct {
	RequestID          string              `json:"request_id"`
	PairClass          string              `json:"pair_class"`
	Best               *QuoteCandidate     `json:"best,omitempty"`
	Candidates         []QuoteCandidate    `json:"candidates"`
	DeepPoolDisclosure *DeepPoolDisclosure `json:"deep_pool_disclosure,omitempty"`
	ExpiresAtUnix      uint64              `json:"expires_at_unix"`
}

// BuildSwapRequest is the request body for POST /v1/swap/build.
type BuildSwapRequest struct {
	RequestID           string  `json:"request_id"`
	RouteID             string  `json:"route_id"`
	DestinationAddress  string  `json:"destination_address"`
	RefundAddress       *string `json:"refund_address,omitempty"`
	StealthMetaAddress  *string `json:"stealth_meta_address,omitempty"`
	Mode                string  `json:"mode"`
	PrivacyPool         string  `json:"privacy_pool,omitempty"`
	AcknowledgeDeepPool bool    `json:"acknowledge_deep_pool,omitempty"`
}

// BuildSwapResponse is returned by POST /v1/swap/build.
type BuildSwapResponse struct {
	SwapID           string  `json:"swap_id"`
	DepositAddress   string  `json:"deposit_address"`
	DepositChain     string  `json:"deposit_chain"`
	DepositAsset     string  `json:"deposit_asset"`
	ExpectedAmountIn string  `json:"expected_amount_in"`
	MinAmountOut     string  `json:"min_amount_out"`
	TxCalldata       *string `json:"tx_calldata,omitempty"`
	ExpiresAtUnix    uint64  `json:"expires_at_unix"`
}

// SwapStatusResponse is returned by GET /v1/status/{id}.
type SwapStatusResponse struct {
	TxOrRequestID         string  `json:"tx_or_request_id"`
	Status                string  `json:"status"`
	SettlementRail        string  `json:"settlement_rail"`
	Mode                  string  `json:"mode"`
	Confirmations         uint32  `json:"confirmations"`
	RequiredConfirmations uint32  `json:"required_confirmations"`
	AmountIn              string  `json:"amount_in"`
	AmountOut             *string `json:"amount_out,omitempty"`
	TxHash                *string `json:"tx_hash,omitempty"`
	RecoveryAction        *string `json:"recovery_action,omitempty"`
	RecoveryNote          *string `json:"recovery_note,omitempty"`
	UpdatedAtUnix         uint64  `json:"updated_at_unix"`
}

// PaymentWebhookEvent represents a non-custodial settlement lifecycle event.
type PaymentWebhookEvent struct {
	EventID        string `json:"event_id"`
	EventType      string `json:"event_type"`
	SwapID         string `json:"swap_id"`
	SettlementRail string `json:"settlement_rail"`
	Asset          string `json:"asset"`
	Amount         string `json:"amount"`
	Confirmations  uint32 `json:"confirmations"`
	TxHash         string `json:"tx_hash"`
	OccurredAtUnix uint64 `json:"occurred_at_unix"`
}

// RelayWebhookRequest is the request body for POST /v1/sidecar/relay.
type RelayWebhookRequest struct {
	TargetURL         string              `json:"target_url"`
	Event             PaymentWebhookEvent `json:"event"`
	HMACTimestampUnix uint64              `json:"hmac_timestamp_unix"`
	HMACSignature     string              `json:"hmac_signature"`
}

// RelayWebhookResponse is returned by POST /v1/sidecar/relay.
type RelayWebhookResponse struct {
	Relayed       bool    `json:"relayed"`
	EventID       string  `json:"event_id"`
	StatusCode    *uint16 `json:"status_code,omitempty"`
	BufferedInRAM bool    `json:"buffered_in_ram"`
}

// ClientOptions configures a Kawauso Client.
type ClientOptions struct {
	BaseURL                    string
	SessionToken               string
	TorSocks5Proxy             string
	HTTPClient                 *http.Client
	AutoVerify                 bool
	RequireAttestation         bool
	DisableAutoVerify          bool
	ApprovedBinaryHashes       []string
	AllowUnpinnedBinaryHash    bool
	ExpectedRealm              string
	RequireTee                 bool
	ApprovedTeeMeasurements    []string
	AllowMissingNoStoreControl bool
	MLDSA65Verifier            func(publicKey, message, signature []byte) bool
	TeeSignatureVerifier       func(kind string, quoteBytes, measurement, reportData []byte) bool
	AllowUnverifiedCrypto      bool
	AttestationCacheTTL        time.Duration
	DefaultPayoutAddresses     map[string]string
}

// Client is a stdlib-only HTTP client for the Kawauso API.
type Client struct {
	baseURL                    string
	sessionToken               string
	torSocks5Proxy             string
	httpClient                 *http.Client
	initErr                    error
	autoVerify                 bool
	approvedBinaryHashes       []string
	allowUnpinnedBinaryHash    bool
	expectedRealm              string
	requireTee                 bool
	approvedTeeMeasurements    []string
	allowMissingNoStoreControl bool
	mldsa65Verifier            func(publicKey, message, signature []byte) bool
	teeSignatureVerifier       func(kind string, quoteBytes, measurement, reportData []byte) bool
	allowUnverifiedCrypto      bool
	attestationCacheTTL        time.Duration
	defaultPayoutAddresses     map[string]string
	verifyMu                   sync.Mutex
	verifiedVerdict            *NodeIntegrityVerdict
	verifiedExpiresAt          time.Time
}

// NewClient constructs a Kawauso API client.
// Any invalid BaseURL or TorSocks5Proxy configuration is recorded and fails closed on requests.
func NewClient(opts ClientOptions) *Client {
	cleanBase, initErr := ValidateBaseURL(opts.BaseURL)
	hc := opts.HTTPClient
	torProxy := strings.TrimSpace(opts.TorSocks5Proxy)
	if initErr == nil && torProxy != "" {
		torClient, proxyErr := NewSOCKS5hHTTPClient(torProxy, 30*time.Second)
		if proxyErr != nil {
			initErr = proxyErr
		} else if hc == nil {
			hc = torClient
		} else {
			cloned := *hc
			cloned.Transport = torClient.Transport
			hc = &cloned
		}
	}
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second, CheckRedirect: disableRedirects}
	} else {
		hc = cloneWithNoRedirects(hc)
	}
	var approvedHashes []string
	if len(opts.ApprovedBinaryHashes) > 0 {
		approvedHashes = append([]string(nil), opts.ApprovedBinaryHashes...)
	}
	var approvedTee []string
	if len(opts.ApprovedTeeMeasurements) > 0 {
		approvedTee = append([]string(nil), opts.ApprovedTeeMeasurements...)
	}
	expectedRealm := strings.TrimSpace(opts.ExpectedRealm)
	if expectedRealm == "" {
		expectedRealm = KawausoNetworkRealm
	}
	ttl := opts.AttestationCacheTTL
	if ttl <= 0 {
		ttl = DefaultAttestationCacheTTL
	}
	hasPinned := len(approvedHashes) > 0 || len(approvedTee) > 0
	autoVerify := opts.RequireAttestation || (!opts.DisableAutoVerify && (opts.AutoVerify || opts.RequireTee || hasPinned))
	return &Client{
		baseURL:                    cleanBase,
		sessionToken:               opts.SessionToken,
		torSocks5Proxy:             torProxy,
		httpClient:                 hc,
		initErr:                    initErr,
		autoVerify:                 autoVerify,
		approvedBinaryHashes:       approvedHashes,
		allowUnpinnedBinaryHash:    opts.AllowUnpinnedBinaryHash,
		expectedRealm:              expectedRealm,
		requireTee:                 opts.RequireTee,
		approvedTeeMeasurements:    approvedTee,
		allowMissingNoStoreControl: opts.AllowMissingNoStoreControl,
		mldsa65Verifier:            opts.MLDSA65Verifier,
		teeSignatureVerifier:       opts.TeeSignatureVerifier,
		allowUnverifiedCrypto:      opts.AllowUnverifiedCrypto,
		attestationCacheTTL:        ttl,
		defaultPayoutAddresses:     normalizePayoutAddresses(opts.DefaultPayoutAddresses),
	}
}

// DefaultPayoutAddress returns the configured default payout address for coin (e.g. XMR, zcash:ZEC).
func (c *Client) DefaultPayoutAddress(coin string) string {
	_, asset, err := resolveCoinSpec(coin, "")
	if err != nil {
		return ""
	}
	return c.defaultPayoutAddresses[asset]
}

// NodeVerdict returns the cached node attestation verdict if present and within TTL.
func (c *Client) NodeVerdict() *NodeIntegrityVerdict {
	c.verifyMu.Lock()
	defer c.verifyMu.Unlock()
	if c.verifiedVerdict == nil || !time.Now().Before(c.verifiedExpiresAt) {
		return nil
	}
	cp := *c.verifiedVerdict
	return &cp
}

// EnsureNodeVerified lazily verifies GET /v1/node/attestation and caches the result for AttestationCacheTTL.
func (c *Client) EnsureNodeVerified(ctx context.Context) (*NodeIntegrityVerdict, error) {
	if c.initErr != nil {
		return nil, c.initErr
	}
	if !c.autoVerify {
		return nil, nil
	}
	c.verifyMu.Lock()
	defer c.verifyMu.Unlock()
	if c.verifiedVerdict != nil && time.Now().Before(c.verifiedExpiresAt) {
		cp := *c.verifiedVerdict
		return &cp, nil
	}
	verdict := VerifyNodeBeforeUse(ctx, c.baseURL, VerifyNodeOptions{
		ApprovedBinaryHashes:       c.approvedBinaryHashes,
		AllowUnpinnedBinaryHash:    c.allowUnpinnedBinaryHash,
		ExpectedRealm:              c.expectedRealm,
		RequireTee:                 c.requireTee,
		ApprovedTeeMeasurements:    c.approvedTeeMeasurements,
		AllowMissingNoStoreControl: c.allowMissingNoStoreControl,
		MLDSA65Verifier:            c.mldsa65Verifier,
		TeeSignatureVerifier:       c.teeSignatureVerifier,
		AllowUnverifiedCrypto:      c.allowUnverifiedCrypto,
		TorSocks5Proxy:             c.torSocks5Proxy,
		HTTPClient:                 c.httpClient,
	})
	if !verdict.OK {
		return nil, &NodeAttestationError{Verdict: verdict}
	}
	c.verifiedVerdict = &verdict
	c.verifiedExpiresAt = time.Now().Add(c.attestationCacheTTL)
	cp := verdict
	return &cp, nil
}

// SessionToken returns the current ephemeral Bearer session token.
func (c *Client) SessionToken() string {
	return c.sessionToken
}

// SetSessionToken sets the Bearer session token used for authenticated endpoints.
func (c *Client) SetSessionToken(token string) {
	c.sessionToken = token
}

// ParsePowBitsHeader parses X-Kawauso-Pow-Bits clamped to 1..=24 (default 16).
func ParsePowBitsHeader(raw string) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultPowBits
	}
	parsed, err := strconv.Atoi(trimmed)
	if err != nil {
		return DefaultPowBits
	}
	if parsed < 1 {
		return 1
	}
	if parsed > 24 {
		return 24
	}
	return parsed
}

// SolvePowHeader solves an X-Kawauso-Pow-Challenge with difficultyBits leading zero bits.
func SolvePowHeader(challenge string, difficultyBits int) (string, error) {
	if difficultyBits < 0 || difficultyBits > 256 {
		return "", errors.New("difficultyBits must be between 0 and 256")
	}
	fullBytes := difficultyBits / 8
	remBits := difficultyBits % 8
	remMask := byte(0)
	if remBits > 0 {
		remMask = byte(0xff << (8 - remBits))
	}
	for nonce := 0; nonce < 5_000_000; nonce++ {
		candidate := challenge + ":" + strconv.Itoa(nonce)
		sum := sha256.Sum256([]byte(candidate))
		ok := true
		for i := 0; i < fullBytes; i++ {
			if sum[i] != 0 {
				ok = false
				break
			}
		}
		if ok && (remBits == 0 || (sum[fullBytes]&remMask) == 0) {
			return candidate, nil
		}
	}
	return "", errors.New("PoW budget exhausted")
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, out any) error {
	if c.initErr != nil {
		return c.initErr
	}
	if _, err := c.EnsureNodeVerified(ctx); err != nil {
		return err
	}
	var bodyBytes []byte
	if reqBody != nil {
		var err error
		bodyBytes, err = json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
	}
	return c.doJSONAttempt(ctx, method, path, bodyBytes, out, "", 0)
}

func (c *Client) doJSONAttempt(
	ctx context.Context,
	method, path string,
	bodyBytes []byte,
	out any,
	powHeader string,
	attempt int,
) error {
	var reader io.Reader
	if bodyBytes != nil {
		reader = bytes.NewReader(bodyBytes)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if c.sessionToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.sessionToken)
	}
	if powHeader != "" {
		req.Header.Set("X-Kawauso-Pow", powHeader)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request %s %s: %w", method, path, err)
	}
	raw, readErr := readBoundedBody(resp.Body, MaxResponseBytes)
	_ = resp.Body.Close()
	if readErr != nil {
		return fmt.Errorf("read response: %w", readErr)
	}

	if resp.StatusCode == http.StatusTooManyRequests && attempt < 2 {
		if challenge := resp.Header.Get("X-Kawauso-Pow-Challenge"); challenge != "" {
			bits := ParsePowBitsHeader(resp.Header.Get("X-Kawauso-Pow-Bits"))
			solved, powErr := SolvePowHeader(challenge, bits)
			if powErr != nil {
				return powErr
			}
			return c.doJSONAttempt(ctx, method, path, bodyBytes, out, solved, attempt+1)
		}
		delaySecs := 1
		if rawRetry := resp.Header.Get("Retry-After"); rawRetry != "" {
			if parsed, convErr := strconv.Atoi(strings.TrimSpace(rawRetry)); convErr == nil && parsed >= 0 {
				delaySecs = parsed
			}
		}
		if delaySecs > 10 {
			delaySecs = 10
		}
		timer := time.NewTimer(time.Duration(delaySecs) * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		return c.doJSONAttempt(ctx, method, path, bodyBytes, out, "", attempt+1)
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return &APIError{StatusCode: resp.StatusCode, Body: "HTTP redirects are disabled"}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &APIError{StatusCode: resp.StatusCode, Body: string(raw)}
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

// RequestAuthChallenge calls POST /v1/auth/challenge.
func (c *Client) RequestAuthChallenge(ctx context.Context, req AuthChallengeRequest) (*AuthChallengeResponse, error) {
	var out AuthChallengeResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/auth/challenge", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyAuth calls POST /v1/auth/verify and stores the returned session token.
func (c *Client) VerifyAuth(ctx context.Context, req AuthVerifyRequest) (*AuthVerifyResponse, error) {
	var out AuthVerifyResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/auth/verify", req, &out); err != nil {
		return nil, err
	}
	if out.SessionToken != "" {
		c.sessionToken = out.SessionToken
	}
	return &out, nil
}

// Authenticate performs the full hybrid Ed25519 + ML-DSA-65 challenge/verify flow.
func (c *Client) Authenticate(
	ctx context.Context,
	req AuthChallengeRequest,
	signFn func(nonce, domain string) (ed25519Sig, mldsaSig string, err error),
) (*AuthVerifyResponse, error) {
	chal, err := c.RequestAuthChallenge(ctx, req)
	if err != nil {
		return nil, err
	}
	edSig, mlSig, err := signFn(chal.Nonce, chal.ChallengeDomain)
	if err != nil {
		return nil, err
	}
	return c.VerifyAuth(ctx, AuthVerifyRequest{
		Nonce:         chal.Nonce,
		Ed25519Pubkey: req.Ed25519Pubkey,
		MLDSAPubkey:   req.MLDSAPubkey,
		Ed25519Sig:    edSig,
		MLDSASig:      mlSig,
	})
}

// GetQuotes calls POST /v1/quotes.
func (c *Client) GetQuotes(ctx context.Context, req QuoteRequest) (*UnifiedQuoteResponse, error) {
	var out UnifiedQuoteResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/quotes", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// BuildSwap calls POST /v1/swap/build.
func (c *Client) BuildSwap(ctx context.Context, req BuildSwapRequest) (*BuildSwapResponse, error) {
	var out BuildSwapResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/swap/build", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetStatus calls GET /v1/status/{id}.
func (c *Client) GetStatus(ctx context.Context, txOrRequestID string) (*SwapStatusResponse, error) {
	var out SwapStatusResponse
	path := "/v1/status/" + url.PathEscape(txOrRequestID)
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RelaySidecarWebhook calls POST /v1/sidecar/relay.
func (c *Client) RelaySidecarWebhook(ctx context.Context, req RelayWebhookRequest) (*RelayWebhookResponse, error) {
	var out RelayWebhookResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/sidecar/relay", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func isTerminalSwapStatus(status string) bool {
	switch status {
	case "completed", "failed", "expired", "refunded", "pool_rejected":
		return true
	default:
		return false
	}
}

// PollUntilConfirmed polls GET /v1/status/{id} until completed, failed, expired, refunded, or pool_rejected.
func (c *Client) PollUntilConfirmed(
	ctx context.Context,
	txOrRequestID string,
	interval time.Duration,
	timeout time.Duration,
) (*SwapStatusResponse, error) {
	if interval <= 0 {
		interval = 3 * time.Second
	}
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	pollCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	for {
		st, err := c.GetStatus(pollCtx, txOrRequestID)
		if err != nil {
			return nil, err
		}
		if isTerminalSwapStatus(st.Status) {
			return st, nil
		}
		timer := time.NewTimer(interval)
		select {
		case <-pollCtx.Done():
			timer.Stop()
			return nil, fmt.Errorf("timed out polling %s: %w", txOrRequestID, pollCtx.Err())
		case <-timer.C:
		}
	}
}
