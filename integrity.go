package kawauso

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	ed25519PKHexLen  = 64
	mldsa65PKHexLen  = 3904
	hybridSigHexLen  = 6746
	sha256HexLen     = 64
	sevSnpMinLen     = 1184
	tdxQuoteMinLen   = 1020
	tdxTeeType       = uint32(0x00000081)
	minNonceBytes    = 16
	maxNonceBytes    = 64
)

// ParsedTeeQuote holds extracted fields from a structurally validated hardware TEE quote.
type ParsedTeeQuote struct {
	Raw         []byte
	ReportData  [32]byte
	Measurement [48]byte
}

// TeeAttestation holds optional hardware enclave attestation claims.
type TeeAttestation struct {
	Kind           string `json:"kind"`
	MeasurementHex string `json:"measurement_hex"`
	QuoteB64       string `json:"quote_b64"`
	ReportDataHex  string `json:"report_data_hex"`
}

// NodeAttestationResponse matches GET /v1/node/attestation?nonce=<hex>.
type NodeAttestationResponse struct {
	NetworkRealm    string          `json:"network_realm"`
	ReleaseVersion  string          `json:"release_version"`
	BinarySHA256    string          `json:"binary_sha256"`
	LandlockActive  bool            `json:"landlock_active"`
	SeccompActive   bool            `json:"seccomp_active"`
	RAMOnly         bool            `json:"ram_only"`
	Nonce           string          `json:"nonce"`
	PubkeyEd25519   string          `json:"pubkey_ed25519"`
	PubkeyMLDSA65   string          `json:"pubkey_mldsa65"`
	SignatureHybrid string          `json:"signature_hybrid"`
	Tee             *TeeAttestation `json:"tee,omitempty"`
}

// VerifyNodeOptions configures VerifyNodeBeforeUse.
type VerifyNodeOptions struct {
	ApprovedBinaryHashes       []string
	AllowUnpinnedBinaryHash    bool
	ExpectedRealm              string
	NonceHex                   string
	RequireTee                 bool
	ApprovedTeeMeasurements    []string
	AllowMissingNoStoreControl bool
	MLDSA65Verifier            func(publicKey, message, signature []byte) bool
	TeeSignatureVerifier       func(kind string, quoteBytes, measurement, reportData []byte) bool
	AllowUnverifiedCrypto      bool
	TorSocks5Proxy             string
	HTTPClient                 *http.Client
	Timeout                    time.Duration
}

// NodeIntegrityVerdict summarizes node attestation verification checks.
type NodeIntegrityVerdict struct {
	OK                      bool
	BaseURL                 string
	Nonce                   string
	NetworkRealm            string
	ReleaseVersion          string
	BinarySHA256            string
	TrackingHeadersDetected []string
	Reasons                 []string
	Attestation             *NodeAttestationResponse
}

// QuorumObservation pairs a disjoint operator ID with an observed value.
type QuorumObservation[T any] struct {
	OperatorID string
	Value      T
}

// QuorumConsensusResult summarizes multi-operator strict-majority verification.
type QuorumConsensusResult[T any] struct {
	OK                  bool
	Consensus           T
	HasConsensus        bool
	AgreeingOperators   []string
	DissentingOperators []string
	UniqueOperators     int
	Reason              string
}

// QuoteTamperCheckInput contains quote fields verified locally prior to signing.
type QuoteTamperCheckInput struct {
	Recipient         string
	CalldataRecipient string
	AffiliateFeeBps   int
	ProtocolFeeBps    *int
	AmountOut         string
	MinAmountOut      string
	ExpiresAtUnix     int64
	NowUnix           int64
}

// QuoteTamperVerdict reports whether a quote passed local tamper checks.
type QuoteTamperVerdict struct {
	OK      bool
	Reasons []string
}

func normalizeHex(raw string) string {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	return strings.TrimPrefix(trimmed, "0x")
}

func isExactHex(raw string, expectedLen int) bool {
	clean := normalizeHex(raw)
	if len(clean) != expectedLen {
		return false
	}
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func decodeExactHexBytes(raw string, expectedBytes int) ([]byte, bool) {
	clean := normalizeHex(raw)
	if len(clean) != expectedBytes*2 {
		return nil, false
	}
	out, err := hex.DecodeString(clean)
	if err != nil || len(out) != expectedBytes {
		return nil, false
	}
	return out, true
}

func normalizeAddress(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if len(trimmed) == 42 && (strings.HasPrefix(trimmed, "0x") || strings.HasPrefix(trimmed, "0X")) {
		if isExactHex(trimmed[2:], 40) {
			return strings.ToLower(trimmed)
		}
	}
	return trimmed
}

func randomNonceHex(byteLen int) (string, error) {
	buf := make([]byte, byteLen)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func hasNonZeroByte(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return true
		}
	}
	return false
}

// ParseAndValidateTeeQuote base64-decodes quoteB64 and validates structural offsets,
// debug policy bits, and non-zero signature bytes for AMD SEV-SNP and Intel TDX.
func ParseAndValidateTeeQuote(kind, quoteB64 string) (*ParsedTeeQuote, error) {
	if kind != "amd_sev_snp" && kind != "intel_tdx" {
		return nil, errors.New("TEE kind 'none' or unknown is not allowed when tee is present")
	}
	clean := strings.TrimSpace(quoteB64)
	if clean == "" || len(clean)%4 != 0 || strings.ContainsAny(clean, "\r\n \t") {
		return nil, errors.New("invalid TEE quote_b64 base64 encoding")
	}
	raw, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return nil, errors.New("invalid TEE quote_b64 base64 encoding")
	}
	if kind == "amd_sev_snp" {
		if len(raw) < sevSnpMinLen {
			return nil, fmt.Errorf("invalid AMD SEV-SNP report length (%d < %d)", len(raw), sevSnpMinLen)
		}
		version := binary.LittleEndian.Uint32(raw[0:4])
		if version != 2 {
			return nil, fmt.Errorf("unsupported AMD SEV-SNP report version (%d, expected 2)", version)
		}
		policy := binary.LittleEndian.Uint64(raw[0x08:0x10])
		if (policy & (uint64(1) << 19)) != 0 {
			return nil, errors.New("AMD SEV-SNP debug policy bit must be 0")
		}
		if !hasNonZeroByte(raw[0x2A0:0x2E8]) || !hasNonZeroByte(raw[0x2E8:0x330]) {
			return nil, errors.New("AMD SEV-SNP report signature bytes missing")
		}
		out := &ParsedTeeQuote{Raw: raw}
		copy(out.ReportData[:], raw[0x50:0x70])
		copy(out.Measurement[:], raw[0x90:0xC0])
		return out, nil
	}

	// intel_tdx (DCAP Quote v4)
	if len(raw) < tdxQuoteMinLen {
		return nil, fmt.Errorf("invalid Intel TDX quote length (%d < %d)", len(raw), tdxQuoteMinLen)
	}
	version := binary.LittleEndian.Uint16(raw[0:2])
	teeType := binary.LittleEndian.Uint32(raw[4:8])
	if version != 4 || teeType != tdxTeeType {
		return nil, errors.New("invalid Intel TDX quote header (expected version=4, tee_type=0x81)")
	}
	tdAttributes := binary.LittleEndian.Uint64(raw[168:176])
	if (tdAttributes & 1) != 0 {
		return nil, errors.New("Intel TDX debug attribute bit must be 0")
	}
	sigLen := int(binary.LittleEndian.Uint32(raw[632:636]))
	if sigLen < 64 || len(raw) < 636+sigLen {
		return nil, errors.New("truncated Intel TDX quote signature")
	}
	if !hasNonZeroByte(raw[636 : 636+sigLen]) {
		return nil, errors.New("Intel TDX quote signature bytes missing")
	}
	out := &ParsedTeeQuote{Raw: raw}
	copy(out.Measurement[:], raw[184:232])
	copy(out.ReportData[:], raw[568:600])
	return out, nil
}

// VerifyNodeBeforeUse challenges GET /v1/node/attestation?nonce=<hex> before trusting a node.
func VerifyNodeBeforeUse(ctx context.Context, baseURL string, opts VerifyNodeOptions) NodeIntegrityVerdict {
	cleanBase, baseErr := ValidateBaseURL(baseURL)
	if baseErr != nil {
		return NodeIntegrityVerdict{
			OK:      false,
			BaseURL: strings.TrimRight(baseURL, "/"),
			Reasons: []string{baseErr.Error()},
		}
	}
	nonce := normalizeHex(opts.NonceHex)
	if nonce == "" {
		var err error
		nonce, err = randomNonceHex(32)
		if err != nil {
			return NodeIntegrityVerdict{
				OK:      false,
				BaseURL: cleanBase,
				Reasons: []string{fmt.Sprintf("failed to generate random nonce: %v", err)},
			}
		}
	}
	nonceBytes, nonceErr := hex.DecodeString(nonce)
	if nonceErr != nil || len(nonceBytes) < minNonceBytes || len(nonceBytes) > maxNonceBytes {
		return NodeIntegrityVerdict{
			OK:      false,
			BaseURL: cleanBase,
			Nonce:   nonce,
			Reasons: []string{"nonce must be 16..=64 bytes of hex"},
		}
	}

	expectedRealm := strings.TrimSpace(opts.ExpectedRealm)
	if expectedRealm == "" {
		expectedRealm = KawausoNetworkRealm
	}

	approvedSet := make(map[string]struct{}, len(opts.ApprovedBinaryHashes))
	for _, h := range opts.ApprovedBinaryHashes {
		clean := normalizeHex(h)
		if clean != "" {
			approvedSet[clean] = struct{}{}
		}
	}
	if len(approvedSet) == 0 && !opts.AllowUnpinnedBinaryHash {
		return NodeIntegrityVerdict{
			OK:      false,
			BaseURL: cleanBase,
			Nonce:   nonce,
			Reasons: []string{"approvedBinaryHashes allowlist is empty"},
		}
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	hc := opts.HTTPClient
	if hc == nil {
		if strings.TrimSpace(opts.TorSocks5Proxy) != "" {
			var proxyErr error
			hc, proxyErr = NewSOCKS5hHTTPClient(opts.TorSocks5Proxy, timeout)
			if proxyErr != nil {
				return NodeIntegrityVerdict{
					OK:      false,
					BaseURL: cleanBase,
					Nonce:   nonce,
					Reasons: []string{proxyErr.Error()},
				}
			}
		} else {
			hc = &http.Client{Timeout: timeout, CheckRedirect: disableRedirects}
		}
	} else {
		hc = cloneWithNoRedirects(hc)
	}

	endpoint := cleanBase + "/v1/node/attestation?nonce=" + url.QueryEscape(nonce)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return NodeIntegrityVerdict{
			OK:      false,
			BaseURL: cleanBase,
			Nonce:   nonce,
			Reasons: []string{fmt.Sprintf("invalid attestation URL: %v", err)},
		}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")

	resp, err := hc.Do(req)
	if err != nil {
		return NodeIntegrityVerdict{
			OK:      false,
			BaseURL: cleanBase,
			Nonce:   nonce,
			Reasons: []string{fmt.Sprintf("attestation request failed: %v", err)},
		}
	}
	body, readErr := readBoundedBody(resp.Body, MaxResponseBytes)
	_ = resp.Body.Close()

	var reasons []string
	var trackingHeaders []string

	for _, forbidden := range []string{"set-cookie", "etag"} {
		if resp.Header.Get(forbidden) != "" {
			trackingHeaders = append(trackingHeaders, forbidden)
			reasons = append(reasons, "forbidden tracking header present: "+forbidden)
		}
	}
	if !opts.AllowMissingNoStoreControl {
		cc := strings.ToLower(resp.Header.Get("Cache-Control"))
		if !strings.Contains(cc, "no-store") {
			reasons = append(reasons, "missing Cache-Control: no-store header")
		}
	}
	if readErr != nil {
		reasons = append(reasons, fmt.Sprintf("failed to read attestation response: %v", readErr))
		return NodeIntegrityVerdict{
			OK:                      false,
			BaseURL:                 cleanBase,
			Nonce:                   nonce,
			TrackingHeadersDetected: trackingHeaders,
			Reasons:                 reasons,
		}
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		reasons = append(reasons, fmt.Sprintf("HTTP redirects are disabled (attestation endpoint returned HTTP %d)", resp.StatusCode))
		return NodeIntegrityVerdict{
			OK:                      false,
			BaseURL:                 cleanBase,
			Nonce:                   nonce,
			TrackingHeadersDetected: trackingHeaders,
			Reasons:                 reasons,
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		reasons = append(reasons, fmt.Sprintf("attestation endpoint returned HTTP %d", resp.StatusCode))
		return NodeIntegrityVerdict{
			OK:                      false,
			BaseURL:                 cleanBase,
			Nonce:                   nonce,
			TrackingHeadersDetected: trackingHeaders,
			Reasons:                 reasons,
		}
	}

	var att NodeAttestationResponse
	if err := json.Unmarshal(body, &att); err != nil {
		reasons = append(reasons, "invalid JSON attestation body")
		return NodeIntegrityVerdict{
			OK:                      false,
			BaseURL:                 cleanBase,
			Nonce:                   nonce,
			TrackingHeadersDetected: trackingHeaders,
			Reasons:                 reasons,
		}
	}

	claimedRealm := strings.TrimSpace(att.NetworkRealm)
	if claimedRealm == "" || claimedRealm != expectedRealm {
		reasons = append(reasons, fmt.Sprintf("network_realm mismatch (expected %s, got %s)", expectedRealm, claimedRealm))
	}
	if normalizeHex(att.Nonce) != nonce {
		reasons = append(reasons, "attestation nonce echo mismatch")
	}
	binarySHA := normalizeHex(att.BinarySHA256)
	binBytes, binOK := decodeExactHexBytes(binarySHA, 32)
	if !binOK {
		reasons = append(reasons, "invalid binary_sha256 hex")
	} else if len(approvedSet) > 0 {
		if _, ok := approvedSet[binarySHA]; !ok {
			reasons = append(reasons, "binary_sha256 is not in the approved release allowlist")
		}
	}
	if !att.LandlockActive {
		reasons = append(reasons, "landlock_active must be true")
	}
	if !att.SeccompActive {
		reasons = append(reasons, "seccomp_active must be true")
	}
	if !att.RAMOnly {
		reasons = append(reasons, "ram_only must be true")
	}
	edPK, edOK := decodeExactHexBytes(att.PubkeyEd25519, ed25519.PublicKeySize)
	if !edOK {
		reasons = append(reasons, "invalid pubkey_ed25519 hex")
	}
	mlPK, mlOK := decodeExactHexBytes(att.PubkeyMLDSA65, mldsa65PKHexLen/2)
	if !mlOK {
		reasons = append(reasons, "invalid pubkey_mldsa65 hex")
	}
	sigBytes, sigOK := decodeExactHexBytes(att.SignatureHybrid, hybridSigHexLen/2)
	if !sigOK {
		reasons = append(reasons, "invalid signature_hybrid hex")
	}

	if claimedRealm != "" && binOK && edOK && mlOK && sigOK {
		digest, digErr := AttestationSigningDigestForRealm(
			claimedRealm,
			nonceBytes,
			att.ReleaseVersion,
			binBytes,
			att.LandlockActive,
			att.SeccompActive,
			att.RAMOnly,
			att.Tee,
		)
		if digErr != nil {
			reasons = append(reasons, digErr.Error())
		} else {
			if !ed25519.Verify(ed25519.PublicKey(edPK), digest[:], sigBytes[:ed25519.SignatureSize]) {
				reasons = append(reasons, "invalid Ed25519 attestation signature")
			}
			if opts.MLDSA65Verifier != nil {
				if !opts.MLDSA65Verifier(mlPK, digest[:], sigBytes[ed25519.SignatureSize:]) {
					reasons = append(reasons, "invalid ML-DSA-65 attestation signature")
				}
			} else if !opts.AllowUnverifiedCrypto {
				reasons = append(reasons, "ML-DSA-65 verifier unavailable")
			}
		}
	}

	if att.Tee == nil {
		if opts.RequireTee {
			reasons = append(reasons, "hardware TEE attestation required")
		}
	} else {
		parsedQuote, qErr := ParseAndValidateTeeQuote(att.Tee.Kind, att.Tee.QuoteB64)
		if qErr != nil {
			reasons = append(reasons, qErr.Error())
		} else {
			rdBytes, rdOK := decodeExactHexBytes(att.Tee.ReportDataHex, 32)
			if !rdOK {
				reasons = append(reasons, "invalid TEE report_data_hex")
			} else {
				if subtle.ConstantTimeCompare(rdBytes, parsedQuote.ReportData[:]) != 1 {
					reasons = append(reasons, "TEE quote embedded report_data does not match report_data_hex")
				}
				if edOK && mlOK && binOK {
					expectedRD := ExpectedTeeReportData(edPK, mlPK, binBytes)
					if subtle.ConstantTimeCompare(rdBytes, expectedRD[:]) != 1 ||
						subtle.ConstantTimeCompare(parsedQuote.ReportData[:], expectedRD[:]) != 1 {
						reasons = append(reasons, "TEE report_data_hex binding mismatch")
					}
				}
			}

			mBytes, mOK := decodeExactHexBytes(att.Tee.MeasurementHex, 48)
			if !mOK {
				reasons = append(reasons, "invalid TEE measurement_hex (expected 48 bytes)")
			} else if subtle.ConstantTimeCompare(mBytes, parsedQuote.Measurement[:]) != 1 {
				reasons = append(reasons, "TEE quote embedded measurement does not match measurement_hex")
			}

			if len(opts.ApprovedTeeMeasurements) > 0 {
				teeSet := make(map[string]struct{}, len(opts.ApprovedTeeMeasurements))
				for _, m := range opts.ApprovedTeeMeasurements {
					clean := normalizeHex(m)
					if clean != "" {
						teeSet[clean] = struct{}{}
					}
				}
				if _, ok := teeSet[normalizeHex(att.Tee.MeasurementHex)]; !ok {
					reasons = append(reasons, "TEE measurement_hex is not allowlisted")
				}
			}

			if opts.TeeSignatureVerifier != nil {
				if !opts.TeeSignatureVerifier(att.Tee.Kind, parsedQuote.Raw, parsedQuote.Measurement[:], parsedQuote.ReportData[:]) {
					reasons = append(reasons, "invalid TEE hardware quote signature")
				}
			} else if opts.RequireTee && !opts.AllowUnverifiedCrypto {
				reasons = append(reasons, "TEE hardware signature verifier required when requireTee=true")
			}
		}
	}

	return NodeIntegrityVerdict{
		OK:                      len(reasons) == 0,
		BaseURL:                 cleanBase,
		Nonce:                   nonce,
		NetworkRealm:            claimedRealm,
		ReleaseVersion:          att.ReleaseVersion,
		BinarySHA256:            binarySHA,
		TrackingHeadersDetected: trackingHeaders,
		Reasons:                 reasons,
		Attestation:             &att,
	}
}

// VerifyQuorumConsensus requires >= 2 disjoint operators to reach strict majority consensus.
func VerifyQuorumConsensus[T any](observations []QuorumObservation[T], minQuorum int) QuorumConsensusResult[T] {
	if minQuorum < 2 {
		minQuorum = 2
	}
	type entry struct {
		key        string
		value      T
		equivocate bool
	}
	byOp := make(map[string]*entry)
	for _, obs := range observations {
		op := strings.TrimSpace(obs.OperatorID)
		if op == "" || op != obs.OperatorID {
			return QuorumConsensusResult[T]{
				OK:              false,
				UniqueOperators: len(byOp),
				Reason:          "invalid empty or untrimmed operatorId",
			}
		}
		raw, err := json.Marshal(obs.Value)
		if err != nil {
			continue
		}
		key := string(raw)
		existing, exists := byOp[op]
		if !exists {
			byOp[op] = &entry{key: key, value: obs.Value}
		} else if !existing.equivocate && existing.key != key {
			existing.equivocate = true
		}
	}

	uniqueOps := len(byOp)
	allOps := make([]string, 0, uniqueOps)
	for op := range byOp {
		allOps = append(allOps, op)
	}
	sort.Strings(allOps)

	if uniqueOps < minQuorum {
		return QuorumConsensusResult[T]{
			OK:                  false,
			DissentingOperators: allOps,
			UniqueOperators:     uniqueOps,
			Reason:              fmt.Sprintf("insufficient disjoint operators: need %d, got %d", minQuorum, uniqueOps),
		}
	}

	type tally struct {
		count int
		value T
	}
	counts := make(map[string]*tally)
	for _, e := range byOp {
		if e.equivocate {
			continue
		}
		if t, ok := counts[e.key]; ok {
			t.count++
		} else {
			counts[e.key] = &tally{count: 1, value: e.value}
		}
	}

	var bestKey string
	var bestCount int
	var bestVal T
	for k, t := range counts {
		if t.count > bestCount {
			bestKey = k
			bestCount = t.count
			bestVal = t.value
		}
	}
	if bestCount < minQuorum || bestCount*2 <= uniqueOps {
		return QuorumConsensusResult[T]{
			OK:                  false,
			DissentingOperators: allOps,
			UniqueOperators:     uniqueOps,
			Reason:              "no strict majority consensus across disjoint operators",
		}
	}

	var agreeing, dissenting []string
	for _, op := range allOps {
		e := byOp[op]
		if !e.equivocate && e.key == bestKey {
			agreeing = append(agreeing, op)
		} else {
			dissenting = append(dissenting, op)
		}
	}
	return QuorumConsensusResult[T]{
		OK:                  true,
		Consensus:           bestVal,
		HasConsensus:        true,
		AgreeingOperators:   agreeing,
		DissentingOperators: dissenting,
		UniqueOperators:     uniqueOps,
	}
}

// VerifyQuoteTamperFree runs local payout-address, fee-cap, slippage, and expiry checks.
func VerifyQuoteTamperFree(quote QuoteTamperCheckInput, expectedRecipient string, maxFeeBps int) QuoteTamperVerdict {
	var reasons []string
	want := normalizeAddress(expectedRecipient)
	got := normalizeAddress(quote.Recipient)
	if want == "" {
		reasons = append(reasons, "expectedRecipient is empty")
	} else if got != want {
		reasons = append(reasons, "quote recipient does not match expectedRecipient")
	}
	if quote.CalldataRecipient != "" && normalizeAddress(quote.CalldataRecipient) != want {
		reasons = append(reasons, "calldata recipient does not match expectedRecipient")
	}
	if maxFeeBps < 0 {
		reasons = append(reasons, "maxFeeBps must be non-negative")
	} else if quote.AffiliateFeeBps < 0 {
		reasons = append(reasons, "affiliateFeeBps must be non-negative")
	} else if quote.AffiliateFeeBps > maxFeeBps {
		reasons = append(reasons, fmt.Sprintf("affiliateFeeBps (%d) exceeds maxFeeBps (%d)", quote.AffiliateFeeBps, maxFeeBps))
	}
	if quote.ProtocolFeeBps != nil {
		if *quote.ProtocolFeeBps < 0 {
			reasons = append(reasons, "protocolFeeBps must be non-negative")
		} else if quote.AffiliateFeeBps+*quote.ProtocolFeeBps > maxFeeBps {
			reasons = append(reasons, fmt.Sprintf("total fee (%d bps) exceeds maxFeeBps (%d)", quote.AffiliateFeeBps+*quote.ProtocolFeeBps, maxFeeBps))
		}
	}
	if quote.MinAmountOut != "" {
		minOut, ok := new(big.Int).SetString(strings.TrimSpace(quote.MinAmountOut), 10)
		if !ok || minOut.Sign() <= 0 {
			reasons = append(reasons, "minAmountOut must be a positive integer")
		} else if quote.AmountOut != "" {
			out, outOK := new(big.Int).SetString(strings.TrimSpace(quote.AmountOut), 10)
			if !outOK || minOut.Cmp(out) > 0 {
				reasons = append(reasons, "minAmountOut exceeds amountOut")
			}
		}
	}
	if quote.ExpiresAtUnix > 0 {
		now := quote.NowUnix
		if now == 0 {
			now = time.Now().Unix()
		}
		if quote.ExpiresAtUnix <= now {
			reasons = append(reasons, "quote has already expired")
		}
	}
	return QuoteTamperVerdict{OK: len(reasons) == 0, Reasons: reasons}
}
