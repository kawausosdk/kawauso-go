package kawauso

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func repeatHex(pair string, count int) string {
	return strings.Repeat(pair, count)
}

func buildSevSnpQuoteB64(reportData [32]byte, measurement [48]byte, debug bool) string {
	raw := make([]byte, 1184)
	binary.LittleEndian.PutUint32(raw[0:4], 2)
	if debug {
		binary.LittleEndian.PutUint64(raw[0x08:0x10], uint64(1)<<19)
	}
	copy(raw[0x50:0x70], reportData[:])
	copy(raw[0x90:0xC0], measurement[:])
	for i := 0x2A0; i < 0x2E8; i++ {
		raw[i] = 0x11
	}
	for i := 0x2E8; i < 0x330; i++ {
		raw[i] = 0x22
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func buildTdxQuoteB64(reportData [32]byte, measurement [48]byte, debug bool) string {
	raw := make([]byte, 1020)
	binary.LittleEndian.PutUint16(raw[0:2], 4)
	binary.LittleEndian.PutUint32(raw[4:8], 0x81)
	if debug {
		binary.LittleEndian.PutUint64(raw[168:176], 1)
	}
	copy(raw[184:232], measurement[:])
	copy(raw[568:600], reportData[:])
	binary.LittleEndian.PutUint32(raw[632:636], 384)
	for i := 636; i < 1020; i++ {
		raw[i] = 0x33
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func mockMLDSASign(digest [32]byte) []byte {
	sum := sha512.Sum512(append([]byte("go-mldsa:"), digest[:]...))
	sig := make([]byte, 3309)
	copy(sig, sum[:])
	return sig
}

func mockMLDSAVerifier(_ []byte, msg, sig []byte) bool {
	if len(msg) != 32 || len(sig) != 3309 {
		return false
	}
	var d [32]byte
	copy(d[:], msg)
	return bytes.Equal(sig, mockMLDSASign(d))
}

func mockTeeSigVerifier(kind string, quoteBytes, _, _ []byte) bool {
	return (kind == "amd_sev_snp" && len(quoteBytes) >= 1184) ||
		(kind == "intel_tdx" && len(quoteBytes) >= 1020)
}

func makeSignedAttestation(
	edPriv ed25519.PrivateKey,
	edPub ed25519.PublicKey,
	mlPKHex string,
	nonceHex string,
	binarySHA string,
	realm string,
	tee *TeeAttestation,
) NodeAttestationResponse {
	nonceBytes, _ := hex.DecodeString(nonceHex)
	binBytes, _ := hex.DecodeString(binarySHA)
	digest, _ := AttestationSigningDigestForRealm(realm, nonceBytes, "0.1.0", binBytes, true, true, true, tee)
	edSig := ed25519.Sign(edPriv, digest[:])
	mlSig := mockMLDSASign(digest)
	hybridSig := append(append([]byte(nil), edSig...), mlSig...)
	return NodeAttestationResponse{
		NetworkRealm:    realm,
		ReleaseVersion:  "0.1.0",
		BinarySHA256:    binarySHA,
		LandlockActive:  true,
		SeccompActive:   true,
		RAMOnly:         true,
		Nonce:           nonceHex,
		PubkeyEd25519:   hex.EncodeToString(edPub),
		PubkeyMLDSA65:   mlPKHex,
		SignatureHybrid: hex.EncodeToString(hybridSig),
		Tee:             tee,
	}
}

func TestBlake3CrossSDKVectors(t *testing.T) {
	empty := Blake3Sum256(nil)
	if hex.EncodeToString(empty[:]) != "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262" {
		t.Fatalf("unexpected empty blake3: %x", empty)
	}
	in2048 := make([]byte, 2048)
	for i := range in2048 {
		in2048[i] = byte(i % 251)
	}
	got2048 := Blake3Sum256(in2048)
	if hex.EncodeToString(got2048[:]) != "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a" {
		t.Fatalf("unexpected 2048B blake3: %x", got2048)
	}

	nonce := make([]byte, 32)
	bin := make([]byte, 32)
	for i := range nonce {
		nonce[i] = 0x7f
		bin[i] = 0x42
	}
	dNone, err := AttestationSigningDigestForRealm(KawausoNetworkRealm, nonce, "0.1.0", bin, true, true, true, nil)
	if err != nil || hex.EncodeToString(dNone[:]) != "fda3940e9e2fcd3afa77d2b3555fc2628eea2f3d40c3d68b4f6d0ee076ca2c21" {
		t.Fatalf("unexpected v2 digest (no tee): %x err=%v", dNone, err)
	}
	dSev, err := AttestationSigningDigestForRealm(KawausoNetworkRealm, nonce, "0.1.0", bin, true, true, true, &TeeAttestation{
		Kind:           "amd_sev_snp",
		MeasurementHex: repeatHex("ab", 48),
		QuoteB64:       "dGVzdC1xdW90ZQ==",
		ReportDataHex:  repeatHex("cd", 32),
	})
	if err != nil || hex.EncodeToString(dSev[:]) != "5a848367c3a51e89aaaec3d858635dfd74d53d56e77451903c1168737587559b" {
		t.Fatalf("unexpected v2 digest (amd_sev_snp): %x err=%v", dSev, err)
	}
	dTdx, err := AttestationSigningDigestForRealm(KawausoNetworkRealm, nonce, "0.1.0", bin, true, true, true, &TeeAttestation{
		Kind:           "intel_tdx",
		MeasurementHex: repeatHex("ab", 48),
		QuoteB64:       "dGVzdC1xdW90ZQ==",
		ReportDataHex:  repeatHex("cd", 32),
	})
	if err != nil || hex.EncodeToString(dTdx[:]) != "91451797acb9be32da2eb47d69c7d2b2c9e6e55bf3250c0830406ac7e2153728" {
		t.Fatalf("unexpected v2 digest (intel_tdx): %x err=%v", dTdx, err)
	}
	dKindNone, err := AttestationSigningDigestForRealm(KawausoNetworkRealm, nonce, "0.1.0", bin, true, true, true, &TeeAttestation{
		Kind: "none",
	})
	if err != nil || hex.EncodeToString(dKindNone[:]) != "9fdeb039fc3428198d9387bb50f849fac0b20577433006009828213c1746fd25" {
		t.Fatalf("unexpected v2 digest (kind=none): %x err=%v", dKindNone, err)
	}
	if _, err := AttestationSigningDigestForRealm(KawausoNetworkRealm, nonce, "0.1.0", bin, true, true, true, &TeeAttestation{Kind: "bad"}); err == nil {
		t.Fatal("expected unsupported TEE kind to error")
	}
}

func TestClientAuthQuotesPowBuildStatusAndRelay(t *testing.T) {
	approvedSHA := repeatHex("ab", 32)
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	edPriv := ed25519.NewKeyFromSeed(seed)
	edPub := edPriv.Public().(ed25519.PublicKey)
	validEdPK := hex.EncodeToString(edPub)
	validMldsaPK := repeatHex("22", 1952)

	var powSeen atomic.Int32
	var attestCount atomic.Int32
	var injectTracking atomic.Bool
	var seenTorHeader atomic.Bool
	var forgeSignature atomic.Bool
	var tamperRelease atomic.Bool
	var stripTee atomic.Bool
	var teeMode atomic.Value
	teeMode.Store("sev")
	var powBitsHeader atomic.Value
	powBitsHeader.Store("10")

	var meas48 [48]byte
	for i := range meas48 {
		meas48[i] = 0xcc
	}
	measHex := hex.EncodeToString(meas48[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Kawauso-Tor-Proxy") != "" {
			seenTorHeader.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/redirect":
			w.Header().Set("Location", "http://127.0.0.1:9/evil")
			w.WriteHeader(http.StatusFound)
			return
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/challenge":
			_ = json.NewEncoder(w).Encode(AuthChallengeResponse{
				Nonce:           "nonce_go_1",
				ChallengeDomain: "kawauso.auth.v1",
				ExpiresAtUnix:   1700000060,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/verify":
			_ = json.NewEncoder(w).Encode(AuthVerifyResponse{
				SessionToken:  "kaw_go_session",
				ExpiresAtUnix: 1700003600,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/quotes":
			powHdr := r.Header.Get("X-Kawauso-Pow")
			bitsStr, _ := powBitsHeader.Load().(string)
			if powHdr == "" {
				powSeen.Add(1)
				w.Header().Set("X-Kawauso-Pow-Challenge", "kawauso-pow-v1.go")
				if bitsStr != "" {
					w.Header().Set("X-Kawauso-Pow-Bits", bitsStr)
				}
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":"rate limit"}`))
				return
			}
			sum := sha256.Sum256([]byte(powHdr))
			wantBits := ParsePowBitsHeader(bitsStr)
			fullB := wantBits / 8
			remB := wantBits % 8
			for i := 0; i < fullB; i++ {
				if sum[i] != 0 {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			}
			if remB > 0 && (sum[fullB]&byte(0xff<<(8-remB))) != 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(UnifiedQuoteResponse{
				RequestID: "req_go_1",
				PairClass: "xmr",
				Best: &QuoteCandidate{
					Provider:                 "trocador",
					RouteID:                  "rt_go_1",
					PairClass:                "xmr",
					AmountOut:                "1.25",
					MinAmountOut:             "1.20",
					EstimatedDurationSecs:    420,
					AffiliateFeeBps:          200,
					PositiveSlippageSplitBps: 5000,
					RequiresTor:              true,
				},
				Candidates:    []QuoteCandidate{},
				ExpiresAtUnix: 1700000300,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/swap/build":
			_ = json.NewEncoder(w).Encode(BuildSwapResponse{
				SwapID:           "swp_go_1",
				DepositAddress:   "0x1111111111111111111111111111111111111111",
				DepositChain:     "ethereum",
				DepositAsset:     "USDC",
				ExpectedAmountIn: "250.00",
				MinAmountOut:     "1.20",
				ExpiresAtUnix:    1700000900,
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/status/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/status/")
			txHash := "0xdeadbeef"
			_ = json.NewEncoder(w).Encode(SwapStatusResponse{
				TxOrRequestID:         id,
				Status:                "completed",
				SettlementRail:        "native_xmr",
				Mode:                  "deep_pool",
				Confirmations:         10,
				RequiredConfirmations: 10,
				AmountIn:              "250.00",
				TxHash:                &txHash,
				UpdatedAtUnix:         1700000500,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sidecar/relay":
			if r.Header.Get("Authorization") != "Bearer kaw_go_session" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
				return
			}
			var req RelayWebhookRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			code := uint16(200)
			_ = json.NewEncoder(w).Encode(RelayWebhookResponse{
				Relayed:       true,
				EventID:       req.Event.EventID,
				StatusCode:    &code,
				BufferedInRAM: false,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/node/attestation":
			attestCount.Add(1)
			if injectTracking.Load() {
				w.Header().Set("Set-Cookie", "track=1")
			}
			mlPKBytes, _ := hex.DecodeString(validMldsaPK)
			binBytes, _ := hex.DecodeString(approvedSHA)
			rd := ExpectedTeeReportData(edPub, mlPKBytes, binBytes)
			mode, _ := teeMode.Load().(string)
			var tee *TeeAttestation
			switch mode {
			case "tdx":
				tee = &TeeAttestation{
					Kind:           "intel_tdx",
					MeasurementHex: measHex,
					QuoteB64:       buildTdxQuoteB64(rd, meas48, false),
					ReportDataHex:  hex.EncodeToString(rd[:]),
				}
			case "tdx_debug":
				tee = &TeeAttestation{
					Kind:           "intel_tdx",
					MeasurementHex: measHex,
					QuoteB64:       buildTdxQuoteB64(rd, meas48, true),
					ReportDataHex:  hex.EncodeToString(rd[:]),
				}
			case "sev_debug":
				tee = &TeeAttestation{
					Kind:           "amd_sev_snp",
					MeasurementHex: measHex,
					QuoteB64:       buildSevSnpQuoteB64(rd, meas48, true),
					ReportDataHex:  hex.EncodeToString(rd[:]),
				}
			case "none":
				tee = &TeeAttestation{Kind: "none"}
			default:
				tee = &TeeAttestation{
					Kind:           "amd_sev_snp",
					MeasurementHex: measHex,
					QuoteB64:       buildSevSnpQuoteB64(rd, meas48, false),
					ReportDataHex:  hex.EncodeToString(rd[:]),
				}
			}
			att := makeSignedAttestation(edPriv, edPub, validMldsaPK, r.URL.Query().Get("nonce"), approvedSHA, KawausoNetworkRealm, tee)
			if forgeSignature.Load() {
				att.SignatureHybrid = repeatHex("00", 3373)
			}
			if tamperRelease.Load() {
				att.ReleaseVersion = "9.9.9-evil"
			}
			if stripTee.Load() {
				att.Tee = nil
			}
			_ = json.NewEncoder(w).Encode(att)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	client := NewClient(ClientOptions{
		BaseURL:              srv.URL,
		HTTPClient:           srv.Client(),
		ApprovedBinaryHashes: []string{approvedSHA},
		MLDSA65Verifier:      mockMLDSAVerifier,
		AttestationCacheTTL:  60 * time.Millisecond,
	})

	auth, err := client.Authenticate(ctx, AuthChallengeRequest{
		Ed25519Pubkey: validEdPK,
		MLDSAPubkey:   validMldsaPK,
	}, func(nonce, domain string) (string, string, error) {
		return "ed:" + domain + ":" + nonce, "ml:" + domain + ":" + nonce, nil
	})
	if err != nil {
		t.Fatalf("Authenticate failed: %v", err)
	}
	if auth.SessionToken != "kaw_go_session" || client.SessionToken() != "kaw_go_session" {
		t.Fatalf("unexpected session token: %q", auth.SessionToken)
	}
	if seenTorHeader.Load() {
		t.Fatal("X-Kawauso-Tor-Proxy header must never be sent")
	}

	quote, err := client.GetQuotes(ctx, QuoteRequest{
		SourceChain:      "ethereum",
		SourceAsset:      "USDC",
		DestinationChain: "monero",
		DestinationAsset: "XMR",
		AmountIn:         "250.00",
		SettlementRail:   "native_xmr",
		Mode:             "deep_pool",
	})
	if err != nil {
		t.Fatalf("GetQuotes failed: %v", err)
	}
	if quote.RequestID != "req_go_1" || powSeen.Load() != 1 {
		t.Fatalf("unexpected quote or pow count: req=%s pow=%d", quote.RequestID, powSeen.Load())
	}

	swap, err := client.BuildSwap(ctx, BuildSwapRequest{
		RequestID:          quote.RequestID,
		RouteID:            "rt_go_1",
		DestinationAddress: "8YourXmrSubaddress",
		Mode:               "deep_pool",
	})
	if err != nil || swap.SwapID != "swp_go_1" {
		t.Fatalf("BuildSwap failed: %v", err)
	}

	st, err := client.PollUntilConfirmed(ctx, swap.SwapID, 10*time.Millisecond, time.Second)
	if err != nil || st.Status != "completed" {
		t.Fatalf("PollUntilConfirmed failed: %v", err)
	}

	relay, err := client.RelaySidecarWebhook(ctx, RelayWebhookRequest{
		TargetURL:         "https://merchant.example/hook",
		Event:             PaymentWebhookEvent{EventID: "evt_go_1", EventType: "payment_spendable"},
		HMACTimestampUnix: 1700000100,
		HMACSignature:     "deadbeef",
	})
	if err != nil || !relay.Relayed {
		t.Fatalf("RelaySidecarWebhook failed: %v", err)
	}

	// V2-L03: Cached verdict expires after AttestationCacheTTL and triggers re-attestation
	beforeTTL := attestCount.Load()
	time.Sleep(80 * time.Millisecond)
	if client.NodeVerdict() != nil {
		t.Fatal("expected cached NodeVerdict to expire after TTL")
	}
	if _, err := client.GetStatus(ctx, "swp_go_1"); err != nil {
		t.Fatalf("GetStatus after TTL failed: %v", err)
	}
	if attestCount.Load() <= beforeTTL {
		t.Fatal("expected re-attestation after TTL expiry")
	}

	// V2-C09: Default unpinned client works without crashing; explicit RequireAttestation fails closed
	defaultUnpinned := NewClient(ClientOptions{BaseURL: srv.URL, HTTPClient: srv.Client()})
	if _, err := defaultUnpinned.GetStatus(ctx, "swp_go_1"); err != nil {
		t.Fatalf("expected default unpinned client to succeed, got %v", err)
	}
	strictUnpinned := NewClient(ClientOptions{
		BaseURL:            srv.URL,
		HTTPClient:         srv.Client(),
		RequireAttestation: true,
		MLDSA65Verifier:    mockMLDSAVerifier,
	})
	_, err = strictUnpinned.GetStatus(ctx, "swp_go_1")
	var attErr *NodeAttestationError
	if !errors.As(err, &attErr) {
		t.Fatalf("expected NodeAttestationError on RequireAttestation with empty allowlist, got %v", err)
	}

	// V2-H02: HTTP 3xx redirect fails closed
	var redirOut map[string]any
	redirErr := defaultUnpinned.doJSON(ctx, http.MethodGet, "/v1/redirect", nil, &redirOut)
	var apiErr *APIError
	if !errors.As(redirErr, &apiErr) || apiErr.StatusCode != http.StatusFound {
		t.Fatalf("expected HTTP 302 APIError on redirect, got %v", redirErr)
	}

	// V2-C10: CreatePayment rejects AmountUSD for volatile assets (ETH), allows AmountIn & USD stablecoins
	if _, err := defaultUnpinned.CreatePayment(ctx, CreatePaymentRequest{
		PayCoin:     "ETH",
		ReceiveCoin: "XMR",
		AmountUSD:   50,
		ToAddress:   "8YourXmrSubaddress",
	}); err == nil {
		t.Fatal("expected AmountUSD to be rejected for ETH")
	}
	payRes, err := defaultUnpinned.CreatePayment(ctx, CreatePaymentRequest{
		PayCoin:     "ETH",
		ReceiveCoin: "XMR",
		AmountIn:    "0.05",
		ToAddress:   "8YourXmrSubaddress",
	})
	if err != nil || payRes.SwapID != "swp_go_1" {
		t.Fatalf("CreatePayment with AmountIn failed: %v", err)
	}
	if _, err := defaultUnpinned.CreatePayment(ctx, CreatePaymentRequest{
		PayCoin:     "base:USDC",
		ReceiveCoin: "XMR",
		AmountUSD:   50,
		ToAddress:   "8YourXmrSubaddress",
	}); err != nil {
		t.Fatalf("CreatePayment with AmountUSD on USDC failed: %v", err)
	}

	// V2-C09: Missing MLDSA65Verifier MUST fail closed unless AllowUnverifiedCrypto=true
	noMLDSA := VerifyNodeBeforeUse(ctx, srv.URL, VerifyNodeOptions{
		ApprovedBinaryHashes: []string{approvedSHA},
		HTTPClient:           srv.Client(),
	})
	if noMLDSA.OK {
		t.Fatal("expected missing MLDSA65Verifier to fail closed")
	}

	// Forged Ed25519 signature MUST fail closed
	forgeSignature.Store(true)
	forged := VerifyNodeBeforeUse(ctx, srv.URL, VerifyNodeOptions{
		ApprovedBinaryHashes: []string{approvedSHA},
		MLDSA65Verifier:      mockMLDSAVerifier,
		HTTPClient:           srv.Client(),
	})
	if forged.OK {
		t.Fatal("expected forged Ed25519 signature to be rejected")
	}
	forgeSignature.Store(false)

	// Tampered release_version or stripped TEE MUST fail v2 signature verification
	tamperRelease.Store(true)
	badVer := VerifyNodeBeforeUse(ctx, srv.URL, VerifyNodeOptions{
		ApprovedBinaryHashes: []string{approvedSHA},
		MLDSA65Verifier:      mockMLDSAVerifier,
		HTTPClient:           srv.Client(),
	})
	if badVer.OK {
		t.Fatal("expected tampered release_version to fail v2 signature verification")
	}
	tamperRelease.Store(false)

	stripTee.Store(true)
	noTee := VerifyNodeBeforeUse(ctx, srv.URL, VerifyNodeOptions{
		ApprovedBinaryHashes: []string{approvedSHA},
		MLDSA65Verifier:      mockMLDSAVerifier,
		HTTPClient:           srv.Client(),
	})
	if noTee.OK {
		t.Fatal("expected stripped TEE to fail v2 signature verification")
	}
	stripTee.Store(false)

	// V2-C08: RequireTee=true without TeeSignatureVerifier MUST fail closed
	noTeeSig := VerifyNodeBeforeUse(ctx, srv.URL, VerifyNodeOptions{
		ApprovedBinaryHashes:    []string{approvedSHA},
		RequireTee:              true,
		ApprovedTeeMeasurements: []string{measHex},
		MLDSA65Verifier:         mockMLDSAVerifier,
		HTTPClient:              srv.Client(),
	})
	if noTeeSig.OK {
		t.Fatal("expected RequireTee=true without TeeSignatureVerifier to fail closed")
	}

	// Valid SEV-SNP & TDX TEE attestations pass with TeeSignatureVerifier
	verdict := VerifyNodeBeforeUse(ctx, srv.URL, VerifyNodeOptions{
		ApprovedBinaryHashes:    []string{approvedSHA},
		RequireTee:              true,
		ApprovedTeeMeasurements: []string{measHex},
		MLDSA65Verifier:         mockMLDSAVerifier,
		TeeSignatureVerifier:    mockTeeSigVerifier,
		HTTPClient:              srv.Client(),
	})
	if !verdict.OK {
		t.Fatalf("expected node integrity OK, got reasons: %v", verdict.Reasons)
	}

	teeMode.Store("tdx")
	tdxOK := VerifyNodeBeforeUse(ctx, srv.URL, VerifyNodeOptions{
		ApprovedBinaryHashes:    []string{approvedSHA},
		RequireTee:              true,
		ApprovedTeeMeasurements: []string{measHex},
		MLDSA65Verifier:         mockMLDSAVerifier,
		TeeSignatureVerifier:    mockTeeSigVerifier,
		HTTPClient:              srv.Client(),
	})
	if !tdxOK.OK {
		t.Fatalf("expected TDX node integrity OK, got reasons: %v", tdxOK.Reasons)
	}

	for _, badMode := range []string{"tdx_debug", "sev_debug", "none"} {
		teeMode.Store(badMode)
		bad := VerifyNodeBeforeUse(ctx, srv.URL, VerifyNodeOptions{
			ApprovedBinaryHashes: []string{approvedSHA},
			MLDSA65Verifier:      mockMLDSAVerifier,
			HTTPClient:           srv.Client(),
		})
		if bad.OK {
			t.Fatalf("expected tee mode %q to be rejected", badMode)
		}
	}
	teeMode.Store("sev")

	injectTracking.Store(true)
	tracked := VerifyNodeBeforeUse(ctx, srv.URL, VerifyNodeOptions{
		ApprovedBinaryHashes: []string{approvedSHA},
		MLDSA65Verifier:      mockMLDSAVerifier,
		HTTPClient:           srv.Client(),
	})
	if tracked.OK || len(tracked.TrackingHeadersDetected) == 0 {
		t.Fatalf("expected tracking header detection, got %+v", tracked)
	}
}

func TestSOCKS5hDialerRemoteDomainAndProxyValidation(t *testing.T) {
	if _, err := ValidateTorSocks5Proxy("socks5://127.0.0.1:9050"); err == nil {
		t.Fatal("expected plain socks5:// (local DNS leak) to be rejected")
	}
	if _, err := ValidateTorSocks5Proxy("http://127.0.0.1:8080"); err == nil {
		t.Fatal("expected http:// proxy to be rejected")
	}
	if _, err := ValidateBaseURL("file:///etc/passwd"); err == nil {
		t.Fatal("expected file:// baseURL to be rejected")
	}

	// Spin up an in-process mock RFC 1928 SOCKS5h proxy that checks ATYP=0x03 (domain)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	var seenATYP atomic.Int32
	var seenHost atomic.Value
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		hdr := make([]byte, 3)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x00})
		req := make([]byte, 4)
		if _, err := io.ReadFull(conn, req); err != nil {
			return
		}
		seenATYP.Store(int32(req[3]))
		if req[3] == 0x03 {
			var n [1]byte
			_, _ = io.ReadFull(conn, n[:])
			dom := make([]byte, int(n[0])+2)
			_, _ = io.ReadFull(conn, dom)
			seenHost.Store(string(dom[:n[0]]))
			port := binary.BigEndian.Uint16(dom[n[0]:])
			_ = port
		}
		// Reply success with bound 127.0.0.1:0
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"))
	}()

	d, err := NewSOCKS5hDialer("socks5h://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("NewSOCKS5hDialer: %v", err)
	}
	c, err := d.DialContext(context.Background(), "tcp", "exampleonionaddress123456.onion:8081")
	if err != nil {
		t.Fatalf("DialContext via SOCKS5h failed: %v", err)
	}
	_ = c.Close()
	if seenATYP.Load() != 0x03 {
		t.Fatalf("expected ATYP=0x03 (remote DNS), got 0x%02x", seenATYP.Load())
	}
	if got, _ := seenHost.Load().(string); got != "exampleonionaddress123456.onion" {
		t.Fatalf("unexpected tunneled hostname: %q", got)
	}
}

func TestWebhooksQuorumAndTamperChecks(t *testing.T) {
	secret := "whsec_go_test"
	now := time.Now().Unix()
	body := []byte(`{"event_type":"payment_spendable","swap_id":"swp_go_1"}`)

	sig, err := SignWebhook(now, body, secret)
	if err != nil {
		t.Fatalf("SignWebhook failed: %v", err)
	}
	header := FormatSignatureHeader(now, sig)
	if !VerifyWebhookSignature(strconvFormat(now), body, header, secret) {
		t.Fatal("expected valid structured signature header")
	}
	if !VerifyWebhookSignature(strconvFormat(now), body, sig, secret) {
		t.Fatal("expected valid raw hex signature")
	}
	if VerifyWebhookSignature(strconvFormat(now), append(append([]byte(nil), body...), '!'), header, secret) {
		t.Fatal("expected tampered body to fail")
	}
	if VerifyWebhookSignature(strconvFormat(now+1), body, header, secret) {
		t.Fatal("expected mismatched timestamp to fail")
	}

	// Historical timestamp rejected by default 300s replay window, accepted when tolerance disabled
	oldTS := int64(1700000123)
	oldSig, _ := SignWebhook(oldTS, body, secret)
	oldHdr := FormatSignatureHeader(oldTS, oldSig)
	if VerifyWebhookSignature("1700000123", body, oldHdr, secret) {
		t.Fatal("expected stale webhook timestamp to be rejected by default 300s replay window")
	}
	if !VerifyWebhookSignatureWithTolerance("1700000123", body, oldHdr, secret, 0, now) {
		t.Fatal("expected explicit maxAgeSecs=0 override to accept historical test fixture")
	}

	quorum := VerifyQuorumConsensus([]QuorumObservation[string]{
		{OperatorID: "op_a", Value: "0xroot1"},
		{OperatorID: "op_b", Value: "0xroot1"},
		{OperatorID: "op_evil", Value: "0xroot2"},
	}, 2)
	if !quorum.OK || quorum.Consensus != "0xroot1" || len(quorum.DissentingOperators) != 1 {
		t.Fatalf("unexpected quorum result: %+v", quorum)
	}

	// V2-M03: 2 honest + 3 equivocating = 5 unique operators -> must fail quorum
	equivFail := VerifyQuorumConsensus([]QuorumObservation[string]{
		{OperatorID: "op_1", Value: "good"},
		{OperatorID: "op_2", Value: "good"},
		{OperatorID: "op_e1", Value: "a"},
		{OperatorID: "op_e1", Value: "b"},
		{OperatorID: "op_e2", Value: "a"},
		{OperatorID: "op_e2", Value: "b"},
		{OperatorID: "op_e3", Value: "a"},
		{OperatorID: "op_e3", Value: "b"},
	}, 2)
	if equivFail.OK || equivFail.UniqueOperators != 5 {
		t.Fatalf("expected quorum failure with 3/5 equivocating, got %+v", equivFail)
	}

	// Untrimmed operatorId rejected
	if untrimmed := VerifyQuorumConsensus([]QuorumObservation[string]{
		{OperatorID: " op_1 ", Value: "good"},
		{OperatorID: "op_2", Value: "good"},
	}, 2); untrimmed.OK {
		t.Fatal("expected untrimmed operatorId to be rejected")
	}

	// PoW bits header defaults to 16 and clamps 1..=24
	if ParsePowBitsHeader("") != 16 || ParsePowBitsHeader("0") != 1 || ParsePowBitsHeader("99") != 24 {
		t.Fatal("unexpected ParsePowBitsHeader clamping")
	}

	tamper := VerifyQuoteTamperFree(QuoteTamperCheckInput{
		Recipient:       "0xAbCd000000000000000000000000000000000001",
		AffiliateFeeBps: 75,
		AmountOut:       "1000",
		MinAmountOut:    "980",
		ExpiresAtUnix:   2000000000,
		NowUnix:         1700000000,
	}, "0xabcd000000000000000000000000000000000001", 200)
	if !tamper.OK {
		t.Fatalf("expected tamper check OK, got %v", tamper.Reasons)
	}
}

func strconvFormat(v int64) string {
	return strconv.FormatInt(v, 10)
}
