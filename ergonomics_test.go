package kawauso

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func mockGoMLDSASign(digest []byte) []byte {
	sum := sha512.Sum512(append([]byte("go-erg-ml:"), digest...))
	sig := make([]byte, 3309)
	copy(sig, sum[:])
	return sig
}

func mockGoMLDSAVerify(pk, msg, sig []byte) bool {
	if len(pk) != 1952 || len(sig) != 3309 {
		return false
	}
	return bytes.Equal(sig, mockGoMLDSASign(msg))
}

func TestFromEnvAutoVerifyPayoutDefaultsAndFailClosed(t *testing.T) {
	approved := strings.Repeat("ab", 32)
	approvedBytes, _ := hex.DecodeString(approved)
	edPub, edPriv, err := ed25519.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x55}, 64)))
	if err != nil {
		t.Fatalf("ed25519 keygen: %v", err)
	}
	mlPub := bytes.Repeat([]byte{0x22}, 1952)

	var attestCount atomic.Int32
	var lastBuildDest atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		switch r.URL.Path {
		case "/v1/node/attestation":
			attestCount.Add(1)
			nonceHex := r.URL.Query().Get("nonce")
			nonceBytes, _ := hex.DecodeString(nonceHex)
			digest, _ := AttestationSigningDigestForRealm(
				KawausoNetworkRealm, nonceBytes, "0.1.0", approvedBytes, true, true, true, nil,
			)
			edSig := ed25519.Sign(edPriv, digest[:])
			mlSig := mockGoMLDSASign(digest[:])
			hybrid := append(edSig, mlSig...)
			_ = json.NewEncoder(w).Encode(NodeAttestationResponse{
				NetworkRealm:    KawausoNetworkRealm,
				ReleaseVersion:  "0.1.0",
				BinarySHA256:    approved,
				LandlockActive:  true,
				SeccompActive:   true,
				RAMOnly:         true,
				Nonce:           nonceHex,
				PubkeyEd25519:   hex.EncodeToString(edPub),
				PubkeyMLDSA65:   hex.EncodeToString(mlPub),
				SignatureHybrid: hex.EncodeToString(hybrid),
			})
		case "/v1/quotes":
			_ = json.NewEncoder(w).Encode(UnifiedQuoteResponse{
				RequestID: "req_go_env_1",
				PairClass: "xmr",
				Best: &QuoteCandidate{
					Provider:                 "trocador",
					RouteID:                  "rt_go_1",
					PairClass:                "xmr",
					AmountOut:                "0.5",
					MinAmountOut:             "0.49",
					EstimatedDurationSecs:    120,
					AffiliateFeeBps:          100,
					PositiveSlippageSplitBps: 5000,
					RequiresTor:              true,
				},
				ExpiresAtUnix: 1900000300,
			})
		case "/v1/swap/build":
			var req BuildSwapRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			lastBuildDest.Store(req.DestinationAddress)
			_ = json.NewEncoder(w).Encode(BuildSwapResponse{
				SwapID:           "swp_go_env_1",
				DepositAddress:   "bc1qgoenvdeposit",
				DepositChain:     "bitcoin",
				DepositAsset:     "BTC",
				ExpectedAmountIn: "0.001",
				MinAmountOut:     "0.49",
				ExpiresAtUnix:    1900000900,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	t.Setenv("KAWAUSO_API_URL", srv.URL)
	t.Setenv("KAWAUSO_APPROVED_BINARY_HASHES", " "+approved+" , "+strings.Repeat("cd", 32)+" ")
	t.Setenv("KAWAUSO_PAYOUT_XMR", "8GoEnvXmrSubaddress")
	t.Setenv("KAWAUSO_PAYOUT_ZEC", "u1GoEnvZec")
	t.Setenv("KAWAUSO_PAYOUT_USDC", "0x55649E01B5Df198D18D95b5cc5051630cfD45564")
	t.Setenv("TOR_SOCKS5_PROXY", "")
	t.Setenv("KAWAUSO_TOR_PROXY", "")

	client, err := FromEnv(ClientOptions{MLDSA65Verifier: mockGoMLDSAVerify})
	if err != nil {
		t.Fatalf("FromEnv failed: %v", err)
	}
	if got := client.DefaultPayoutAddress("XMR"); got != "8GoEnvXmrSubaddress" {
		t.Fatalf("unexpected XMR default payout: %q", got)
	}
	if got := client.DefaultPayoutAddress("zcash:ZEC"); got != "u1GoEnvZec" {
		t.Fatalf("unexpected ZEC default payout: %q", got)
	}

	// Empty ToAddress resolves KAWAUSO_PAYOUT_XMR and runs fail-closed attestation
	pay, err := client.CreatePayment(context.Background(), CreatePaymentRequest{
		PayCoin:     "BTC",
		ReceiveCoin: "XMR",
		AmountIn:    "0.001",
	})
	if err != nil {
		t.Fatalf("CreatePayment with env payout failed: %v", err)
	}
	if pay.SwapID != "swp_go_env_1" {
		t.Fatalf("unexpected SwapID: %s", pay.SwapID)
	}
	if attestCount.Load() != 1 {
		t.Fatalf("expected 1 attestation call, got %d", attestCount.Load())
	}
	if dest, _ := lastBuildDest.Load().(string); dest != "8GoEnvXmrSubaddress" {
		t.Fatalf("expected env payout destination, got %q", dest)
	}

	// Default URL when KAWAUSO_API_URL unset
	defClient, err := FromEnvWithLookup(func(string) string { return "" })
	if err != nil {
		t.Fatalf("default FromEnv failed: %v", err)
	}
	if defClient.baseURL != DefaultAPIURL {
		t.Fatalf("expected %s, got %s", DefaultAPIURL, defClient.baseURL)
	}

	// Fail closed on invalid URL, invalid Tor proxy, and malformed binary hash
	if _, err := FromEnvWithLookup(func(k string) string {
		if k == "KAWAUSO_API_URL" {
			return "http://insecure.example"
		}
		return ""
	}); err == nil {
		t.Fatal("expected invalid KAWAUSO_API_URL to fail closed")
	}
	if _, err := FromEnvWithLookup(func(k string) string {
		if k == "TOR_SOCKS5_PROXY" {
			return "socks5://127.0.0.1:9050"
		}
		return ""
	}); err == nil {
		t.Fatal("expected non-socks5h TOR_SOCKS5_PROXY to fail closed")
	}
	if _, err := FromEnvWithLookup(func(k string) string {
		if k == "KAWAUSO_APPROVED_BINARY_HASHES" {
			return "bad-hash"
		}
		return ""
	}); err == nil {
		t.Fatal("expected malformed KAWAUSO_APPROVED_BINARY_HASHES to fail closed")
	}
	// Fallback KAWAUSO_TOR_PROXY with valid socks5h:// succeeds
	torClient, err := FromEnvWithLookup(func(k string) string {
		if k == "KAWAUSO_TOR_PROXY" {
			return "socks5h://127.0.0.1:9050"
		}
		return ""
	})
	if err != nil || torClient.torSocks5Proxy != "socks5h://127.0.0.1:9050" {
		t.Fatalf("expected KAWAUSO_TOR_PROXY fallback to succeed, got err=%v", err)
	}
}

func TestVerifyWebhookRequestAndNewWebhookHandler(t *testing.T) {
	secret := "whsec_go_ergonomics"
	now := int64(1_750_000_000)
	sample := PaymentWebhookEvent{
		EventID:        "evt_go_1",
		EventType:      "payment_spendable",
		SwapID:         "swp_go_1",
		SettlementRail: "native_xmr",
		Asset:          "XMR",
		Amount:         "2.25",
		Confirmations:  10,
		TxHash:         "0x1234",
		OccurredAtUnix: uint64(now),
	}
	raw, _ := json.Marshal(sample)
	sigHex, err := SignWebhook(now, raw, secret)
	if err != nil {
		t.Fatalf("SignWebhook: %v", err)
	}
	sigHeader := FormatSignatureHeader(now, sigHex)

	// Non-canonical mixed-case headers map works case-insensitively
	hdrs := http.Header{
		"x-privacypay-timestamp": []string{"1750000000"},
		"X-PRIVACYPAY-SIGNATURE": []string{sigHeader},
	}
	parsed, err := VerifyWebhookRequestAt(raw, hdrs, secret, 300, now+10)
	if err != nil {
		t.Fatalf("VerifyWebhookRequestAt failed: %v", err)
	}
	if *parsed != sample {
		t.Fatalf("event mismatch: %+v != %+v", *parsed, sample)
	}

	// Oversize (> 2 MiB) rejected before HMAC / JSON parse
	oversized := bytes.Repeat([]byte("a"), MaxWebhookBodyBytes+1)
	if _, err := VerifyWebhookRequestAt(oversized, hdrs, secret, 300, now); !errors.Is(err, ErrWebhookPayloadTooLarge) {
		t.Fatalf("expected ErrWebhookPayloadTooLarge, got %v", err)
	}

	// Tampered signature rejected
	badHdrs := http.Header{
		"X-PrivacyPay-Timestamp": []string{"1750000000"},
		"X-PrivacyPay-Signature": []string{FormatSignatureHeader(now, strings.Repeat("00", 32))},
	}
	if _, err := VerifyWebhookRequestAt(raw, badHdrs, secret, 300, now); !errors.Is(err, ErrWebhookUnauthorized) {
		t.Fatalf("expected ErrWebhookUnauthorized, got %v", err)
	}

	// Replay outside 300s rejected
	if _, err := VerifyWebhookRequestAt(raw, hdrs, secret, 300, now+301); !errors.Is(err, ErrWebhookUnauthorized) {
		t.Fatalf("expected ErrWebhookUnauthorized for replay, got %v", err)
	}

	// NewWebhookHandler HTTP middleware tests (200, 401, 400, 413)
	var mu sync.Mutex
	var gotEvents []PaymentWebhookEvent
	handler := newWebhookHandlerWithClock(secret, func(evt PaymentWebhookEvent) error {
		mu.Lock()
		gotEvents = append(gotEvents, evt)
		mu.Unlock()
		return nil
	}, func() int64 { return now })

	// 200 OK
	reqOK := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(raw))
	reqOK.Header.Set("X-PrivacyPay-Timestamp", "1750000000")
	reqOK.Header.Set("X-PrivacyPay-Signature", sigHeader)
	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", recOK.Code, recOK.Body.String())
	}
	if len(gotEvents) != 1 || gotEvents[0].EventID != "evt_go_1" {
		t.Fatalf("unexpected dispatched events: %+v", gotEvents)
	}

	// 401 Unauthorized
	reqBadSig := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(raw))
	reqBadSig.Header.Set("X-PrivacyPay-Timestamp", "1750000000")
	reqBadSig.Header.Set("X-PrivacyPay-Signature", FormatSignatureHeader(now, strings.Repeat("ff", 32)))
	recBadSig := httptest.NewRecorder()
	handler.ServeHTTP(recBadSig, reqBadSig)
	if recBadSig.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", recBadSig.Code)
	}

	// 400 Bad Request on malformed JSON with valid HMAC
	badJSON := []byte("{broken")
	badJSONSig, _ := SignWebhook(now, badJSON, secret)
	reqBadJSON := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(badJSON))
	reqBadJSON.Header.Set("X-PrivacyPay-Timestamp", "1750000000")
	reqBadJSON.Header.Set("X-PrivacyPay-Signature", FormatSignatureHeader(now, badJSONSig))
	recBadJSON := httptest.NewRecorder()
	handler.ServeHTTP(recBadJSON, reqBadJSON)
	if recBadJSON.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", recBadJSON.Code)
	}

	// 413 Payload Too Large (> 2 MiB via MaxBytesReader)
	reqHuge := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(oversized))
	reqHuge.Header.Set("X-PrivacyPay-Timestamp", "1750000000")
	reqHuge.Header.Set("X-PrivacyPay-Signature", sigHeader)
	recHuge := httptest.NewRecorder()
	handler.ServeHTTP(recHuge, reqHuge)
	if recHuge.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", recHuge.Code)
	}

	// Verify exported NewWebhookHandler constructor compiles & rejects bad sig with 401
	pubHandler := NewWebhookHandler(secret, func(PaymentWebhookEvent) error { return nil })
	recPub := httptest.NewRecorder()
	pubHandler.ServeHTTP(recPub, httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(raw)))
	if recPub.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 from NewWebhookHandler without headers, got %d", recPub.Code)
	}
}

func TestWaitForPaymentOnUpdateAndTimeout(t *testing.T) {
	statuses := []string{"pending", "confirming", "completed"}
	var idx atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(idx.Add(1) - 1)
		if i >= len(statuses) {
			i = len(statuses) - 1
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(SwapStatusResponse{
			TxOrRequestID:         "swp_wait_1",
			Status:                statuses[i],
			SettlementRail:        "native_xmr",
			Mode:                  "stream",
			Confirmations:         uint32(i),
			RequiredConfirmations: 10,
			AmountIn:              "0.001",
			UpdatedAtUnix:         1900001000,
		})
	}))
	defer srv.Close()

	client := NewClient(ClientOptions{BaseURL: srv.URL})
	var seen []string
	finalSt, err := client.WaitForPayment(context.Background(), "swp_wait_1", WaitForPaymentOptions{
		PollInterval: 5 * time.Millisecond,
		Timeout:      2 * time.Second,
		OnUpdate: func(st *SwapStatusResponse) {
			seen = append(seen, st.Status)
		},
	})
	if err != nil {
		t.Fatalf("WaitForPayment failed: %v", err)
	}
	if finalSt.Status != "completed" {
		t.Fatalf("expected completed, got %s", finalSt.Status)
	}
	if strings.Join(seen, ",") != "pending,confirming,completed" {
		t.Fatalf("unexpected status callback sequence: %v", seen)
	}

	// Timeout test
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(SwapStatusResponse{
			TxOrRequestID: "swp_slow",
			Status:        "pending",
		})
	}))
	defer slowSrv.Close()
	slowClient := NewClient(ClientOptions{BaseURL: slowSrv.URL})
	if _, err := slowClient.WaitForPayment(context.Background(), "swp_slow", WaitForPaymentOptions{
		PollInterval: 10 * time.Millisecond,
		Timeout:      25 * time.Millisecond,
	}); err == nil {
		t.Fatal("expected WaitForPayment timeout error")
	}
}

func TestCreateCheckoutLinkAndRoundtrip(t *testing.T) {
	now := int64(1_750_000_000)
	xmr, err := CreateCheckoutLink(CreateCheckoutLinkRequest{
		BaseURL:       "https://pay.kawauso.cash/",
		Destination:   "8GoXmrSubaddress",
		Amount:        "1.25",
		ReceiveCoin:   "XMR",
		Mode:          "deep_pool",
		ExpiresInSecs: 900,
		NowUnix:       now,
	})
	if err != nil {
		t.Fatalf("CreateCheckoutLink XMR: %v", err)
	}
	if !strings.HasPrefix(xmr.URL, "https://pay.kawauso.cash/pay#") {
		t.Fatalf("unexpected URL: %s", xmr.URL)
	}
	if xmr.Fragment.SettlementRail != "native_xmr" || xmr.Fragment.Asset != "XMR" || xmr.Fragment.ExpiresAtUnix != uint64(now+900) {
		t.Fatalf("unexpected fragment: %+v", xmr.Fragment)
	}
	decoded, err := DecodeCheckoutFragment(xmr.URL)
	if err != nil || *decoded != xmr.Fragment {
		t.Fatalf("DecodeCheckoutFragment mismatch: err=%v decoded=%+v", err, decoded)
	}

	zec, err := CreateCheckoutLink(CreateCheckoutLinkRequest{
		Destination: "u1GoZec",
		Amount:      "10",
		ReceiveCoin: "zec",
		NowUnix:     now,
	})
	if err != nil {
		t.Fatalf("CreateCheckoutLink ZEC: %v", err)
	}
	if !strings.HasPrefix(zec.URL, "/pay#") || zec.Fragment.SettlementRail != "universal_private" || zec.Fragment.ExpiresAtUnix != uint64(now+1800) {
		t.Fatalf("unexpected ZEC checkout link: %+v", zec)
	}

	client, err := FromEnvWithLookup(func(k string) string {
		if k == "KAWAUSO_PAYOUT_USDC" {
			return "0x55649E01B5Df198D18D95b5cc5051630cfD45564"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("FromEnvWithLookup: %v", err)
	}
	usdc, err := client.CreateCheckoutLink(CreateCheckoutLinkRequest{
		Amount:               "99.50",
		ReceiveCoin:          "USDC",
		MerchantPubkeyHybrid: "pk_go",
		MerchantSigHybrid:    "sig_go",
		NowUnix:              now,
	})
	if err != nil {
		t.Fatalf("client.CreateCheckoutLink USDC: %v", err)
	}
	if usdc.Fragment.SettlementRail != "private_usdc" || usdc.Fragment.Destination != "0x55649E01B5Df198D18D95b5cc5051630cfD45564" {
		t.Fatalf("unexpected USDC checkout link: %+v", usdc)
	}

	themed, err := CreateCheckoutLink(CreateCheckoutLinkRequest{
		BaseURL:     "https://kawauso.app",
		Destination: "8GoThemedXmr",
		Amount:      "42.00",
		ReceiveCoin: "XMR",
		NowUnix:     now,
		Theme: &CheckoutTheme{
			Title:           "Acme VPN Pro",
			Brand:           "Acme Privacy",
			Accent:          "#38a5ff",
			BgMode:          "solid",
			BgColor:         "#0f172a",
			BgURL:           "https://cdn.acme.example/bg.webp",
			BorderColor:     "#2b5680",
			AvatarURL:       "https://cdn.acme.example/logo.png",
			SuccessTitle:    "License Activated",
			SuccessSubtitle: "Your key is ready.",
		},
	})
	if err != nil {
		t.Fatalf("CreateCheckoutLink with theme: %v", err)
	}
	decodedTheme, err := DecodeCheckoutFragment(themed.URL)
	if err != nil {
		t.Fatalf("DecodeCheckoutFragment themed: %v", err)
	}
	if *decodedTheme != themed.Fragment {
		t.Fatalf("themed fragment mismatch: %+v != %+v", *decodedTheme, themed.Fragment)
	}
	rawJSON, err := json.Marshal(decodedTheme)
	if err != nil {
		t.Fatalf("marshal decoded theme: %v", err)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(rawJSON, &rawMap); err != nil {
		t.Fatalf("unmarshal rawMap: %v", err)
	}
	expectedKeys := map[string]string{
		"t":           "Acme VPN Pro",
		"bn":          "Acme Privacy",
		"ac":          "#38a5ff",
		"bgMode":      "solid",
		"bgColor":     "#0f172a",
		"bg":          "https://cdn.acme.example/bg.webp",
		"borderColor": "#2b5680",
		"av":          "https://cdn.acme.example/logo.png",
		"okTitle":     "License Activated",
		"okSub":       "Your key is ready.",
	}
	for k, want := range expectedKeys {
		if got, _ := rawMap[k].(string); got != want {
			t.Fatalf("fragment key %q = %q, want %q", k, got, want)
		}
	}

	if _, err := CreateCheckoutLink(CreateCheckoutLinkRequest{
		Destination: "8GoThemedXmr",
		Amount:      "1",
		ReceiveCoin: "XMR",
		Theme:       &CheckoutTheme{BgMode: "invalid"},
	}); err == nil {
		t.Fatal("expected error for invalid theme bgMode")
	}
}

func TestDeepPoolDisclosureAckAndFreezeProofFields(t *testing.T) {
	disclosureSummary := "Deep Pool settles in 1-4 hours with full self-custodial ragequit protection."
	custodyClass := "permissionless"
	refundGuarantee := "pool_ragequit"

	var buildCalls atomic.Int32
	var mu sync.Mutex
	var lastQuoteBody map[string]any
	var lastBuildBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		switch r.URL.Path {
		case "/v1/quotes":
			var raw map[string]any
			_ = json.NewDecoder(r.Body).Decode(&raw)
			mu.Lock()
			lastQuoteBody = raw
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(UnifiedQuoteResponse{
				RequestID: "req_go_dp_1",
				PairClass: "same_chain_evm",
				Best: &QuoteCandidate{
					Provider:                 "0xbow_v2",
					RouteID:                  "rt_go_dp_1",
					PairClass:                "same_chain_evm",
					AmountOut:                "98.0",
					MinAmountOut:             "97.5",
					EstimatedDurationSecs:    7200,
					AffiliateFeeBps:          200,
					PositiveSlippageSplitBps: 5000,
					RequiresTor:              true,
					CustodyClass:             &custodyClass,
					RefundGuarantee:          &refundGuarantee,
				},
				DeepPoolDisclosure: &DeepPoolDisclosure{
					SettlementWindow:       "1-4 hours",
					RequiresAcknowledgment: true,
					FreezeProtection:       "Permissionless pool ragequit returns funds to origin.",
					Summary:                disclosureSummary,
				},
				ExpiresAtUnix: 1900000300,
			})
		case "/v1/swap/build":
			buildCalls.Add(1)
			var raw map[string]any
			_ = json.NewDecoder(r.Body).Decode(&raw)
			mu.Lock()
			lastBuildBody = raw
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(BuildSwapResponse{
				SwapID:           "swp_go_dp_1",
				DepositAddress:   "0xPoolDepositGo",
				DepositChain:     "ethereum",
				DepositAsset:     "USDC",
				ExpectedAmountIn: "100",
				MinAmountOut:     "97.5",
				ExpiresAtUnix:    1900000900,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewClient(ClientOptions{BaseURL: srv.URL})

	// Fail closed when Mode == "deep_pool" without AcknowledgeDeepPool: true
	_, err := client.CreatePayment(context.Background(), CreatePaymentRequest{
		PayCoin:     "USDC",
		ReceiveCoin: "USDC",
		AmountIn:    "100",
		ToAddress:   "0x55649E01B5Df198D18D95b5cc5051630cfD45564",
		Mode:        "deep_pool",
	})
	var ackErr *DeepPoolAcknowledgmentRequiredError
	if !errors.As(err, &ackErr) {
		t.Fatalf("expected DeepPoolAcknowledgmentRequiredError, got %v", err)
	}
	if ackErr.RequestID != "req_go_dp_1" || ackErr.Disclosure.SettlementWindow != "1-4 hours" || !strings.Contains(ackErr.Error(), disclosureSummary) {
		t.Fatalf("unexpected ack error details: %+v (%s)", ackErr, ackErr.Error())
	}
	if buildCalls.Load() != 0 {
		t.Fatalf("expected 0 /v1/swap/build calls before acknowledgment, got %d", buildCalls.Load())
	}
	mu.Lock()
	_, hasAllowCustodial := lastQuoteBody["allow_custodial_exchanges"]
	mu.Unlock()
	if hasAllowCustodial {
		t.Fatalf("expected allow_custodial_exchanges to be omitted by default")
	}

	// Succeeds when AcknowledgeDeepPool: true and forwards AllowCustodialExchanges
	pay, err := client.CreatePayment(context.Background(), CreatePaymentRequest{
		PayCoin:                 "USDC",
		ReceiveCoin:             "USDC",
		AmountIn:                "100",
		ToAddress:               "0x55649E01B5Df198D18D95b5cc5051630cfD45564",
		Mode:                    "deep_pool",
		AllowCustodialExchanges: true,
		AcknowledgeDeepPool:     true,
	})
	if err != nil {
		t.Fatalf("CreatePayment with acknowledgment failed: %v", err)
	}
	if buildCalls.Load() != 1 {
		t.Fatalf("expected 1 build call, got %d", buildCalls.Load())
	}
	mu.Lock()
	allowVal, _ := lastQuoteBody["allow_custodial_exchanges"].(bool)
	ackVal, _ := lastBuildBody["acknowledge_deep_pool"].(bool)
	mu.Unlock()
	if !allowVal {
		t.Fatalf("expected allow_custodial_exchanges=true in quote request")
	}
	if !ackVal {
		t.Fatalf("expected acknowledge_deep_pool=true in build request")
	}
	if pay.SwapID != "swp_go_dp_1" {
		t.Fatalf("unexpected SwapID: %s", pay.SwapID)
	}
	if pay.Raw.Quote.DeepPoolDisclosure == nil || pay.Raw.Quote.DeepPoolDisclosure.Summary != disclosureSummary {
		t.Fatalf("missing deep_pool_disclosure on quote: %+v", pay.Raw.Quote.DeepPoolDisclosure)
	}
	if pay.Raw.Quote.Best == nil || pay.Raw.Quote.Best.CustodyClass == nil || *pay.Raw.Quote.Best.CustodyClass != "permissionless" {
		t.Fatalf("unexpected custody_class: %+v", pay.Raw.Quote.Best)
	}
	if pay.Raw.Quote.Best.RefundGuarantee == nil || *pay.Raw.Quote.Best.RefundGuarantee != "pool_ragequit" {
		t.Fatalf("unexpected refund_guarantee: %+v", pay.Raw.Quote.Best)
	}
}

func TestWaitAndPollResolveImmediatelyOnRefundedAndPoolRejected(t *testing.T) {
	cases := []struct {
		status string
		action string
		note   string
	}{
		{"refunded", "protocol_auto_refund", "Returned automatically to refund address."},
		{"pool_rejected", "pool_ragequit", "Invoke permissionless ragequit to reclaim deposit to origin."},
	}

	for _, tc := range cases {
		t.Run(tc.status, func(t *testing.T) {
			var hits atomic.Int32
			action := tc.action
			note := tc.note
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(SwapStatusResponse{
					TxOrRequestID:         "swp_" + tc.status,
					Status:                tc.status,
					SettlementRail:        "private_usdc",
					Mode:                  "deep_pool",
					Confirmations:         1,
					RequiredConfirmations: 1,
					AmountIn:              "100",
					RecoveryAction:        &action,
					RecoveryNote:          &note,
					UpdatedAtUnix:         1900001000,
				})
			}))
			defer srv.Close()

			client := NewClient(ClientOptions{BaseURL: srv.URL})
			waited, err := client.WaitForPayment(context.Background(), "swp_"+tc.status, WaitForPaymentOptions{
				PollInterval: 5 * time.Millisecond,
				Timeout:      2 * time.Second,
			})
			if err != nil {
				t.Fatalf("WaitForPayment failed: %v", err)
			}
			if hits.Load() != 1 {
				t.Fatalf("expected 1 status poll, got %d", hits.Load())
			}
			if waited.Status != tc.status || waited.RecoveryAction == nil || *waited.RecoveryAction != tc.action || waited.RecoveryNote == nil || *waited.RecoveryNote != tc.note {
				t.Fatalf("unexpected status response: %+v", waited)
			}

			polled, err := client.PollUntilConfirmed(context.Background(), "swp_"+tc.status, 5*time.Millisecond, 2*time.Second)
			if err != nil {
				t.Fatalf("PollUntilConfirmed failed: %v", err)
			}
			if hits.Load() != 2 {
				t.Fatalf("expected 2 total polls, got %d", hits.Load())
			}
			if polled.Status != tc.status || polled.RecoveryAction == nil || *polled.RecoveryAction != tc.action {
				t.Fatalf("unexpected polled response: %+v", polled)
			}
		})
	}
}
