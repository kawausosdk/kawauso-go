package kawauso

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// CreatePaymentRequest is the high-level input for Client.CreatePayment.
type CreatePaymentRequest struct {
	PayCoin     string
	ReceiveCoin string
	// AmountIn is the payment amount in source-asset units (e.g. "0.05" for ETH, "0.001" for BTC).
	AmountIn string
	// Deprecated: AmountUSD is only permitted when PayCoin is a USD stablecoin (USDC, USDT, DAI, PYUSD, USDE).
	AmountUSD          float64
	ToAddress          string
	Mode               string
	PayChain           string
	ReceiveChain       string
	RefundAddress      string
	StealthMetaAddress string
	SlippageBps             *uint16
	PrivacyPool             string
	MaxFeeBps               int
	AllowCustodialExchanges bool
	AcknowledgeDeepPool     bool
}

// CreatePaymentRaw holds the raw quote and swap build API responses.
type CreatePaymentRaw struct {
	Quote *UnifiedQuoteResponse
	Swap  *BuildSwapResponse
}

// CreatePaymentResult is the streamlined result returned by Client.CreatePayment.
type CreatePaymentResult struct {
	SwapID           string
	DepositAddress   string
	PayCoin          string
	ExpectedAmountIn string
	MinAmountOut     string
	ExpiresAtUnix    uint64
	Raw              CreatePaymentRaw
}

var defaultCoinChains = map[string]string{
	"BTC":  "bitcoin",
	"XMR":  "monero",
	"ZEC":  "zcash",
	"ETH":  "ethereum",
	"SOL":  "solana",
	"USDC": "ethereum",
	"USDT": "ethereum",
	"LTC":  "litecoin",
	"BCH":  "bitcoincash",
	"DOGE": "dogecoin",
	"BNB":  "bsc",
	"POL":  "polygon",
	"MATIC": "polygon",
	"AVAX": "avalanche",
	"TRX":  "tron",
	"ARB":  "arbitrum",
	"OP":   "optimism",
}

func resolveCoinSpec(coin, chainOverride string) (string, string, error) {
	raw := strings.TrimSpace(coin)
	if raw == "" {
		return "", "", errors.New("coin ticker must not be empty")
	}
	chain := strings.ToLower(strings.TrimSpace(chainOverride))
	var asset string
	if idx := strings.IndexByte(raw, ':'); idx != -1 {
		parsedChain := strings.ToLower(strings.TrimSpace(raw[:idx]))
		asset = strings.ToUpper(strings.TrimSpace(raw[idx+1:]))
		if parsedChain == "" || asset == "" {
			return "", "", fmt.Errorf("invalid coin specifier: %q", coin)
		}
		if chain == "" {
			chain = parsedChain
		}
	} else {
		asset = strings.ToUpper(raw)
		if chain == "" {
			if mapped, ok := defaultCoinChains[asset]; ok {
				chain = mapped
			} else {
				chain = strings.ToLower(asset)
			}
		}
	}
	return chain, asset, nil
}

func inferSettlementRail(receiveAsset string) string {
	switch strings.ToUpper(strings.TrimSpace(receiveAsset)) {
	case "XMR":
		return "native_xmr"
	case "USDC":
		return "private_usdc"
	default:
		return "universal_private"
	}
}

func isUSDStablecoin(asset string) bool {
	switch strings.ToUpper(strings.TrimSpace(asset)) {
	case "USDC", "USDT", "DAI", "PYUSD", "USDE":
		return true
	default:
		return false
	}
}

func resolvePaymentAmountIn(req CreatePaymentRequest, srcAsset string) (string, error) {
	trimmedIn := strings.TrimSpace(req.AmountIn)
	hasAmountIn := trimmedIn != ""
	hasAmountUSD := req.AmountUSD != 0
	if hasAmountIn && hasAmountUSD {
		return "", errors.New("provide either AmountIn or deprecated AmountUSD, not both")
	}
	if hasAmountIn {
		if !isPositiveDecimal(trimmedIn) {
			return "", errors.New("amountIn must be a positive finite decimal in source-asset units")
		}
		return trimmedIn, nil
	}
	if hasAmountUSD {
		if !isUSDStablecoin(srcAsset) {
			return "", fmt.Errorf("amountUSD is only allowed for USD stablecoins (USDC, USDT, DAI, PYUSD, USDE); pass AmountIn in source-asset units for %s", srcAsset)
		}
		if math.IsNaN(req.AmountUSD) || math.IsInf(req.AmountUSD, 0) || req.AmountUSD <= 0 {
			return "", errors.New("amountUSD must be a positive finite number")
		}
		return strconv.FormatFloat(req.AmountUSD, 'f', -1, 64), nil
	}
	return "", errors.New("amountIn must be provided in source-asset units")
}

func isPositiveDecimal(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if !((c >= '0' && c <= '9') || c == '.') {
			return false
		}
	}
	val, err := strconv.ParseFloat(trimmed, 64)
	return err == nil && !math.IsNaN(val) && !math.IsInf(val, 0) && val > 0
}

// CreatePayment verifies node integrity (cached), quotes the best route, checks fee caps, and builds the swap.
func (c *Client) CreatePayment(ctx context.Context, req CreatePaymentRequest) (*CreatePaymentResult, error) {
	srcChain, srcAsset, err := resolveCoinSpec(req.PayCoin, req.PayChain)
	if err != nil {
		return nil, err
	}
	dstChain, dstAsset, err := resolveCoinSpec(req.ReceiveCoin, req.ReceiveChain)
	if err != nil {
		return nil, err
	}
	toAddr := strings.TrimSpace(req.ToAddress)
	if toAddr == "" {
		toAddr = c.defaultPayoutAddresses[dstAsset]
	}
	if toAddr == "" {
		return nil, errors.New("toAddress must not be empty")
	}
	amountIn, err := resolvePaymentAmountIn(req, srcAsset)
	if err != nil {
		return nil, err
	}
	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		mode = "stream"
	}
	if mode != "stream" && mode != "deep_pool" {
		return nil, fmt.Errorf("unsupported mode: %q", mode)
	}
	maxFeeBps := req.MaxFeeBps
	if maxFeeBps <= 0 {
		maxFeeBps = 500
	}

	quote, err := c.GetQuotes(ctx, QuoteRequest{
		SourceChain:      srcChain,
		SourceAsset:      srcAsset,
		DestinationChain: dstChain,
		DestinationAsset: dstAsset,
		AmountIn:         amountIn,
		SettlementRail:   inferSettlementRail(dstAsset),
		Mode:             mode,
		SlippageBps:             req.SlippageBps,
		PrivacyPool:             req.PrivacyPool,
		AllowCustodialExchanges: req.AllowCustodialExchanges,
	})
	if err != nil {
		return nil, err
	}

	if mode == "deep_pool" && !req.AcknowledgeDeepPool && quote.DeepPoolDisclosure != nil && quote.DeepPoolDisclosure.RequiresAcknowledgment {
		return nil, &DeepPoolAcknowledgmentRequiredError{
			RequestID:  quote.RequestID,
			Disclosure: *quote.DeepPoolDisclosure,
		}
	}

	var best *QuoteCandidate
	if quote.Best != nil {
		best = quote.Best
	} else if len(quote.Candidates) > 0 {
		best = &quote.Candidates[0]
	}
	if best == nil {
		return nil, errors.New("no eligible swap routes returned")
	}

	totalFee := int(best.AffiliateFeeBps)
	if best.PoolProtocolFeeBps != nil {
		totalFee += int(*best.PoolProtocolFeeBps)
	}
	if totalFee > maxFeeBps {
		return nil, fmt.Errorf("quote total fee (%d bps) exceeds maxFeeBps (%d)", totalFee, maxFeeBps)
	}
	if !isPositiveDecimal(best.MinAmountOut) {
		return nil, errors.New("quote min_amount_out must be positive")
	}

	buildReq := BuildSwapRequest{
		RequestID:           quote.RequestID,
		RouteID:             best.RouteID,
		DestinationAddress:  toAddr,
		Mode:                mode,
		PrivacyPool:         req.PrivacyPool,
		AcknowledgeDeepPool: req.AcknowledgeDeepPool,
	}
	if strings.TrimSpace(req.RefundAddress) != "" {
		ref := strings.TrimSpace(req.RefundAddress)
		buildReq.RefundAddress = &ref
	}
	if strings.TrimSpace(req.StealthMetaAddress) != "" {
		stealth := strings.TrimSpace(req.StealthMetaAddress)
		buildReq.StealthMetaAddress = &stealth
	}

	swap, err := c.BuildSwap(ctx, buildReq)
	if err != nil {
		return nil, err
	}

	return &CreatePaymentResult{
		SwapID:           swap.SwapID,
		DepositAddress:   swap.DepositAddress,
		PayCoin:          srcAsset,
		ExpectedAmountIn: swap.ExpectedAmountIn,
		MinAmountOut:     swap.MinAmountOut,
		ExpiresAtUnix:    swap.ExpiresAtUnix,
		Raw: CreatePaymentRaw{
			Quote: quote,
			Swap:  swap,
		},
	}, nil
}
