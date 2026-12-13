package kawauso

import (
	"context"
	"fmt"
	"time"
)

const (
	// DefaultWaitPollInterval is the default 3-second polling interval for WaitForPayment.
	DefaultWaitPollInterval = 3 * time.Second
	// DefaultWaitTimeout is the default 30-minute timeout for WaitForPayment.
	DefaultWaitTimeout = 30 * time.Minute
)

// WaitForPaymentOptions configures Client.WaitForPayment.
type WaitForPaymentOptions struct {
	PollInterval time.Duration
	Timeout      time.Duration
	OnUpdate     func(*SwapStatusResponse)
}

// WaitForPayment polls GET /v1/status/{id} until completed, failed, expired, refunded, or pool_rejected, invoking OnUpdate on each poll.
func (c *Client) WaitForPayment(
	ctx context.Context,
	txOrRequestID string,
	opts ...WaitForPaymentOptions,
) (*SwapStatusResponse, error) {
	var cfg WaitForPaymentOptions
	if len(opts) > 0 {
		cfg = opts[0]
	}
	interval := cfg.PollInterval
	if interval <= 0 {
		interval = DefaultWaitPollInterval
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultWaitTimeout
	}
	pollCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	for {
		st, err := c.GetStatus(pollCtx, txOrRequestID)
		if err != nil {
			return nil, err
		}
		if cfg.OnUpdate != nil {
			cfg.OnUpdate(st)
		}
		if isTerminalSwapStatus(st.Status) {
			return st, nil
		}
		timer := time.NewTimer(interval)
		select {
		case <-pollCtx.Done():
			timer.Stop()
			return nil, fmt.Errorf("timed out waiting for payment %s: %w", txOrRequestID, pollCtx.Err())
		case <-timer.C:
		}
	}
}
