package mobileauth

import (
	"context"
	"math/rand"
	"time"
)

// PacingRangesMS is the reference's per-screen human pause, in milliseconds.
var PacingRangesMS = map[string][2]int{
	"enter_number":   {1800, 5200},
	"confirm_number": {1200, 3600},
	"retry_code":     {2800, 7500},
	"switch_method":  {2000, 5000},
}

// humanPause sleeps a random amount inside the named range. Unknown names do
// not sleep, matching the reference.
func (c *Client) humanPause(ctx context.Context, kind string) error {
	rangeMS, ok := PacingRangesMS[kind]
	if !ok || !c.pacing {
		return nil
	}
	span := rangeMS[1] - rangeMS[0] + 1
	ms := rangeMS[0] + rand.Intn(span)
	c.log("pacing %s %dms", kind, ms)
	timer := time.NewTimer(time.Duration(ms) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *Client) funnelEnabled() bool { return c.funnel }
