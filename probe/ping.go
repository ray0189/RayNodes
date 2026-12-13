package probe

import (
	"context"
	"fmt"
	"math"
	"time"
)

func runPing(ctx context.Context, s Spec, g Guard) Result {
	ip, err := resolveGuarded(ctx, s.Target, g)
	if err != nil {
		return Result{Detail: short(err)}
	}
	rtts, err := ping(ctx, ip, s.Count, 200*time.Millisecond)
	if err != nil {
		return Result{Detail: err.Error()}
	}
	got := 0
	var sum, jit float64
	var prev float64 = -1
	var jn int
	for _, r := range rtts {
		if r < 0 {
			continue
		}
		got++
		sum += r
		if prev >= 0 {
			jit += math.Abs(r - prev)
			jn++
		}
		prev = r
	}
	loss := float64(s.Count-got) / float64(s.Count) * 100
	res := Result{LossPct: &loss}
	if got == 0 {
		res.Detail = fmt.Sprintf("no reply from %s (100%% loss)", ip)
		return res
	}
	avg := sum / float64(got)
	j := 0.0
	if jn > 0 {
		j = jit / float64(jn)
	}
	res.Ms, res.JitterMs = int64(math.Round(avg)), &j
	res.Up = loss <= s.MaxLossPct
	res.Detail = fmt.Sprintf("%s: %.0f%% loss, avg %.1f ms, jitter %.1f ms", ip, loss, avg, j)
	return res
}
