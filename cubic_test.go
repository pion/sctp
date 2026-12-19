// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"sync/atomic"
	"testing"
	"time"
)

// newCubicTestAssoc returns an Association with just enough state for the
// CUBIC unit tests: cwnd and MTU. CWND()/MTU() read atomics that tolerate
// zero-value initialization.
func newCubicTestAssoc(cwnd, mtu uint32) *Association {
	a := &Association{}
	atomic.StoreUint32(&a.mtu, mtu)
	a.setCWND(cwnd)

	return a
}

// TestCubicOnLossFastConvergence verifies the W_max/W_last_max update rules
// from RFC 9438 sec 4.7 (fast convergence), matching Linux tcp_cubic's
// cubictcp_recalc_ssthresh.
func TestCubicOnLossFastConvergence(t *testing.T) { //nolint:cyclop
	t0 := time.Now()

	// First loss: W_last_max = W_max = cwnd.
	a := newCubicTestAssoc(10000, 1200)
	a.cubicOnLoss(t0)
	if a.cubicWLastMax != 10000 {
		t.Fatalf("first loss: W_last_max = %d, want 10000", a.cubicWLastMax)
	}
	if a.cubicWMax != 10000 {
		t.Fatalf("first loss: W_max = %d, want 10000", a.cubicWMax)
	}

	// Window grew past the plateau, then lost again: no fast convergence.
	a.setCWND(20000)
	a.cubicOnLoss(t0)
	if a.cubicWLastMax != 20000 {
		t.Fatalf("grown-past-plateau loss: W_last_max = %d, want 20000", a.cubicWLastMax)
	}

	// Loss below the previous plateau: fast convergence applies:
	// W_last_max = cwnd * (1 + beta) / 2 = cwnd * 1741/2048.
	a.setCWND(10000)
	a.cubicOnLoss(t0)
	want := uint32(10000 * 1741 / 2048)
	if a.cubicWLastMax != want {
		t.Fatalf("fast convergence: W_last_max = %d, want %d (= cwnd*0.850...)", a.cubicWLastMax, want)
	}
	if a.cubicWMax != want {
		t.Fatalf("fast convergence: W_max = %d, want W_last_max (%d)", a.cubicWMax, want)
	}
	if a.cubicEpoch != t0 {
		t.Fatal("fast convergence: epoch not restarted")
	}
}

// TestCubicOnLossConvergenceRatio checks the fast-convergence multiplier
// against the RFC 9438 sec 4.7 formula: (1 + beta)/2 with beta = 0.7,
// i.e. roughly 0.85 of the window at loss time (integer arithmetic).
func TestCubicOnLossConvergenceRatio(t *testing.T) {
	a := newCubicTestAssoc(10000, 1200)
	a.cubicOnLoss(time.Now()) // plateau at 10000
	a.setCWND(6000)
	a.cubicOnLoss(time.Now())
	want := uint32(6000 * 1741 / 2048) // cwnd * (1024+717) / (2*1024)
	if a.cubicWLastMax != want {
		t.Fatalf("W_last_max = %d, want %d (cwnd*(1+beta)/2, integer math)", a.cubicWLastMax, want)
	}
}

// TestCubicTargetCwndSeeding verifies the first call (no epoch yet) seeds
// the state and returns a Reno-style one-MTU step.
func TestCubicTargetCwndSeeding(t *testing.T) {
	a := newCubicTestAssoc(10000, 1200)
	got := a.cubicTargetCwnd(time.Now())
	if got != 11200 {
		t.Fatalf("seeding target = %d, want cwnd+MTU = 11200", got)
	}
	if a.cubicEpoch.IsZero() || a.cubicWMax != 10000 {
		t.Fatal("seeding did not initialize epoch/W_max")
	}
}

// TestCubicTargetCwndGrowth verifies that after a loss the window target
// grows over time, stays above the Reno floor near the origin, and is
// bounded by the per-call jump cap.
func TestCubicTargetCwndGrowth(t *testing.T) {
	t0 := time.Now()
	a := newCubicTestAssoc(100000, 1200)
	a.cubicOnLoss(t0) // W_max = 100000, epoch = t0
	a.setCWND(70000)  // post-decrease window

	early := a.cubicTargetCwnd(t0.Add(10 * time.Millisecond))
	if early < 70000+1200 {
		t.Fatalf("early target %d below Reno floor %d", early, 70000+1200)
	}
	if max := uint32(70000 + 70000/2); early > max {
		t.Fatalf("early target %d exceeds jump cap %d", early, max)
	}

	// The cubic window grows toward W_max and beyond as time passes.
	for _, dt := range []time.Duration{100 * time.Millisecond, 1 * time.Second, 5 * time.Second} {
		later := a.cubicTargetCwnd(t0.Add(dt))
		if later < early {
			t.Fatalf("target not growing: dt=%v got %d, early was %d", dt, later, early)
		}
	}
	// Past W_max (plateau), the target must exceed it.
	far := a.cubicTargetCwnd(t0.Add(60 * time.Second))
	if far <= 100000 {
		t.Fatalf("target %d did not exceed W_max %d after 60s", far, 100000)
	}
}

// TestCubicTargetCwndNeverShrinks verifies the monotonicity guard.
func TestCubicTargetCwndNeverShrinks(t *testing.T) {
	t0 := time.Now()
	a := newCubicTestAssoc(50000, 1200)
	a.cubicOnLoss(t0)
	a.setCWND(35000)
	// Ask for a target computed "before" the epoch: the shrink guard must
	// keep it at >= current cwnd.
	got := a.cubicTargetCwnd(t0.Add(-time.Hour))
	if got < 35000 {
		t.Fatalf("target %d below current cwnd 35000", got)
	}
}

// TestCubicDisabledByDefault documents that CUBIC state is inert unless
// Config.EnableCubic is set (verified end-to-end in TestCreateAssociationConfig).
func TestCubicDisabledByDefault(t *testing.T) {
	a := &Association{}
	if a.enableCubic {
		t.Fatal("enableCubic must default to false")
	}
}
