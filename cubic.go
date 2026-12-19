// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"math"
	"time"
)

// cubicOnLoss records a loss event (fast-recovery entry or T3-RTX expiry)
// in the CUBIC state machine, before the window reduction. Fast convergence
// per RFC 9438 sec 4.7 and Linux tcp_cubic (cubictcp_recalc_ssthresh):
// if the loss happened before re-reaching the previous plateau
// (cwnd < W_last_max), the saturation point is shrinking, so aim lower:
//
//	W_last_max = cwnd * (1 + beta_cubic) / 2
//
// The new epoch origin W_max is then W_last_max (bictcp_update:
// bic_origin_point = last_max_cwnd). The caller holds the lock.
func (a *Association) cubicOnLoss(now time.Time) {
	if a.cubicWLastMax > 0 && a.CWND() < a.cubicWLastMax {
		// Fast convergence: saturation point shrinking.
		a.cubicWLastMax = a.CWND() * (1024 + 717) / (2 * 1024)
	} else {
		a.cubicWLastMax = a.CWND()
	}
	a.cubicWMax = a.cubicWLastMax
	a.cubicEpoch = now
}

// cubicTargetCwnd computes the next congestion window per RFC 9438 sec 4.1.
// The congestion-avoidance hook fires roughly once per RTT, so this is the
// delay-time (per-RTT) approximation:
//
//	W_cubic(t) = C * (t - K)^3 + W_max   (in packets)
//	K = cbrt(W_max * (1 - beta_cubic) / C)
//
// with C = 0.4 and beta_cubic = 717/1024. The target is floored by the
// TCP-friendly (Reno) estimate, never shrinks inside congestion avoidance,
// and is capped per call (standing in for tcp_cubic's per-ack smoothing).
// The caller holds the lock.
func (a *Association) cubicTargetCwnd(now time.Time) uint32 {
	const (
		cubicC    = 0.4
		betaCubic = 717.0 / 1024.0
	)

	mtu := a.MTU()
	if a.cubicEpoch.IsZero() {
		// No loss event yet: seed the epoch at the current window.
		a.cubicEpoch = now
		a.cubicWMax = a.CWND()
		a.cubicWLastMax = a.CWND()

		return a.CWND() + mtu
	}

	wMaxPackets := float64(a.cubicWMax / mtu)
	// K = cbrt(W_max * (1 - beta) / C).
	k := math.Cbrt(wMaxPackets * (1 - betaCubic) / cubicC)
	t := now.Sub(a.cubicEpoch).Seconds()
	delta := t - k
	targetPackets := cubicC*delta*delta*delta + wMaxPackets
	target := uint32(targetPackets * float64(mtu))

	// TCP-friendly region: never grow slower than the Reno estimate.
	if reno := a.CWND() + mtu; target < reno {
		target = reno
	}
	// Never shrink inside congestion avoidance.
	if target < a.CWND() {
		target = a.CWND()
	}
	// Cap the per-call jump (per-ack smoothing is not modeled here).
	if maxJump := a.CWND() + a.CWND()/2; target > maxJump {
		target = maxJump
	}

	return target
}
