// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package sctp

import (
	"bytes"
	"context"
	cryptoRand "crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/transport/v5/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	errHandshakeFailed       = errors.New("handshake failed")
	errSINotMatch            = errors.New("SI should match")
	errReadData              = errors.New("failed to read data")
	errReceivedDataNot3Bytes = errors.New("received data must by 3 bytes")
	errPPIUnexpected         = errors.New("unexpected ppi")
	errReceivedDataMismatch  = errors.New("received data mismatch")
	errConnWrite             = errors.New("connection write failed")
)

func TestAssocStressDuplex(t *testing.T) {
	// Limit runtime in case of deadlocks
	lim := test.TimeOut(time.Second * 20)
	defer lim.Stop()

	// Check for leaking routines
	report := test.CheckRoutines(t)
	defer report()

	stressDuplex(t)
}

func stressDuplex(t *testing.T) {
	t.Helper()

	ca, cb, stop, err := pipe(t, pipeDump)
	assert.NoError(t, err)

	defer stop(t)

	// Need to Increase once SCTP is more reliable in case of slow reader
	opt := test.Options{
		MsgSize:  2048, // 65535,
		MsgCount: 10,   // 1000,
	}

	err = test.StressDuplex(ca, cb, opt)
	assert.NoError(t, err)
}

func pipe(t *testing.T, piper piperFunc) (*Stream, *Stream, func(*testing.T), error) {
	t.Helper()

	var err error

	var aa, ab *Association
	aa, ab, err = association(t, piper)
	if err != nil {
		return nil, nil, nil, err
	}

	var sa, sb *Stream
	sa, err = aa.OpenStream(0, 0)
	if err != nil {
		return nil, nil, nil, err
	}

	sb, err = ab.OpenStream(0, 0)
	if err != nil {
		return nil, nil, nil, err
	}

	stop := func(t *testing.T) {
		t.Helper()

		err = sa.Close()
		assert.NoError(t, err)

		err = sb.Close()
		assert.NoError(t, err)

		err = aa.Close()
		assert.NoError(t, err)

		err = ab.Close()
		assert.NoError(t, err)
	}

	return sa, sb, stop, nil
}

func association( //nolint:cyclop
	t *testing.T,
	piper piperFunc,
	opts ...AssociationOption,
) (*Association, *Association, error) {
	t.Helper()

	ca, cb := piper(t)

	loggerFactory := logging.NewDefaultLoggerFactory()
	clientOpts := make([]ClientOption, 0, len(opts)+2)
	serverOpts := make([]ServerOption, 0, len(opts)+2)

	clientOpts = append(clientOpts, WithNetConn(ca), WithLoggerFactory(loggerFactory))
	serverOpts = append(serverOpts, WithNetConn(cb), WithLoggerFactory(loggerFactory))

	for _, opt := range opts {
		clientOpts = append(clientOpts, opt)
		serverOpts = append(serverOpts, opt)
	}

	type result struct {
		side string
		a    *Association
		err  error
	}

	ch := make(chan result, 2)

	go func() {
		a, err := ClientWithOptions(clientOpts...)
		ch <- result{side: "client", a: a, err: err}
	}()

	go func() {
		a, err := ServerWithOptions(serverOpts...)
		ch <- result{side: "server", a: a, err: err}
	}()

	timeout := 5 * time.Second
	if dl, ok := t.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 && rem < timeout {
			timeout = rem
		}
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	var client, server *Association
	for client == nil || server == nil {
		select {
		case res := <-ch:
			if res.err != nil {
				_ = ca.Close()
				_ = cb.Close()

				return nil, nil, res.err
			}
			if res.side == "client" {
				client = res.a
			} else {
				server = res.a
			}
		case <-timer.C:
			_ = ca.Close()
			_ = cb.Close()

			return nil, nil, fmt.Errorf("timeout establishing association") //nolint:err113
		}
	}

	return client, server, nil
}

type piperFunc func(t *testing.T) (net.Conn, net.Conn)

func pipeDump(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()

	aConn := acceptDumbConn(t)

	addr, ok := aConn.LocalAddr().(*net.UDPAddr)
	assert.True(t, ok)

	bConn, err := net.DialUDP("udp4", nil, addr)
	assert.NoError(t, err)

	// Dumb handshake
	mgs := "Test"
	_, err = bConn.Write([]byte(mgs))
	assert.NoError(t, err)

	b := make([]byte, 4)
	_, err = aConn.Read(b)
	assert.NoError(t, err)
	assert.Equal(t, string(b), mgs)

	return aConn, bConn
}

type dumbConn struct {
	mu    sync.RWMutex
	rAddr net.Addr
	pConn net.PacketConn
}

func acceptDumbConn(t *testing.T) *dumbConn {
	t.Helper()

	pConn, err := net.ListenUDP("udp4", nil)
	assert.NoError(t, err)

	return &dumbConn{
		pConn: pConn,
	}
}

// Read.
func (c *dumbConn) Read(p []byte) (int, error) {
	i, rAddr, err := c.pConn.ReadFrom(p)
	if err != nil {
		return 0, err
	}

	c.mu.Lock()
	c.rAddr = rAddr
	c.mu.Unlock()

	return i, err
}

// Write writes len(p) bytes from p to the DTLS connection.
func (c *dumbConn) Write(p []byte) (n int, err error) {
	return c.pConn.WriteTo(p, c.RemoteAddr())
}

// Close closes the conn and releases any Read calls.
func (c *dumbConn) Close() error {
	return c.pConn.Close()
}

// LocalAddr is a stub.
func (c *dumbConn) LocalAddr() net.Addr {
	if c.pConn != nil {
		return c.pConn.LocalAddr()
	}

	return nil
}

// RemoteAddr is a stub.
func (c *dumbConn) RemoteAddr() net.Addr {
	c.mu.RLock()
	defer c.mu.RUnlock()

	return c.rAddr
}

// SetDeadline is a stub.
func (c *dumbConn) SetDeadline(time.Time) error {
	return nil
}

// SetReadDeadline is a stub.
func (c *dumbConn) SetReadDeadline(time.Time) error {
	return nil
}

// SetWriteDeadline is a stub.
func (c *dumbConn) SetWriteDeadline(time.Time) error {
	return nil
}

//nolint:cyclop
func createNewAssociationPair(br *test.Bridge, ackMode int, recvBufSize uint32) (*Association, *Association, error) {
	return createNewAssociationPairWithInterleaving(br, ackMode, recvBufSize, false, false)
}

//nolint:cyclop
func createNewAssociationPairWithInterleaving(br *test.Bridge, ackMode int, recvBufSize uint32, clientInterleaving bool, serverInterleaving bool) (*Association, *Association, error) {
	c0 := br.GetConn0()
	c1 := br.GetConn1()

	loggerFactory := logging.NewDefaultLoggerFactory()

	type result struct {
		side int // 0 => a0 (client), 1 => a1 (server)
		a    *Association
		err  error
	}

	ch := make(chan result, 2)

	go func() {
		opts := []ClientOption{WithName("a0"), WithNetConn(c0), WithLoggerFactory(loggerFactory), WithEnableInterleaving(clientInterleaving)}
		if recvBufSize != 0 {
			opts = append(opts, WithMaxReceiveBufferSize(recvBufSize))
		}

		a, err := ClientWithOptions(opts...)
		ch <- result{side: 0, a: a, err: err}
	}()

	go func() {
		opts := []ServerOption{WithName("a1"), WithNetConn(c1), WithLoggerFactory(loggerFactory), WithEnableInterleaving(serverInterleaving)}
		if recvBufSize != 0 {
			opts = append(opts, WithMaxReceiveBufferSize(recvBufSize))
		}

		a, err := ServerWithOptions(opts...)
		ch <- result{side: 1, a: a, err: err}
	}()

	var (
		a0, a1 *Association
		err0   error
		err1   error
	)

	for i := 0; i < 100 && (a0 == nil || a1 == nil); i++ {
		time.Sleep(10 * time.Millisecond)
		br.Tick()

		for {
			select {
			case r := <-ch:
				if r.side == 0 {
					a0, err0 = r.a, r.err
				} else {
					a1, err1 = r.a, r.err
				}

				if err0 != nil || err1 != nil {
					_ = c0.Close()
					_ = c1.Close()
					if err0 != nil {
						return nil, nil, err0
					}

					return nil, nil, err1
				}
			default:
				goto nextTick
			}
		}
	nextTick:
	}

	if a0 == nil || a1 == nil {
		_ = c0.Close()
		_ = c1.Close()

		return nil, nil, errHandshakeFailed
	}

	a0.ackMode = ackMode
	a1.ackMode = ackMode

	return a0, a1, nil
}

func closeAssociationPair(br *test.Bridge, a0, a1 *Association) {
	close0Ch := make(chan bool)
	close1Ch := make(chan bool)

	go func() {
		// nolint:errcheck,gosec
		a0.Close()
		close0Ch <- true
	}()
	go func() {
		// nolint:errcheck,gosec
		a1.Close()
		close1Ch <- true
	}()

	a0closed := false
	a1closed := false
loop1:
	for range 100 {
		time.Sleep(10 * time.Millisecond)
		br.Tick()

		select {
		case a0closed = <-close0Ch:
			if a1closed {
				break loop1
			}
		case a1closed = <-close1Ch:
			if a0closed {
				break loop1
			}
		default:
		}
	}
}

func flushBuffers(br *test.Bridge, a0, a1 *Association) {
	for {
		for {
			n := br.Tick()
			if n == 0 {
				break
			}
		}

		if a0.BufferedAmount() == 0 && a1.BufferedAmount() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func establishSessionPair(br *test.Bridge, a0, a1 *Association, si uint16) (*Stream, *Stream, error) {
	helloMsg := "Hello" // mimic datachannel.channelOpen
	s0, err := a0.OpenStream(si, PayloadTypeWebRTCBinary)
	if err != nil {
		return nil, nil, err
	}

	_, err = s0.WriteSCTP([]byte(helloMsg), PayloadTypeWebRTCDCEP)
	if err != nil {
		return nil, nil, err
	}

	flushBuffers(br, a0, a1)

	s1, err := a1.AcceptStream()
	if err != nil {
		return nil, nil, err
	}

	if s0.streamIdentifier != s1.streamIdentifier {
		return nil, nil, errSINotMatch
	}

	br.Process()

	buf := make([]byte, 1024)
	n, ppi, err := s1.ReadSCTP(buf)
	if err != nil {
		return nil, nil, errReadData
	}

	if n != len(helloMsg) {
		return nil, nil, errReceivedDataNot3Bytes
	}

	if ppi != PayloadTypeWebRTCDCEP {
		return nil, nil, errPPIUnexpected
	}

	if string(buf[:n]) != helloMsg {
		return nil, nil, errReceivedDataMismatch
	}

	flushBuffers(br, a0, a1)

	return s0, s1, nil
}

func capturePayloadChunkTypes(br *test.Bridge, fromID int) <-chan chunkType {
	chunkTypes := make(chan chunkType, 8)
	br.Filter(fromID, func(raw []byte) bool {
		p := &packet{}
		if err := p.unmarshal(true, raw); err != nil {
			return true
		}
		for _, c := range p.chunks {
			if pd, ok := c.(*chunkPayloadData); ok {
				chunkTypes <- pd.typ
			}
		}

		return true
	})

	return chunkTypes
}

func captureChunkTypes(br *test.Bridge, fromID int) <-chan chunkType {
	chunkTypes := make(chan chunkType, 16)
	br.Filter(fromID, func(raw []byte) bool {
		p := &packet{}
		if err := p.unmarshal(true, raw); err != nil {
			return true
		}
		for _, c := range p.chunks {
			switch typed := c.(type) {
			case *chunkPayloadData:
				chunkTypes <- typed.typ
			case *chunkForwardTSN:
				chunkTypes <- ctForwardTSN
			case *chunkIForwardTSN:
				chunkTypes <- ctIForwardTSN
			case *chunkSelectiveAck:
				chunkTypes <- ctSack
			}
		}

		return true
	})

	return chunkTypes
}

func requireNextPayloadChunkType(t *testing.T, chunkTypes <-chan chunkType, expected chunkType) {
	t.Helper()

	select {
	case actual := <-chunkTypes:
		require.Equal(t, expected, actual)
	case <-time.After(500 * time.Millisecond):
		require.Fail(t, "timed out waiting for payload chunk")
	}
}

func requireCompletesWithin(t *testing.T, timeout time.Duration, f func()) {
	t.Helper()

	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()

	select {
	case <-done:
	case <-time.After(timeout):
		require.Failf(t, "operation timed out", "did not complete within %s", timeout)
	}
}

func requireEventuallyChunkType(t *testing.T, chunkTypes <-chan chunkType, expected chunkType) {
	t.Helper()

	timeout := time.After(time.Second)
	for {
		select {
		case actual := <-chunkTypes:
			if actual == expected {
				return
			}
		case <-timeout:
			require.Failf(t, "timed out waiting for chunk type", "expected %s", expected)
		}
	}
}

func captureProtocolViolationAborts(br *test.Bridge, fromID int) <-chan string {
	reasons := make(chan string, 4)
	br.Filter(fromID, func(raw []byte) bool {
		p := &packet{}
		if err := p.unmarshal(true, raw); err != nil {
			return true
		}
		for _, c := range p.chunks {
			abort, ok := c.(*chunkAbort)
			if !ok {
				continue
			}
			for _, cause := range abort.errorCauses {
				protocolViolation, ok := cause.(*errorCauseProtocolViolation)
				if !ok {
					continue
				}
				select {
				case reasons <- string(protocolViolation.additionalInformation):
				default:
				}
			}
		}

		return true
	})

	return reasons
}

func marshalPayloadPacketFromAssociation(t *testing.T, assoc *Association, iData bool) []byte {
	t.Helper()

	payload := &chunkPayloadData{
		tsn:                  assoc.myNextTSN,
		streamIdentifier:     1,
		streamSequenceNumber: 0,
		messageIdentifier:    0,
		payloadType:          PayloadTypeWebRTCBinary,
		userData:             []byte("bad"),
		beginningFragment:    true,
		endingFragment:       true,
		iData:                iData,
	}
	p := &packet{
		sourcePort:      assoc.sourcePort,
		destinationPort: assoc.destinationPort,
		verificationTag: assoc.peerVerificationTag,
		chunks:          []chunk{payload},
	}

	raw, err := assoc.marshalPacket(p)
	require.NoError(t, err)

	return raw
}

func marshalChunkPacketFromAssociation(t *testing.T, a *Association, c chunk) []byte {
	t.Helper()

	p := &packet{
		sourcePort:      a.sourcePort,
		destinationPort: a.destinationPort,
		verificationTag: a.peerVerificationTag,
		chunks:          []chunk{c},
	}

	raw, err := a.marshalPacket(p)
	require.NoError(t, err)

	return raw
}

func requireProtocolViolationAbort(t *testing.T, br *test.Bridge, assoc *Association, reasons <-chan string, expectedReason string) {
	t.Helper()

	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case reason := <-reasons:
			require.Equal(t, expectedReason, reason)

			return
		case <-assoc.abortSentCh:
			require.Fail(t, "abort was sent without captured protocol violation reason")

			return
		case <-ticker.C:
			br.Tick()
		case <-timer.C:
			require.Fail(t, "timed out waiting for protocol violation abort")

			return
		}
	}
}

func TestAssociationPRForwardTSNChunkTypeMatchesInterleaving(t *testing.T) {
	tests := []struct {
		name                string
		enableInterleaving  bool
		expectedForwardType chunkType
	}{
		{
			name:                "DATA uses FORWARD-TSN",
			enableInterleaving:  false,
			expectedForwardType: ctForwardTSN,
		},
		{
			name:                "I-DATA uses I-FORWARD-TSN",
			enableInterleaving:  true,
			expectedForwardType: ctIForwardTSN,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lim := test.TimeOut(time.Second * 10)
			defer lim.Stop()

			const si uint16 = 1
			br := test.NewBridge()
			a0, a1, err := createNewAssociationPairWithInterleaving(br, ackModeNoDelay, 0, tt.enableInterleaving, tt.enableInterleaving)
			require.NoError(t, err, "failed to create associations")
			defer closeAssociationPair(br, a0, a1)

			s0, s1, err := establishSessionPair(br, a0, a1, si)
			require.NoError(t, err, "failed to establish session pair")
			s0.SetReliabilityParams(false, ReliabilityTypeRexmit, 0)

			chunkTypes := captureChunkTypes(br, 0)
			br.DropNextNWrites(0, 1)

			sbuf := make([]byte, 1000)
			binary.BigEndian.PutUint32(sbuf, uint32(0))
			n, err := s0.WriteSCTP(sbuf, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			require.Equal(t, len(sbuf), n, "unexpected length of written data")

			binary.BigEndian.PutUint32(sbuf, uint32(1))
			n, err = s0.WriteSCTP(sbuf, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			require.Equal(t, len(sbuf), n, "unexpected length of written data")

			flushBuffers(br, a0, a1)
			requireEventuallyChunkType(t, chunkTypes, tt.expectedForwardType)

			buf := make([]byte, 2000)
			n, ppi, err := s1.ReadSCTP(buf)
			require.NoError(t, err, "ReadSCTP failed")
			require.Equal(t, PayloadTypeWebRTCBinary, ppi)
			require.Equal(t, uint32(1), binary.BigEndian.Uint32(buf[:n]), "unexpected received data")
		})
	}
}

func TestAssociationInterleavingNegotiationPayloadChunkType(t *testing.T) {
	tests := []struct {
		name                string
		clientInterleaving  bool
		serverInterleaving  bool
		useInterleaving     bool
		expectedPayloadType chunkType
	}{
		{
			name:                "enabled enabled uses I-DATA",
			clientInterleaving:  true,
			serverInterleaving:  true,
			useInterleaving:     true,
			expectedPayloadType: ctIData,
		},
		{
			name:                "enabled disabled uses DATA",
			clientInterleaving:  true,
			serverInterleaving:  false,
			useInterleaving:     false,
			expectedPayloadType: ctPayloadData,
		},
		{
			name:                "disabled enabled uses DATA",
			clientInterleaving:  false,
			serverInterleaving:  true,
			useInterleaving:     false,
			expectedPayloadType: ctPayloadData,
		},
		{
			name:                "disabled disabled uses DATA",
			clientInterleaving:  false,
			serverInterleaving:  false,
			useInterleaving:     false,
			expectedPayloadType: ctPayloadData,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lim := test.TimeOut(time.Second * 10)
			defer lim.Stop()

			const si uint16 = 1
			const msg = "ABC"
			br := test.NewBridge()

			a0, a1, err := createNewAssociationPairWithInterleaving(br, ackModeNoDelay, 0, tt.clientInterleaving, tt.serverInterleaving)
			require.NoError(t, err, "failed to create associations")
			defer closeAssociationPair(br, a0, a1)

			require.Equal(t, tt.useInterleaving, a0.useInterleaving)
			require.Equal(t, tt.useInterleaving, a1.useInterleaving)

			metadata0, ok := a0.Metadata()
			require.True(t, ok)
			require.Equal(t, tt.useInterleaving, metadata0.MessageInterleavingEnabled)
			require.False(t, metadata0.ZeroChecksumSendingEnabled)
			require.False(t, metadata0.ZeroChecksumReceivingEnabled)
			if tt.useInterleaving {
				require.Equal(t, PartialReliabilityModeIForwardTSN, metadata0.PartialReliabilityMode)
			} else {
				require.Equal(t, PartialReliabilityModeForwardTSN, metadata0.PartialReliabilityMode)
			}

			metadata1, ok := a1.Metadata()
			require.True(t, ok)
			require.Equal(t, metadata0, metadata1)

			s0, s1, err := establishSessionPair(br, a0, a1, si)
			require.NoError(t, err, "failed to establish session pair")

			chunkTypes := capturePayloadChunkTypes(br, 0)

			n, err := s0.WriteSCTP([]byte(msg), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			require.Equal(t, len(msg), n)

			flushBuffers(br, a0, a1)
			requireNextPayloadChunkType(t, chunkTypes, tt.expectedPayloadType)

			buf := make([]byte, 32)
			n, ppi, err := s1.ReadSCTP(buf)
			require.NoError(t, err, "ReadSCTP failed")
			require.Equal(t, PayloadTypeWebRTCBinary, ppi)
			require.Equal(t, msg, string(buf[:n]))
		})
	}
}

func TestAssociationInterleavingUpdatesMaxPayloadSize(t *testing.T) {
	assoc := createTestAssociation(t, Config{MTU: initialMTU})

	require.False(t, assoc.useInterleaving)
	require.Equal(t, maxPayloadSizeForMTU(initialMTU, false), assoc.maxPayloadSize)

	assoc.peerInterleaving = true
	require.NoError(t, assoc.updateInterleavingState())
	require.True(t, assoc.useInterleaving)
	require.Equal(t, maxPayloadSizeForMTU(initialMTU, true), assoc.maxPayloadSize)

	assoc.peerInterleaving = false
	require.NoError(t, assoc.updateInterleavingState())
	require.False(t, assoc.useInterleaving)
	require.Equal(t, maxPayloadSizeForMTU(initialMTU, false), assoc.maxPayloadSize)
}

func TestAssociationMetadataNotReadyBeforeHandshake(t *testing.T) {
	assoc := createTestAssociation(t, Config{
		NetConn: &dumbConn{},
	})

	metadata, ok := assoc.Metadata()
	require.False(t, ok)
	require.Equal(t, AssociationMetadata{}, metadata)
}

func TestAssociationMetadataJSON(t *testing.T) {
	metadata := AssociationMetadata{
		MessageInterleavingEnabled:   true,
		PartialReliabilityMode:       PartialReliabilityModeIForwardTSN,
		ZeroChecksumSendingEnabled:   true,
		ZeroChecksumReceivingEnabled: true,
	}

	raw, err := json.Marshal(metadata)
	require.NoError(t, err)
	require.JSONEq(t, `{
		"messageInterleavingEnabled": true,
		"partialReliabilityMode": 2,
		"zeroChecksumSendingEnabled": true,
		"zeroChecksumReceivingEnabled": true
	}`, string(raw))
}

func TestAssociationInterleavingProtocolViolationWrongPayloadChunkType(t *testing.T) {
	tests := []struct {
		name                string
		clientInterleaving  bool
		serverInterleaving  bool
		sendIData           bool
		expectedAbortReason string
	}{
		{
			name:                "DATA after interleaving negotiated",
			clientInterleaving:  true,
			serverInterleaving:  true,
			sendIData:           false,
			expectedAbortReason: "received DATA with interleaving negotiated",
		},
		{
			name:                "I-DATA without interleaving negotiated",
			clientInterleaving:  true,
			serverInterleaving:  false,
			sendIData:           true,
			expectedAbortReason: "received I-DATA without interleaving negotiated",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lim := test.TimeOut(time.Second * 10)
			defer lim.Stop()

			br := test.NewBridge()
			a0, a1, err := createNewAssociationPairWithInterleaving(br, ackModeNoDelay, 0, tt.clientInterleaving, tt.serverInterleaving)
			require.NoError(t, err, "failed to create associations")
			defer closeAssociationPair(br, a0, a1)

			reasons := captureProtocolViolationAborts(br, 1)
			require.True(t, br.Push(marshalPayloadPacketFromAssociation(t, a0, tt.sendIData), 0))
			requireProtocolViolationAbort(t, br, a1, reasons, tt.expectedAbortReason)
		})
	}
}

// marshalEmptyPayloadPacket builds a packet with a single DATA or I-DATA chunk
// that carries no user data.
func marshalEmptyPayloadPacket(
	t *testing.T, sourcePort, destinationPort uint16, verificationTag uint32, iData bool, tsn uint32,
) []byte {
	t.Helper()

	return marshalRawPacket(t, sourcePort, destinationPort, verificationTag, emptyPayloadChunk(t, iData, tsn))
}

// captureAbortCauses reports the marshaled error causes of every ABORT sent by fromID.
func captureAbortCauses(t *testing.T, br *test.Bridge, fromID int) <-chan []byte {
	t.Helper()

	causes := make(chan []byte, 4)
	br.Filter(fromID, func(raw []byte) bool {
		p := &packet{}
		if err := p.unmarshal(true, raw); err != nil {
			return true
		}
		for _, c := range p.chunks {
			abort, ok := c.(*chunkAbort)
			if !ok {
				continue
			}
			for _, cause := range abort.errorCauses {
				causeRaw, err := cause.marshal()
				if err != nil {
					continue
				}
				select {
				case causes <- causeRaw:
				default:
				}
			}
		}

		return true
	})

	return causes
}

func TestAssociationAbortsOnEmptyUserData(t *testing.T) {
	const tsn uint32 = 0x01020304
	// RFC 9260 section 3.3.10.9: No User Data (9), length 8, TSN of the empty chunk.
	expectedCause := []byte{0x00, 0x09, 0x00, 0x08, 0x01, 0x02, 0x03, 0x04}

	for name, iData := range map[string]bool{"DATA": false, "I-DATA": true} {
		t.Run(name, func(t *testing.T) {
			lim := test.TimeOut(time.Second * 10)
			defer lim.Stop()

			br := test.NewBridge()
			a0, a1, err := createNewAssociationPairWithInterleaving(br, ackModeNoDelay, 0, iData, iData)
			require.NoError(t, err, "failed to create associations")
			defer closeAssociationPair(br, a0, a1)

			causes := captureAbortCauses(t, br, 1)
			require.True(t, br.Push(
				marshalEmptyPayloadPacket(t, a0.sourcePort, a0.destinationPort, a0.peerVerificationTag, iData, tsn), 0,
			))

			timer := time.NewTimer(time.Second)
			defer timer.Stop()
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()

			for {
				select {
				case cause := <-causes:
					require.Equal(t, expectedCause, cause)

					return
				case <-ticker.C:
					br.Tick()
				case <-timer.C:
					require.Fail(t, "timed out waiting for No User Data abort")

					return
				}
			}
		})
	}
}

func TestAssociationEmptyUserDataAbortConditions(t *testing.T) {
	const (
		localPort  uint16 = 5000
		peerPort   uint16 = 5001
		localTag   uint32 = 0x11111111
		foreignTag uint32 = 0x22222222
	)

	tests := []struct {
		name            string
		state           uint32
		verificationTag uint32
		expectAbort     bool
	}{
		{name: "established", state: established, verificationTag: localTag, expectAbort: true},
		{name: "wrong verification tag", state: established, verificationTag: foreignTag},
		{name: "before established", state: cookieEchoed, verificationTag: localTag},
		{name: "shutdown received", state: shutdownReceived, verificationTag: localTag},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assoc := createTestAssociation(t, Config{})
			assoc.sourcePort = localPort
			assoc.destinationPort = peerPort
			assoc.myVerificationTag = localTag
			assoc.setState(tt.state)

			raw := marshalEmptyPayloadPacket(t, peerPort, localPort, tt.verificationTag, false, 1)
			require.NoError(t, assoc.handleInbound(raw))

			assoc.lock.RLock()
			defer assoc.lock.RUnlock()
			require.Equal(t, tt.expectAbort, assoc.willSendAbort)
			if tt.expectAbort {
				require.Equal(t, noUserData, assoc.willSendAbortCause.errorCauseCode())
			}
		})
	}
}

func TestAssociationEmptyUserDataBundledWithAbort(t *testing.T) {
	lim := test.TimeOut(time.Second * 10)
	defer lim.Stop()

	br := test.NewBridge()
	a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
	require.NoError(t, err, "failed to create associations")
	defer closeAssociationPair(br, a0, a1)

	causes := captureAbortCauses(t, br, 1)
	abortRaw, err := (&chunkAbort{}).marshal()
	require.NoError(t, err)
	require.True(t, br.Push(marshalRawPacket(t, a0.sourcePort, a0.destinationPort, a0.peerVerificationTag,
		emptyPayloadChunk(t, false, 1), abortRaw,
	), 0))

	// The peer's ABORT is still handled, and no ABORT is sent in response to it.
	deadline := time.Now().Add(time.Second)
	for a1.getState() != closed {
		require.True(t, time.Now().Before(deadline), "timed out waiting for the ABORT to be handled")
		br.Tick()
		time.Sleep(10 * time.Millisecond)
	}
	br.Tick()

	a1.lock.RLock()
	willSendAbort := a1.willSendAbort
	a1.lock.RUnlock()
	require.False(t, willSendAbort)
	select {
	case cause := <-causes:
		require.Failf(t, "unexpected ABORT", "cause %x", cause)
	default:
	}
}

func TestAssociationEmptyUserDataBundledWithCookieAck(t *testing.T) {
	const (
		localPort uint16 = 5000
		peerPort  uint16 = 5001
		localTag  uint32 = 0x11111111
	)
	// RFC 9260 section 3.3.10.9: No User Data (9), length 8, TSN of the empty chunk.
	expectedCause := []byte{0x00, 0x09, 0x00, 0x08, 0x00, 0x00, 0x00, 0x07}

	cookieAckRaw, err := (&chunkCookieAck{}).marshal()
	require.NoError(t, err)
	emptyDataRaw := emptyPayloadChunk(t, false, 7)

	tests := []struct {
		name        string
		chunks      [][]byte
		expectAbort bool
	}{
		// The empty DATA arrives before the association is established, so it is dropped.
		{name: "empty DATA first", chunks: [][]byte{emptyDataRaw, cookieAckRaw}},
		{name: "COOKIE ACK first", chunks: [][]byte{cookieAckRaw, emptyDataRaw}, expectAbort: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assoc := createTestAssociation(t, Config{})
			assoc.handshakeCompletedCh = make(chan error, 1)
			assoc.sourcePort = localPort
			assoc.destinationPort = peerPort
			assoc.myVerificationTag = localTag
			assoc.setState(cookieEchoed)

			require.NoError(t, assoc.handleInbound(marshalRawPacket(t, peerPort, localPort, localTag, tt.chunks...)))

			require.Equal(t, established, assoc.getState())
			require.NoError(t, <-assoc.handshakeCompletedCh)

			assoc.lock.RLock()
			defer assoc.lock.RUnlock()
			require.Equal(t, tt.expectAbort, assoc.willSendAbort)
			if tt.expectAbort {
				causeRaw, err := assoc.willSendAbortCause.marshal()
				require.NoError(t, err)
				require.Equal(t, expectedCause, causeRaw)
			}
		})
	}
}

func TestAssociationInterleavingFinalizedOnEstablishedTransition(t *testing.T) {
	t.Run("cookie ack", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{})
		assoc.handshakeCompletedCh = make(chan error, 1)
		assoc.localInterleaving = true
		assoc.peerInterleaving = true
		assoc.peerIForwardTSN = true
		assoc.setState(cookieEchoed)

		assoc.handleCookieAck()

		require.Equal(t, established, assoc.getState())
		require.True(t, assoc.useInterleaving)
		require.True(t, assoc.useIForwardTSN)
		require.False(t, assoc.useForwardTSN)
		require.NoError(t, <-assoc.handshakeCompletedCh)
	})

	t.Run("cookie echo", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{})
		assoc.handshakeCompletedCh = make(chan error, 1)
		assoc.myCookie = &paramStateCookie{cookie: []byte("cookie")}
		assoc.localInterleaving = true
		assoc.peerInterleaving = true
		assoc.peerIForwardTSN = true
		assoc.setState(cookieEchoed)

		packets := assoc.handleCookieEcho(&packet{}, &chunkCookieEcho{cookie: []byte("cookie")})

		require.NotEmpty(t, packets)
		require.Equal(t, established, assoc.getState())
		require.True(t, assoc.useInterleaving)
		require.True(t, assoc.useIForwardTSN)
		require.False(t, assoc.useForwardTSN)
		require.NoError(t, <-assoc.handshakeCompletedCh)
	})
}

func TestAssociationDataIgnoredOutsideReceiveStates(t *testing.T) {
	for name, state := range map[string]uint32{
		"before established": cookieEchoed,
		"shutdown received":  shutdownReceived,
	} {
		t.Run(name, func(t *testing.T) {
			assoc := createTestAssociation(t, Config{})
			assoc.localInterleaving = true
			assoc.peerInterleaving = true
			assoc.useInterleaving = false
			assoc.payloadQueue.init(0)
			assoc.setState(state)

			packets := assoc.handleData(&chunkPayloadData{
				iData:                  true,
				messageIdentifier:      1,
				fragmentSequenceNumber: 0,
				beginningFragment:      true,
				endingFragment:         true,
				tsn:                    1,
				streamIdentifier:       1,
				payloadType:            PayloadTypeWebRTCBinary,
				userData:               []byte("ignored"),
			})

			require.Nil(t, packets)
			require.False(t, assoc.willSendAbort)
			require.Equal(t, uint32(0), assoc.peerLastTSN())
			require.Zero(t, assoc.stats.getNumDATAs())
		})
	}
}

func TestAssociationDataAcknowledgedInShutdownSent(t *testing.T) {
	assoc := createTestAssociation(t, Config{})
	assoc.payloadQueue.init(0)
	assoc.cumulativeTSNAckPoint = 100
	assoc.setState(shutdownSent)
	require.True(t, assoc.t2Shutdown.start(1000))
	t.Cleanup(assoc.t2Shutdown.close)

	packets := assoc.handleData(&chunkPayloadData{
		beginningFragment: true,
		endingFragment:    true,
		tsn:               1,
		streamIdentifier:  1,
		payloadType:       PayloadTypeWebRTCBinary,
		userData:          []byte("in flight during shutdown"),
	})

	require.Nil(t, packets)
	assert.Equal(t, uint32(1), assoc.peerLastTSN())
	assert.True(t, assoc.immediateAckTriggered)
	assert.True(t, assoc.willSendShutdown)
	assert.False(t, assoc.t2Shutdown.isRunning(), "T2 must stop before sending the SHUTDOWN response")

	assoc.handleChunksEnd()
	rawPackets, ok := assoc.gatherOutbound()
	require.True(t, ok)
	require.Len(t, rawPackets, 2, "expected immediate SACK followed by a SHUTDOWN response")
	assert.True(t, assoc.t2Shutdown.isRunning(), "sending the SHUTDOWN response must restart T2")

	var sackFound, shutdownFound bool
	for _, raw := range rawPackets {
		packet := &packet{}
		require.NoError(t, packet.unmarshal(false, raw))
		require.Len(t, packet.chunks, 1)
		switch c := packet.chunks[0].(type) {
		case *chunkSelectiveAck:
			sackFound = true
			assert.Equal(t, uint32(1), c.cumulativeTSNAck)
		case *chunkShutdown:
			shutdownFound = true
			assert.Equal(t, uint32(1), c.cumulativeTSNAck)
		}
	}
	assert.True(t, sackFound)
	assert.True(t, shutdownFound)

	assoc.handleChunksStart()
	for streamID := uint16(2); streamID <= acceptChSize; streamID++ {
		require.NotNil(t, assoc.createStream(streamID, true))
	}
	packets = assoc.handleData(&chunkPayloadData{
		beginningFragment: true,
		endingFragment:    true,
		tsn:               2,
		streamIdentifier:  acceptChSize + 1,
		payloadType:       PayloadTypeWebRTCBinary,
		userData:          []byte("no room for another stream"),
	})

	require.Nil(t, packets)
	assert.Equal(t, uint32(1), assoc.peerLastTSN(), "discarded DATA must not advance the cumulative TSN")
	assert.True(t, assoc.immediateAckTriggered)
	assert.True(t, assoc.willSendShutdown)
	assert.False(t, assoc.t2Shutdown.isRunning())
}

func TestAssociationShutdownProcessesCumulativeTSNAck(t *testing.T) {
	assoc := createTestAssociation(t, Config{})
	assoc.cumulativeTSNAckPoint = 99
	assoc.advancedPeerTSNAckPoint = 99
	assoc.setRWND(1234)
	assoc.setState(established)
	t.Cleanup(assoc.t3RTX.stop)

	now := time.Now()
	assoc.inflightQueue.pushNoCheck(mkChunk(100, now))
	assoc.inflightQueue.pushNoCheck(mkChunk(101, now))

	assoc.lock.Lock()
	err := assoc.handleShutdown(&chunkShutdown{cumulativeTSNAck: 100})
	assoc.lock.Unlock()

	require.NoError(t, err)
	assert.Equal(t, shutdownReceived, assoc.getState())
	assert.Equal(t, uint32(100), assoc.cumulativeTSNAckPoint)
	assert.Equal(t, 1, assoc.inflightQueue.size())
	assert.False(t, assoc.willSendShutdownAck)
	assert.Equal(t, uint32(1234), assoc.RWND(), "SHUTDOWN must not update a_rwnd")
	assert.Zero(t, assoc.stats.getNumSACKsReceived())

	assoc.lock.Lock()
	err = assoc.handleShutdown(&chunkShutdown{cumulativeTSNAck: 101})
	assoc.lock.Unlock()

	require.NoError(t, err)
	assert.Equal(t, shutdownAckSent, assoc.getState())
	assert.Equal(t, uint32(101), assoc.cumulativeTSNAckPoint)
	assert.Zero(t, assoc.inflightQueue.size())
	assert.True(t, assoc.willSendShutdownAck)
	assert.Equal(t, uint32(1234), assoc.RWND())
	assert.Zero(t, assoc.stats.getNumSACKsReceived())
}

func TestAssociationShutdownRejectsBufferedAmountLowWrite(t *testing.T) {
	assoc := createTestAssociation(t, Config{})
	assoc.cumulativeTSNAckPoint = 99
	assoc.advancedPeerTSNAckPoint = 99
	assoc.setState(established)

	stream := assoc.createStream(1, false)
	require.NotNil(t, stream)
	stream.bufferedAmount = 1

	callbackCalled := false
	callbackN := 0
	var callbackErr error
	var callbackState uint32
	stream.OnBufferedAmountLow(func() {
		callbackCalled = true
		callbackState = assoc.getState()
		callbackN, callbackErr = stream.WriteSCTP([]byte("must be rejected"), PayloadTypeWebRTCBinary)
	})

	assoc.inflightQueue.pushNoCheck(mkChunk(100, time.Now()))

	assoc.lock.Lock()
	err := assoc.handleShutdown(&chunkShutdown{cumulativeTSNAck: 100})
	assoc.lock.Unlock()

	require.NoError(t, err)
	require.True(t, callbackCalled)
	assert.Equal(t, shutdownReceived, callbackState)
	assert.Zero(t, callbackN)
	assert.ErrorIs(t, callbackErr, ErrPayloadDataStateNotExist)
	assert.Zero(t, stream.BufferedAmount())
	assert.Zero(t, assoc.inflightQueue.size())
	assert.Zero(t, assoc.pendingQueue.size())
	assert.Equal(t, shutdownAckSent, assoc.getState())
	assert.True(t, assoc.willSendShutdownAck)
}

func TestAssociationShutdownUnblocksPendingWrites(t *testing.T) {
	for name, transition := range map[string]func(*Association) error{
		"local shutdown": func(assoc *Association) error {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			return assoc.Shutdown(ctx)
		},
		"peer shutdown": func(assoc *Association) error {
			assoc.lock.Lock()
			defer assoc.lock.Unlock()

			return assoc.handleShutdown(&chunkShutdown{cumulativeTSNAck: 99})
		},
	} {
		t.Run(name, func(t *testing.T) {
			assoc := createTestAssociation(t, Config{BlockWrite: true})
			assoc.setState(established)
			assoc.cumulativeTSNAckPoint = 99
			assoc.advancedPeerTSNAckPoint = 99
			assoc.writePending = true
			writeNotify := assoc.writeNotify

			err := transition(assoc)
			if name == "local shutdown" {
				require.ErrorIs(t, err, context.Canceled)
			} else {
				require.NoError(t, err)
			}
			assert.NotEqual(t, established, assoc.getState())
			assert.False(t, assoc.writePending)

			select {
			case <-writeNotify:
			default:
				assert.Fail(t, "blocked writers were not notified of shutdown")
			}
		})
	}
}

func TestAssociationInvalidShutdownAckDoesNotChangeState(t *testing.T) {
	for name, state := range map[string]uint32{
		"established":      established,
		"shutdown pending": shutdownPending,
	} {
		t.Run(name, func(t *testing.T) {
			assoc := createTestAssociation(t, Config{BlockWrite: state == established})
			assoc.setState(state)
			assoc.cumulativeTSNAckPoint = 99
			assoc.inflightQueue.pushNoCheck(mkChunk(100, time.Now()))
			var writeNotify chan struct{}
			if state == established {
				assoc.writePending = true
				writeNotify = assoc.writeNotify
			}

			assoc.lock.Lock()
			err := assoc.handleShutdown(&chunkShutdown{cumulativeTSNAck: 101})
			assoc.lock.Unlock()

			require.ErrorIs(t, err, ErrInflightQueueTSNPop)
			assert.Equal(t, state, assoc.getState())
			assert.Equal(t, uint32(99), assoc.cumulativeTSNAckPoint)
			assert.Equal(t, 1, assoc.inflightQueue.size())
			assert.False(t, assoc.willSendShutdownAck)
			if state == established {
				assert.True(t, assoc.writePending)
				select {
				case <-writeNotify:
					assert.Fail(t, "invalid shutdown notified blocked writers")
				default:
				}
			}
		})
	}
}

func TestAssociationCrossedShutdownClearsPendingShutdown(t *testing.T) {
	assoc := createTestAssociation(t, Config{})
	assoc.cumulativeTSNAckPoint = 99
	assoc.setState(shutdownSent)
	assoc.willSendShutdown = true
	require.True(t, assoc.t2Shutdown.start(1000))
	t.Cleanup(assoc.t2Shutdown.close)

	assoc.lock.Lock()
	err := assoc.handleShutdown(&chunkShutdown{cumulativeTSNAck: 99})
	assoc.lock.Unlock()

	require.NoError(t, err)
	assert.Equal(t, shutdownAckSent, assoc.getState())
	assert.False(t, assoc.willSendShutdown)
	assert.True(t, assoc.willSendShutdownAck)
	assert.False(t, assoc.t2Shutdown.isRunning())

	rawPackets, ok := assoc.gatherOutbound()
	require.True(t, ok)
	require.Len(t, rawPackets, 1)
	assert.True(t, assoc.t2Shutdown.isRunning())

	packet := &packet{}
	require.NoError(t, packet.unmarshal(false, rawPackets[0]))
	require.Len(t, packet.chunks, 1)
	require.IsType(t, &chunkShutdownAck{}, packet.chunks[0])
	assert.False(t, assoc.willSendShutdown)
	assert.False(t, assoc.willSendShutdownAck)

	rawPackets, ok = assoc.gatherOutbound()
	assert.True(t, ok)
	assert.Empty(t, rawPackets)
}

func TestAssociationRepeatedShutdownRetransmitsAck(t *testing.T) {
	assoc := createTestAssociation(t, Config{})
	assoc.setState(shutdownAckSent)
	require.True(t, assoc.t2Shutdown.start(1000))
	t.Cleanup(assoc.t2Shutdown.close)

	assoc.lock.Lock()
	err := assoc.handleShutdown(&chunkShutdown{})
	assoc.lock.Unlock()

	require.NoError(t, err)
	assert.Equal(t, shutdownAckSent, assoc.getState())
	assert.True(t, assoc.willSendShutdownAck)
	assert.False(t, assoc.t2Shutdown.isRunning())

	rawPackets, ok := assoc.gatherOutbound()
	require.True(t, ok)
	require.Len(t, rawPackets, 1)
	assert.True(t, assoc.t2Shutdown.isRunning())

	pkt := &packet{}
	require.NoError(t, pkt.unmarshal(false, rawPackets[0]))
	require.Len(t, pkt.chunks, 1)
	require.IsType(t, &chunkShutdownAck{}, pkt.chunks[0])
}

func TestAssociationShutdownAckPrioritizedOverControlQueue(t *testing.T) {
	assoc := createTestAssociation(t, Config{})
	assoc.setState(shutdownAckSent)
	assoc.willSendShutdownAck = true
	assoc.controlQueue.push(assoc.createPacket([]chunk{&chunkCookieAck{}}))
	t.Cleanup(assoc.t2Shutdown.close)

	rawPackets, ok := assoc.gatherOutbound()
	require.True(t, ok)
	require.Len(t, rawPackets, 2)
	assert.True(t, assoc.t2Shutdown.isRunning())

	shutdownAckPacket := &packet{}
	require.NoError(t, shutdownAckPacket.unmarshal(false, rawPackets[0]))
	require.Len(t, shutdownAckPacket.chunks, 1)
	require.IsType(t, &chunkShutdownAck{}, shutdownAckPacket.chunks[0])

	controlPacket := &packet{}
	require.NoError(t, controlPacket.unmarshal(false, rawPackets[1]))
	require.Len(t, controlPacket.chunks, 1)
	require.IsType(t, &chunkCookieAck{}, controlPacket.chunks[0])
}

func TestAssociationShutdownPrioritizedOverControlQueue(t *testing.T) {
	assoc := createTestAssociation(t, Config{})
	assoc.payloadQueue.init(0)
	assoc.setState(shutdownSent)
	assoc.willSendShutdown = true
	assoc.ackState = ackStateImmediate
	assoc.controlQueue.push(assoc.createPacket([]chunk{&chunkCookieAck{}}))
	t.Cleanup(assoc.t2Shutdown.close)

	rawPackets, ok := assoc.gatherOutbound()
	require.True(t, ok)
	require.Len(t, rawPackets, 3)
	assert.True(t, assoc.t2Shutdown.isRunning())

	expected := []chunk{&chunkSelectiveAck{}, &chunkShutdown{}, &chunkCookieAck{}}
	for i, expectedChunk := range expected {
		packet := &packet{}
		require.NoError(t, packet.unmarshal(false, rawPackets[i]))
		require.Len(t, packet.chunks, 1)
		require.IsType(t, expectedChunk, packet.chunks[0])
	}
}

func TestAssociationShutdownAckClearsPendingShutdownResponses(t *testing.T) {
	for name, test := range map[string]struct {
		state               uint32
		willSendShutdown    bool
		willSendShutdownAck bool
	}{
		"shutdown sent": {
			state:            shutdownSent,
			willSendShutdown: true,
		},
		"shutdown ack sent": {
			state:               shutdownAckSent,
			willSendShutdownAck: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			assoc := createTestAssociation(t, Config{})
			assoc.setState(test.state)
			assoc.willSendShutdown = test.willSendShutdown
			assoc.willSendShutdownAck = test.willSendShutdownAck

			assoc.lock.Lock()
			assoc.handleShutdownAck(&chunkShutdownAck{})
			assoc.lock.Unlock()

			assert.False(t, assoc.willSendShutdown)
			assert.False(t, assoc.willSendShutdownAck)
			assert.True(t, assoc.willSendShutdownComplete)

			assoc.willSendShutdown = true
			assoc.willSendShutdownAck = true

			rawPackets, ok := assoc.gatherOutbound()
			require.False(t, ok)
			require.Len(t, rawPackets, 1)

			packet := &packet{}
			require.NoError(t, packet.unmarshal(false, rawPackets[0]))
			require.Len(t, packet.chunks, 1)
			require.IsType(t, &chunkShutdownComplete{}, packet.chunks[0])
		})
	}
}

func TestAssociationShutdownCompleteWinsOverLateData(t *testing.T) {
	assoc := createTestAssociation(t, Config{})
	assoc.payloadQueue.init(0)
	assoc.setState(shutdownSent)

	assoc.lock.Lock()
	assoc.handleShutdownAck(&chunkShutdownAck{})
	packets := assoc.handleData(&chunkPayloadData{
		beginningFragment: true,
		endingFragment:    true,
		tsn:               0,
		streamIdentifier:  1,
		payloadType:       PayloadTypeWebRTCBinary,
		userData:          []byte("late duplicate"),
	})
	assoc.lock.Unlock()

	require.Nil(t, packets)
	assoc.handleChunksEnd()

	assert.True(t, assoc.willSendShutdownComplete)
	assert.False(t, assoc.willSendShutdown)
	assert.False(t, assoc.immediateAckTriggered)
	assert.Zero(t, assoc.stats.getNumDATAs())

	rawPackets, ok := assoc.gatherOutbound()
	require.False(t, ok)
	require.Len(t, rawPackets, 1)

	packet := &packet{}
	require.NoError(t, packet.unmarshal(false, rawPackets[0]))
	require.Len(t, packet.chunks, 1)
	require.IsType(t, &chunkShutdownComplete{}, packet.chunks[0])
	assert.False(t, assoc.willSendShutdownComplete)
	assert.True(t, assoc.shutdownCompletePending)
	assert.False(t, assoc.t2Shutdown.isRunning())

	assoc.lock.Lock()
	packets = assoc.handleData(&chunkPayloadData{
		beginningFragment: true,
		endingFragment:    true,
		tsn:               0,
		streamIdentifier:  1,
		payloadType:       PayloadTypeWebRTCBinary,
		userData:          []byte("late after gather"),
	})
	assoc.lock.Unlock()

	assert.Nil(t, packets)
	assert.False(t, assoc.willSendShutdown)
	assert.Zero(t, assoc.stats.getNumDATAs())
}

func TestAssociationShutdownCompleteWinsOverLateT2Timeout(t *testing.T) {
	for name, state := range map[string]uint32{
		"shutdown sent":     shutdownSent,
		"shutdown ack sent": shutdownAckSent,
	} {
		t.Run(name, func(t *testing.T) {
			assoc := createTestAssociation(t, Config{})
			assoc.setState(state)
			require.True(t, assoc.t2Shutdown.start(1000))
			t.Cleanup(assoc.t2Shutdown.close)

			assoc.lock.Lock()
			assoc.handleShutdownAck(&chunkShutdownAck{})
			assoc.lock.Unlock()

			assoc.onRetransmissionTimeout(timerT2Shutdown, 1)

			assert.True(t, assoc.willSendShutdownComplete)
			assert.False(t, assoc.willSendShutdown)
			assert.False(t, assoc.willSendShutdownAck)
			assert.False(t, assoc.t2Shutdown.isRunning())

			rawPackets, ok := assoc.gatherOutbound()
			require.False(t, ok)
			require.Len(t, rawPackets, 1)

			packet := &packet{}
			require.NoError(t, packet.unmarshal(false, rawPackets[0]))
			require.Len(t, packet.chunks, 1)
			require.IsType(t, &chunkShutdownComplete{}, packet.chunks[0])

			assoc.onRetransmissionTimeout(timerT2Shutdown, 2)
			assert.False(t, assoc.willSendShutdown)
			assert.False(t, assoc.willSendShutdownAck)
		})
	}
}

func TestAssociationShutdownDrainsPendingData(t *testing.T) {
	assoc := createTestAssociation(t, Config{})
	assoc.setState(established)
	assoc.initialTSN = 100
	assoc.myNextTSN = 100
	assoc.cumulativeTSNAckPoint = 99
	assoc.advancedPeerTSNAckPoint = 99
	assoc.setRWND(1024)
	t.Cleanup(assoc.closeAllTimers)

	assoc.pendingQueue.push(&chunkPayloadData{
		beginningFragment: true,
		endingFragment:    true,
		streamIdentifier:  1,
		payloadType:       PayloadTypeWebRTCBinary,
		userData:          []byte("queued before shutdown"),
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, assoc.Shutdown(ctx), context.Canceled)
	assert.Equal(t, shutdownPending, assoc.getState())
	assert.False(t, assoc.willSendShutdown)

	rawPackets, ok := assoc.gatherOutbound()
	require.True(t, ok)
	require.Len(t, rawPackets, 1)

	pkt := &packet{}
	require.NoError(t, pkt.unmarshal(false, rawPackets[0]))
	require.Len(t, pkt.chunks, 1)
	data, ok := pkt.chunks[0].(*chunkPayloadData)
	require.True(t, ok)
	assert.Equal(t, uint32(100), data.tsn)
	assert.Zero(t, assoc.pendingQueue.size())
	assert.Equal(t, 1, assoc.inflightQueue.size())
	assert.Equal(t, shutdownPending, assoc.getState())

	assoc.lock.Lock()
	err := assoc.handleSack(&chunkSelectiveAck{
		cumulativeTSNAck:               100,
		advertisedReceiverWindowCredit: 1024,
	})
	assoc.lock.Unlock()
	require.NoError(t, err)
	assert.Equal(t, shutdownSent, assoc.getState())
	assert.True(t, assoc.willSendShutdown)

	rawPackets, ok = assoc.gatherOutbound()
	require.True(t, ok)
	require.Len(t, rawPackets, 1)

	pkt = &packet{}
	require.NoError(t, pkt.unmarshal(false, rawPackets[0]))
	require.Len(t, pkt.chunks, 1)
	require.IsType(t, &chunkShutdown{}, pkt.chunks[0])
}

func TestAssociationCrossedShutdownDrainsPendingData(t *testing.T) {
	assoc := createTestAssociation(t, Config{})
	assoc.setState(shutdownPending)
	assoc.initialTSN = 100
	assoc.myNextTSN = 100
	assoc.cumulativeTSNAckPoint = 99
	assoc.advancedPeerTSNAckPoint = 99
	assoc.setRWND(1024)
	t.Cleanup(assoc.closeAllTimers)

	assoc.pendingQueue.push(&chunkPayloadData{
		beginningFragment: true,
		endingFragment:    true,
		streamIdentifier:  1,
		payloadType:       PayloadTypeWebRTCBinary,
		userData:          []byte("queued before crossed shutdown"),
	})

	assoc.lock.Lock()
	err := assoc.handleShutdown(&chunkShutdown{cumulativeTSNAck: 99})
	assoc.lock.Unlock()
	require.NoError(t, err)
	assert.Equal(t, shutdownReceived, assoc.getState())
	assert.False(t, assoc.willSendShutdown)
	assert.False(t, assoc.willSendShutdownAck)

	rawPackets, ok := assoc.gatherOutbound()
	require.True(t, ok)
	require.Len(t, rawPackets, 1)

	pkt := &packet{}
	require.NoError(t, pkt.unmarshal(false, rawPackets[0]))
	require.Len(t, pkt.chunks, 1)
	data, ok := pkt.chunks[0].(*chunkPayloadData)
	require.True(t, ok)
	assert.Equal(t, uint32(100), data.tsn)
	assert.Zero(t, assoc.pendingQueue.size())
	assert.Equal(t, 1, assoc.inflightQueue.size())

	assoc.lock.Lock()
	err = assoc.handleSack(&chunkSelectiveAck{
		cumulativeTSNAck:               100,
		advertisedReceiverWindowCredit: 1024,
	})
	assoc.lock.Unlock()
	require.NoError(t, err)
	assert.Equal(t, shutdownAckSent, assoc.getState())
	assert.True(t, assoc.willSendShutdownAck)

	rawPackets, ok = assoc.gatherOutbound()
	require.True(t, ok)
	require.Len(t, rawPackets, 1)

	pkt = &packet{}
	require.NoError(t, pkt.unmarshal(false, rawPackets[0]))
	require.Len(t, pkt.chunks, 1)
	require.IsType(t, &chunkShutdownAck{}, pkt.chunks[0])
}

func TestAssociationSendsForwardTSNWhileDrainingShutdown(t *testing.T) {
	for name, state := range map[string]uint32{
		"shutdown pending":  shutdownPending,
		"shutdown received": shutdownReceived,
	} {
		t.Run(name, func(t *testing.T) {
			assoc := createTestAssociation(t, Config{})
			assoc.setState(state)
			assoc.useForwardTSN = true
			assoc.cumulativeTSNAckPoint = 9
			assoc.advancedPeerTSNAckPoint = 9
			assoc.inflightQueue.pushNoCheck(&chunkPayloadData{
				beginningFragment:    true,
				endingFragment:       true,
				tsn:                  10,
				streamIdentifier:     1,
				streamSequenceNumber: 2,
				userData:             []byte("abandoned"),
				nSent:                1,
				_abandoned:           true,
				_allInflight:         true,
			})

			assoc.lock.Lock()
			err := assoc.finishAcknowledgement(&chunkSelectiveAck{cumulativeTSNAck: 9}, acknowledgementResult{htna: 9})
			assoc.lock.Unlock()
			require.NoError(t, err)
			require.Equal(t, uint32(10), assoc.advancedPeerTSNAckPoint)
			require.True(t, assoc.willSendForwardTSN)

			rawPackets, ok := assoc.gatherOutbound()
			require.True(t, ok)
			require.Len(t, rawPackets, 1)

			pkt := &packet{}
			require.NoError(t, pkt.unmarshal(false, rawPackets[0]))
			require.Len(t, pkt.chunks, 1)
			forwardTSN, ok := pkt.chunks[0].(*chunkForwardTSN)
			require.True(t, ok)
			assert.Equal(t, uint32(10), forwardTSN.newCumulativeTSN)
			assert.False(t, assoc.willSendForwardTSN)
		})
	}
}

func TestAssociationShutdownAdvancesAfterPendingStreamReset(t *testing.T) {
	for name, test := range map[string]struct {
		state         uint32
		expectedState uint32
		expectedChunk chunk
	}{
		"shutdown pending": {
			state:         shutdownPending,
			expectedState: shutdownSent,
			expectedChunk: &chunkShutdown{},
		},
		"shutdown received": {
			state:         shutdownReceived,
			expectedState: shutdownAckSent,
			expectedChunk: &chunkShutdownAck{},
		},
	} {
		t.Run(name, func(t *testing.T) {
			assoc := createTestAssociation(t, Config{})
			assoc.setState(test.state)
			assoc.myNextTSN = 100
			t.Cleanup(assoc.closeAllTimers)

			assoc.pendingQueue.push(&chunkPayloadData{
				beginningFragment: true,
				endingFragment:    true,
				streamIdentifier:  1,
			})

			rawPackets, ok := assoc.gatherOutbound()
			require.True(t, ok)
			require.Len(t, rawPackets, 2)
			assert.Equal(t, test.expectedState, assoc.getState())
			assert.Zero(t, assoc.pendingQueue.size())
			assert.Zero(t, assoc.inflightQueue.size())

			reconfigPacket := &packet{}
			require.NoError(t, reconfigPacket.unmarshal(false, rawPackets[0]))
			require.Len(t, reconfigPacket.chunks, 1)
			require.IsType(t, &chunkReconfig{}, reconfigPacket.chunks[0])

			shutdownPacket := &packet{}
			require.NoError(t, shutdownPacket.unmarshal(false, rawPackets[1]))
			require.Len(t, shutdownPacket.chunks, 1)
			require.IsType(t, test.expectedChunk, shutdownPacket.chunks[0])

			assoc.onRetransmissionTimeout(timerReconfig, 1)
			assoc.onRetransmissionTimeout(timerT2Shutdown, 1)
			require.True(t, assoc.willRetransmitReconfig)

			rawPackets, ok = assoc.gatherOutbound()
			require.True(t, ok)
			require.Len(t, rawPackets, 2)
			assert.Equal(t, test.expectedState, assoc.getState())
			assert.False(t, assoc.willRetransmitReconfig)

			retransmittedShutdown := &packet{}
			require.NoError(t, retransmittedShutdown.unmarshal(false, rawPackets[0]))
			require.Len(t, retransmittedShutdown.chunks, 1)
			require.IsType(t, test.expectedChunk, retransmittedShutdown.chunks[0])

			retransmitted := &packet{}
			require.NoError(t, retransmitted.unmarshal(false, rawPackets[1]))
			require.Len(t, retransmitted.chunks, 1)
			require.IsType(t, &chunkReconfig{}, retransmitted.chunks[0])
		})
	}
}

func TestAssociationShutdownSentRespondsToInvalidCumulativeTSNAck(t *testing.T) {
	assoc := createTestAssociation(t, Config{})
	assoc.setState(shutdownSent)
	assoc.cumulativeTSNAckPoint = 99
	assoc.willSendShutdown = true
	require.True(t, assoc.t2Shutdown.start(1000))
	t.Cleanup(assoc.t2Shutdown.close)

	assoc.lock.Lock()
	err := assoc.handleShutdown(&chunkShutdown{cumulativeTSNAck: 100})
	assoc.lock.Unlock()

	require.NoError(t, err)
	assert.Equal(t, shutdownAckSent, assoc.getState())
	assert.Equal(t, uint32(99), assoc.cumulativeTSNAckPoint)
	assert.False(t, assoc.willSendShutdown)
	assert.True(t, assoc.willSendShutdownAck)
	assert.False(t, assoc.t2Shutdown.isRunning())

	rawPackets, ok := assoc.gatherOutbound()
	require.True(t, ok)
	require.Len(t, rawPackets, 1)
	assert.True(t, assoc.t2Shutdown.isRunning())

	packet := &packet{}
	require.NoError(t, packet.unmarshal(false, rawPackets[0]))
	require.Len(t, packet.chunks, 1)
	require.IsType(t, &chunkShutdownAck{}, packet.chunks[0])
}

func TestAssociationInterleavingProtocolViolationWrongForwardTSNChunkType(t *testing.T) {
	tests := []struct {
		name                string
		clientInterleaving  bool
		serverInterleaving  bool
		forwardTSNChunk     chunk
		expectedAbortReason string
	}{
		{
			name:               "FORWARD-TSN after interleaving negotiated",
			clientInterleaving: true,
			serverInterleaving: true,
			forwardTSNChunk: &chunkForwardTSN{
				newCumulativeTSN: 1,
				streams:          []chunkForwardTSNStream{{identifier: 1, sequence: 0}},
			},
			expectedAbortReason: "received FORWARD-TSN with interleaving enabled",
		},
		{
			name:               "I-FORWARD-TSN without interleaving negotiated",
			clientInterleaving: false,
			serverInterleaving: false,
			forwardTSNChunk: &chunkIForwardTSN{
				newCumulativeTSN: 1,
				streams: []chunkIForwardTSNStream{{
					identifier:        1,
					messageIdentifier: 0,
				}},
			},
			expectedAbortReason: "received I-FORWARD-TSN without support",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lim := test.TimeOut(time.Second * 10)
			defer lim.Stop()

			br := test.NewBridge()
			a0, a1, err := createNewAssociationPairWithInterleaving(br, ackModeNoDelay, 0, tt.clientInterleaving, tt.serverInterleaving)
			require.NoError(t, err, "failed to create associations")
			defer closeAssociationPair(br, a0, a1)

			reasons := captureProtocolViolationAborts(br, 1)
			require.True(t, br.Push(marshalChunkPacketFromAssociation(t, a0, tt.forwardTSNChunk), 0))
			requireProtocolViolationAbort(t, br, a1, reasons, tt.expectedAbortReason)
		})
	}
}

func TestAssociationIForwardTSNValidationAbort(t *testing.T) {
	tests := []struct {
		name        string
		chunk       *chunkIForwardTSN
		expectedErr error
	}{
		{
			name: "too many streams",
			chunk: &chunkIForwardTSN{
				newCumulativeTSN: 1,
				streams:          makeDistinctIForwardTSNStreams(maxIForwardTSNStreams + 1),
			},
			expectedErr: errIForwardTSNTooManyStreams,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assoc := createTestAssociation(t, Config{})
			assoc.useIForwardTSN = true
			assoc.payloadQueue.init(0)
			assoc.setState(established)

			require.NoError(t, assoc.handleChunk(&packet{}, tt.chunk))
			require.True(t, assoc.willSendAbort, "association should send an abort on invalid I-FORWARD-TSN")
			cause, ok := assoc.willSendAbortCause.(*errorCauseProtocolViolation)
			require.True(t, ok, "abort cause should be a protocol violation")
			assert.Contains(t, string(cause.additionalInformation), tt.expectedErr.Error())
		})
	}
}

func TestAssociationIForwardTSNDuplicateEntriesUseLargestMID(t *testing.T) {
	assoc := createTestAssociation(t, Config{})
	assoc.useIForwardTSN = true
	assoc.payloadQueue.init(0)
	assoc.setState(established)

	stream := assoc.createStream(1, false)
	require.NotNil(t, stream)
	require.False(t, stream.reassemblyQueue.push(&chunkPayloadData{
		iData:             true,
		messageIdentifier: 2,
		beginningFragment: true,
		tsn:               10,
		streamIdentifier:  1,
		payloadType:       PayloadTypeWebRTCBinary,
		userData:          []byte("MID2"),
	}))
	require.False(t, stream.reassemblyQueue.push(&chunkPayloadData{
		iData:             true,
		messageIdentifier: 3,
		beginningFragment: true,
		tsn:               11,
		streamIdentifier:  1,
		payloadType:       PayloadTypeWebRTCBinary,
		userData:          []byte("MID3"),
	}))

	chunk := &chunkIForwardTSN{
		newCumulativeTSN: assoc.peerLastTSN() + 1,
		streams: []chunkIForwardTSNStream{
			{identifier: 1, unordered: false, messageIdentifier: 2},
			{identifier: 1, unordered: false, messageIdentifier: 3},
		},
	}
	require.NoError(t, assoc.handleChunk(&packet{}, chunk))

	require.False(t, assoc.willSendAbort, "duplicate I-FORWARD-TSN entries should not abort")
	assert.Equal(t, []chunkIForwardTSNStream{{
		identifier:        1,
		unordered:         false,
		messageIdentifier: 3,
	}}, chunk.streams)
	assert.Equal(t, uint32(4), stream.reassemblyQueue.nextMID, "largest duplicate MID should be applied")
	assert.Empty(t, stream.reassemblyQueue.orderedMIDMap, "forwarded incomplete MIDs should be removed")
	assert.Equal(t, 0, stream.reassemblyQueue.getNumBytes(), "forwarded bytes should be removed")
}

func TestAssociationInterleavingProtocolViolationMIDLimit(t *testing.T) {
	const limit = 3
	assoc := createTestAssociationWithOptions(t, Config{}, WithMaxReassemblyQueueEntries(limit))
	assoc.useInterleaving = true
	assoc.payloadQueue.init(0)
	assoc.setState(established)

	for i := range limit {
		packets := assoc.handleData(&chunkPayloadData{
			iData:                  true,
			messageIdentifier:      uint32(i), //nolint:gosec // bounded by limit
			fragmentSequenceNumber: 0,
			beginningFragment:      true,
			tsn:                    uint32(i + 1), //nolint:gosec // bounded by limit
			streamIdentifier:       1,
			payloadType:            PayloadTypeWebRTCBinary,
		})
		require.Nil(t, packets)
		require.False(t, assoc.willSendAbort, "association should remain open below the MID limit")
	}

	packets := assoc.handleData(&chunkPayloadData{
		iData:                  true,
		messageIdentifier:      limit,
		fragmentSequenceNumber: 0,
		beginningFragment:      true,
		tsn:                    limit + 1,
		streamIdentifier:       1,
		payloadType:            PayloadTypeWebRTCBinary,
	})
	require.Nil(t, packets)
	require.True(t, assoc.willSendAbort, "association should abort on a new MID over the limit")

	cause, ok := assoc.willSendAbortCause.(*errorCauseProtocolViolation)
	require.True(t, ok, "abort cause should be a protocol violation")
	assert.Equal(t, errReassemblyQueueMIDLimitExceeded.Error(), string(cause.additionalInformation))
}

func TestAssociationInterleavingMIDLimitDisabledByDefault(t *testing.T) {
	const oldLimit = 3
	assoc := createTestAssociation(t, Config{})
	assoc.useInterleaving = true
	assoc.payloadQueue.init(0)
	assoc.setState(established)

	for i := range oldLimit + 1 {
		packets := assoc.handleData(&chunkPayloadData{
			iData:                  true,
			messageIdentifier:      uint32(i), //nolint:gosec // bounded by oldLimit
			fragmentSequenceNumber: 0,
			beginningFragment:      true,
			tsn:                    uint32(i + 1), //nolint:gosec // bounded by oldLimit
			streamIdentifier:       1,
			payloadType:            PayloadTypeWebRTCBinary,
		})
		require.Nil(t, packets)
		require.False(t, assoc.willSendAbort, "association should not abort when the MID limit is disabled")
	}
}

func TestAssociationDataReassemblyLimitProtocolViolation(t *testing.T) {
	const limit = 3
	assoc := createTestAssociationWithOptions(t, Config{}, WithMaxReassemblyQueueEntries(limit))
	assoc.payloadQueue.init(0)
	assoc.setState(established)

	for i := range limit {
		packets := assoc.handleData(&chunkPayloadData{
			streamSequenceNumber: uint16(i), //nolint:gosec // bounded by limit
			beginningFragment:    true,
			tsn:                  uint32(i + 1), //nolint:gosec // bounded by limit
			streamIdentifier:     1,
			payloadType:          PayloadTypeWebRTCBinary,
		})
		require.Nil(t, packets)
		require.False(t, assoc.willSendAbort, "association should remain open below the DATA limit")
	}

	packets := assoc.handleData(&chunkPayloadData{
		streamSequenceNumber: limit,
		beginningFragment:    true,
		tsn:                  limit + 1,
		streamIdentifier:     1,
		payloadType:          PayloadTypeWebRTCBinary,
	})
	require.Nil(t, packets)
	require.True(t, assoc.willSendAbort, "association should abort on a new DATA entry over the limit")

	cause, ok := assoc.willSendAbortCause.(*errorCauseProtocolViolation)
	require.True(t, ok, "abort cause should be a protocol violation")
	assert.Equal(t, errReassemblyQueueLimitExceeded.Error(), string(cause.additionalInformation))
}

func TestAssocReliable(t *testing.T) { //nolint:maintidx
	// sbuf - small enough not to be fragmented
	//        large enough not to be bundled
	sbuf := make([]byte, 1000)
	for i := range sbuf {
		sbuf[i] = byte(i & 0xff)
	}
	rand.Shuffle(len(sbuf), func(i, j int) { sbuf[i], sbuf[j] = sbuf[j], sbuf[i] })

	// sbufL - large enough to be fragmented into two chunks and each chunks are
	//        large enough not to be bundled
	sbufL := make([]byte, 2000)
	for i := range sbufL {
		sbufL[i] = byte(i & 0xff)
	}
	rand.Shuffle(len(sbufL), func(i, j int) { sbufL[i], sbufL[j] = sbufL[j], sbufL[i] })

	t.Run("Simple", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 1
		const msg = "ABC"
		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
		assert.NoError(t, err, "failed to create associations")

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		assert.Equal(t, 0, a0.BufferedAmount(), "incorrect bufferedAmount")

		n, err := s0.WriteSCTP([]byte(msg), PayloadTypeWebRTCBinary)
		assert.NoError(t, err)
		assert.Equal(t, len(msg), n, "unexpected length of received data")
		assert.Equal(t, len(msg), a0.BufferedAmount(), "incorrect bufferedAmount")

		flushBuffers(br, a0, a1)

		buf := make([]byte, 32)
		n, ppi, err := s1.ReadSCTP(buf)
		assert.NoError(t, err, "ReadSCTP failed")

		assert.Equal(t, n, len(msg), "unexpected length of received data")
		assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

		assert.False(t, s0.reassemblyQueue.isReadable(), "should no longer be readable")
		assert.Equal(t, 0, a0.BufferedAmount(), "incorrect bufferedAmount")

		closeAssociationPair(br, a0, a1)
	})

	t.Run("ReadDeadline", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 1
		const msg = "ABC"
		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
		assert.NoError(t, err, "failed to create associations")

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		assert.Equal(t, 0, a0.BufferedAmount(), "incorrect bufferedAmount")

		assert.NoError(t, s1.SetReadDeadline(time.Now().Add(time.Millisecond)), "failed to set read deadline")
		buf := make([]byte, 32)
		// First fails
		n, ppi, err := s1.ReadSCTP(buf)
		assert.Equal(t, 0, n)
		assert.Equal(t, PayloadProtocolIdentifier(0), ppi)
		assert.True(t, errors.Is(err, os.ErrDeadlineExceeded))
		// Second too
		n, ppi, err = s1.ReadSCTP(buf)
		assert.Equal(t, 0, n)
		assert.Equal(t, PayloadProtocolIdentifier(0), ppi)
		assert.True(t, errors.Is(err, os.ErrDeadlineExceeded))
		assert.NoError(t, s1.SetReadDeadline(time.Time{}), "failed to disable read deadline")

		n, err = s0.WriteSCTP([]byte(msg), PayloadTypeWebRTCBinary)
		assert.NoError(t, err)

		assert.Equal(t, len(msg), n, "unexpected length of received data")
		assert.Equal(t, len(msg), a0.BufferedAmount(), "incorrect bufferedAmount")

		flushBuffers(br, a0, a1)

		n, ppi, err = s1.ReadSCTP(buf)
		assert.NoError(t, err, "ReadSCTP failed")

		assert.Equal(t, n, len(msg), "unexpected length of received data")
		assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

		closeAssociationPair(br, a0, a1)
	})

	t.Run("ordered reordered", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 2
		var n int
		var ppi PayloadProtocolIdentifier
		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
		assert.NoError(t, err, "failed to create associations")

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		binary.BigEndian.PutUint32(sbuf, 0)
		n, err = s0.WriteSCTP(sbuf, PayloadTypeWebRTCBinary)
		assert.NoError(t, err, "WriteSCTP failed")
		assert.Equal(t, n, len(sbuf), "unexpected length of received data")

		binary.BigEndian.PutUint32(sbuf, 1)
		n, err = s0.WriteSCTP(sbuf, PayloadTypeWebRTCBinary)
		assert.NoError(t, err, "WriteSCTP failed")
		assert.Equal(t, n, len(sbuf), "unexpected length of received data")

		time.Sleep(10 * time.Millisecond)
		err = br.Reorder(0)
		assert.NoError(t, err, "reorder failed")
		br.Process()

		buf := make([]byte, 2000)

		n, ppi, err = s1.ReadSCTP(buf)
		assert.NoError(t, err, "ReadSCTP failed")

		assert.Equal(t, n, len(sbuf), "unexpected length of received data")
		assert.Equal(t, uint32(0), binary.BigEndian.Uint32(buf[:n]), "unexpected received data")
		assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

		n, ppi, err = s1.ReadSCTP(buf)
		assert.NoError(t, err, "ReadSCTP failed")

		assert.Equal(t, n, len(sbuf), "unexpected length of received data")
		assert.Equal(t, uint32(1), binary.BigEndian.Uint32(buf[:n]), "unexpected received data")
		assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

		br.Process()
		assert.False(t, s0.reassemblyQueue.isReadable(), "should no longer be readable")
		closeAssociationPair(br, a0, a1)
	})

	t.Run("ordered fragmented then defragmented", func(t *testing.T) { // nolint:dupl
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 3
		var n int
		var ppi PayloadProtocolIdentifier
		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
		assert.NoError(t, err, "failed to create associations")

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		s0.SetReliabilityParams(false, ReliabilityTypeReliable, 0)
		s1.SetReliabilityParams(false, ReliabilityTypeReliable, 0)

		n, err = s0.WriteSCTP(sbufL, PayloadTypeWebRTCBinary)
		assert.NoError(t, err, "WriteSCTP failed")
		assert.Equal(t, n, len(sbufL), "unexpected length of received data")

		rbuf := make([]byte, 2000)
		flushBuffers(br, a0, a1)

		n, ppi, err = s1.ReadSCTP(rbuf)
		assert.NoError(t, err, "ReadSCTP failed")

		assert.Equal(t, n, len(sbufL), "unexpected length of received data")
		assert.Equal(t, sbufL, rbuf[:n], "unexpected received data")
		assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

		br.Process()
		assert.False(t, s0.reassemblyQueue.isReadable(), "should no longer be readable")
		closeAssociationPair(br, a0, a1)
	})

	t.Run("unordered fragmented then defragmented", func(t *testing.T) { // nolint:dupl
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 4
		var n int
		var ppi PayloadProtocolIdentifier
		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
		assert.NoError(t, err, "failed to create associations")

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		s0.SetReliabilityParams(true, ReliabilityTypeReliable, 0)
		s1.SetReliabilityParams(true, ReliabilityTypeReliable, 0)

		n, err = s0.WriteSCTP(sbufL, PayloadTypeWebRTCBinary)
		assert.NoError(t, err, "WriteSCTP failed")
		assert.Equal(t, n, len(sbufL), "unexpected length of received data")

		rbuf := make([]byte, 2000)
		flushBuffers(br, a0, a1)

		n, ppi, err = s1.ReadSCTP(rbuf)
		assert.NoError(t, err, "ReadSCTP failed")

		assert.Equal(t, n, len(sbufL), "unexpected length of received data")
		assert.Equal(t, sbufL, rbuf[:n], "unexpected received data")
		assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

		br.Process()
		assert.False(t, s0.reassemblyQueue.isReadable(), "should no longer be readable")
		closeAssociationPair(br, a0, a1)
	})

	t.Run("unordered reordered", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 5
		var n int
		var ppi PayloadProtocolIdentifier
		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
		assert.NoError(t, err, "failed to create associations")

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		s0.SetReliabilityParams(true, ReliabilityTypeReliable, 0)
		s1.SetReliabilityParams(true, ReliabilityTypeReliable, 0)

		br.ReorderNextNWrites(0, 2)

		binary.BigEndian.PutUint32(sbuf, 0)
		n, err = s0.WriteSCTP(sbuf, PayloadTypeWebRTCBinary)
		assert.NoError(t, err, "WriteSCTP failed")
		assert.Equal(t, n, len(sbuf), "unexpected length of received data")

		binary.BigEndian.PutUint32(sbuf, 1)
		n, err = s0.WriteSCTP(sbuf, PayloadTypeWebRTCBinary)
		assert.NoError(t, err, "WriteSCTP failed")
		assert.Equal(t, n, len(sbuf), "unexpected length of received data")

		buf := make([]byte, 2000)
		flushBuffers(br, a0, a1)

		n, ppi, err = s1.ReadSCTP(buf)
		assert.NoError(t, err, "ReadSCTP failed")

		assert.Equal(t, n, len(sbuf), "unexpected length of received data")
		assert.Equal(t, uint32(1), binary.BigEndian.Uint32(buf[:n]), "unexpected received data")
		assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

		br.Process()

		n, ppi, err = s1.ReadSCTP(buf)
		assert.NoError(t, err, "ReadSCTP failed")

		assert.Equal(t, n, len(sbuf), "unexpected length of received data")
		assert.Equal(t, uint32(0), binary.BigEndian.Uint32(buf[:n]), "unexpected received data")
		assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

		br.Process()
		assert.False(t, s0.reassemblyQueue.isReadable(), "should no longer be readable")
		closeAssociationPair(br, a0, a1)
	})

	t.Run("retransmission", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 6
		const msg1 = "ABC"
		const msg2 = "DEFG"
		var n int
		var ppi PayloadProtocolIdentifier
		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
		assert.NoError(t, err, "failed to create associations")

		// lock RTO value at 100 [msec]
		a0.rtoMgr.setRTO(100.0, true)

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		n, err = s0.WriteSCTP([]byte(msg1), PayloadTypeWebRTCBinary)
		assert.NoError(t, err, "WriteSCTP failed")
		assert.Equal(t, n, len(msg1), "unexpected length of received data")
		n, err = s0.WriteSCTP([]byte(msg2), PayloadTypeWebRTCBinary)
		assert.NoError(t, err, "WriteSCTP failed")
		assert.Equal(t, n, len(msg2), "unexpected length of received data")

		br.Drop(0, 0, 1) // drop the first packet (second one should be sacked)

		// process packets for 200 msec
		for range 20 {
			br.Tick()
			time.Sleep(10 * time.Millisecond)
		}

		buf := make([]byte, 32)

		n, ppi, err = s1.ReadSCTP(buf)
		assert.NoError(t, err, "ReadSCTP failed")

		assert.Equal(t, n, len(msg1), "unexpected length of received data")
		assert.Equal(t, msg1, string(buf[:n]), "unexpected received data")
		assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

		n, ppi, err = s1.ReadSCTP(buf)
		assert.NoError(t, err, "ReadSCTP failed")

		assert.Equal(t, n, len(msg2), "unexpected length of received data")
		assert.Equal(t, msg2, string(buf[:n]), "unexpected received data")
		assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

		br.Process()
		assert.False(t, s0.reassemblyQueue.isReadable(), "should no longer be readable")
		closeAssociationPair(br, a0, a1)
	})

	t.Run("short buffer", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 1
		const msg = "Hello"
		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
		assert.NoError(t, err, "failed to create associations")

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		assert.Equal(t, 0, a0.BufferedAmount(), "incorrect bufferedAmount")

		n, err := s0.WriteSCTP([]byte(msg), PayloadTypeWebRTCBinary)
		assert.NoError(t, err)
		assert.Equal(t, len(msg), n, "unexpected length of received data")
		assert.Equal(t, len(msg), a0.BufferedAmount(), "incorrect bufferedAmount")

		flushBuffers(br, a0, a1)

		buf := make([]byte, 3)
		n, ppi, err := s1.ReadSCTP(buf)
		assert.Equal(t, err, io.ErrShortBuffer, "expected error to be io.ErrShortBuffer")
		assert.Equal(t, n, 5, "unexpected length of received data")
		assert.Equal(t, ppi, PayloadProtocolIdentifier(0), "unexpected ppi")

		assert.False(t, s0.reassemblyQueue.isReadable(), "should no longer be readable")
		assert.Equal(t, 0, a0.BufferedAmount(), "incorrect bufferedAmount")

		closeAssociationPair(br, a0, a1)
	})
}

func TestAssocUnreliable(t *testing.T) { //nolint:maintidx
	const fragmentedMessageSize = 2000
	// sbuf1, sbuf2:
	//    large enough to be fragmented into two chunks and each chunks are
	//    large enough not to be bundled
	sbuf1 := make([]byte, fragmentedMessageSize)
	sbuf2 := make([]byte, fragmentedMessageSize)
	for i := range sbuf1 {
		sbuf1[i] = byte(i & 0xff)
	}
	rand.Shuffle(len(sbuf1), func(i, j int) { sbuf1[i], sbuf1[j] = sbuf1[j], sbuf1[i] })
	for i := range sbuf2 {
		sbuf2[i] = byte(i & 0xff)
	}
	rand.Shuffle(len(sbuf2), func(i, j int) { sbuf2[i], sbuf2[j] = sbuf2[j], sbuf2[i] })

	// sbuf - small enough not to be fragmented
	//        large enough not to be bundled
	sbuf := make([]byte, 1000)
	for i := range sbuf {
		sbuf[i] = byte(i & 0xff)
	}
	rand.Shuffle(len(sbuf), func(i, j int) { sbuf[i], sbuf[j] = sbuf[j], sbuf[i] })

	t.Run("Rexmit ordered no fragment", func(t *testing.T) { // nolint:dupl
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 1
		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
		assert.NoError(t, err, "failed to create associations")

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		// When we set the reliability value to 0 [times], then it will cause
		// the chunk to be abandoned immediately after the first transmission.
		s0.SetReliabilityParams(false, ReliabilityTypeRexmit, 0)
		s1.SetReliabilityParams(false, ReliabilityTypeRexmit, 0) // doesn't matter

		br.DropNextNWrites(0, 1) // drop the first packet (second one should be sacked)

		var n int
		binary.BigEndian.PutUint32(sbuf, uint32(0))
		n, err = s0.WriteSCTP(sbuf, PayloadTypeWebRTCBinary)
		assert.NoError(t, err)
		assert.Equal(t, len(sbuf), n, "unexpected length of written data")

		binary.BigEndian.PutUint32(sbuf, uint32(1))
		n, err = s0.WriteSCTP(sbuf, PayloadTypeWebRTCBinary)
		assert.NoError(t, err)
		assert.Equal(t, len(sbuf), n, "unexpected length of written data")

		flushBuffers(br, a0, a1)

		buf := make([]byte, 2000)
		n, ppi, err := s1.ReadSCTP(buf)
		assert.NoError(t, err, "ReadSCTP failed")

		// should receive the second one only
		assert.Equal(t, len(sbuf), n, "unexpected length of written data")
		assert.Equal(t, uint32(1), binary.BigEndian.Uint32(buf[:n]), "unexpected received data")
		assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

		br.Process()
		assert.False(t, s0.reassemblyQueue.isReadable(), "should no longer be readable")
		closeAssociationPair(br, a0, a1)
	})

	t.Run("Rexmit ordered fragments", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 1
		const receiveBufferSize = 8192
		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, receiveBufferSize)
		require.NoError(t, err, "failed to create associations")
		defer closeAssociationPair(br, a0, a1)

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		require.NoError(t, err, "failed to establish session pair")

		// lock RTO value at 100 [msec]
		a0.rtoMgr.setRTO(100.0, true)

		// When we set the reliability value to 0 [times], then it will cause
		// the chunk to be abandoned immediately after the first transmission.
		s0.SetReliabilityParams(false, ReliabilityTypeRexmit, 0)
		s1.SetReliabilityParams(true, ReliabilityTypeReliable, 0)

		br.DropNextNWrites(0, 1) // drop the first fragment of the first chunk (second chunk should be sacked)

		var n int
		n, err = s0.WriteSCTP(sbuf1, PayloadTypeWebRTCBinary)
		assert.NoError(t, err)
		assert.Equal(t, len(sbuf1), n, "unexpected length of written data")

		n, err = s0.WriteSCTP(sbuf2, PayloadTypeWebRTCBinary)
		assert.NoError(t, err)
		assert.Equal(t, len(sbuf2), n, "unexpected length of written data")

		flushBuffers(br, a0, a1)
		assert.Equal(t, uint32(receiveBufferSize-fragmentedMessageSize), a0.RWND(), "abandoned fragments should not occupy receive-window credit")

		rbuf := make([]byte, 2000)
		require.NoError(t, s1.SetReadDeadline(time.Now().Add(time.Second)))
		n, ppi, err := s1.ReadSCTP(rbuf)
		require.NoError(t, err, "ReadSCTP failed")

		// should receive the second one only
		assert.Equal(t, sbuf2, rbuf[:n], "unexpected received data")
		assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

		assert.Zero(t, s1.getNumBytesInReassemblyQueue())
	})

	t.Run("Rexmit unordered no fragment", func(t *testing.T) { // nolint:dupl
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 2
		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
		assert.NoError(t, err, "failed to create associations")

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		// When we set the reliability value to 0 [times], then it will cause
		// the chunk to be abandoned immediately after the first transmission.
		s0.SetReliabilityParams(true, ReliabilityTypeRexmit, 0)
		s1.SetReliabilityParams(true, ReliabilityTypeRexmit, 0) // doesn't matter

		br.DropNextNWrites(0, 1) // drop the first packet (second one should be sacked)

		var n int
		binary.BigEndian.PutUint32(sbuf, uint32(0))
		n, err = s0.WriteSCTP(sbuf, PayloadTypeWebRTCBinary)
		assert.NoError(t, err)
		assert.Equal(t, len(sbuf), n, "unexpected length of written data")

		binary.BigEndian.PutUint32(sbuf, uint32(1))
		n, err = s0.WriteSCTP(sbuf, PayloadTypeWebRTCBinary)
		assert.NoError(t, err)
		assert.Equal(t, len(sbuf), n, "unexpected length of written data")

		flushBuffers(br, a0, a1)

		buf := make([]byte, 2000)
		n, ppi, err := s1.ReadSCTP(buf)
		assert.NoError(t, err, "ReadSCTP failed")

		// should receive the second one only
		assert.Equal(t, len(sbuf), n, "unexpected length of written data")
		assert.Equal(t, uint32(1), binary.BigEndian.Uint32(buf[:n]), "unexpected received data")
		assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

		br.Process()
		assert.False(t, s0.reassemblyQueue.isReadable(), "should no longer be readable")
		closeAssociationPair(br, a0, a1)
	})

	t.Run("Rexmit unordered fragments", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 1
		const receiveBufferSize = 8192
		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, receiveBufferSize)
		require.NoError(t, err, "failed to create associations")
		defer closeAssociationPair(br, a0, a1)

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		require.NoError(t, err, "failed to establish session pair")

		// When we set the reliability value to 0 [times], then it will cause
		// the chunk to be abandoned immediately after the first transmission.
		s0.SetReliabilityParams(true, ReliabilityTypeRexmit, 0)
		s1.SetReliabilityParams(false, ReliabilityTypeReliable, 0)

		br.DropNextNWrites(0, 1)

		var n int
		n, err = s0.WriteSCTP(sbuf1, PayloadTypeWebRTCBinary)
		assert.NoError(t, err)
		assert.Equal(t, len(sbuf1), n, "unexpected length of written data")

		n, err = s0.WriteSCTP(sbuf2, PayloadTypeWebRTCBinary)
		assert.NoError(t, err)
		assert.Equal(t, len(sbuf2), n, "unexpected length of written data")

		flushBuffers(br, a0, a1)
		assert.Equal(t, uint32(receiveBufferSize-fragmentedMessageSize), a0.RWND(), "abandoned fragments should not occupy receive-window credit")

		rbuf := make([]byte, 2000)
		require.NoError(t, s1.SetReadDeadline(time.Now().Add(time.Second)))
		n, ppi, err := s1.ReadSCTP(rbuf)
		require.NoError(t, err, "ReadSCTP failed")

		// should receive the second one only
		assert.Equal(t, sbuf2, rbuf[:n], "unexpected received data")
		assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

		assert.Zero(t, s1.getNumBytesInReassemblyQueue())
	})

	t.Run("Timed ordered", func(t *testing.T) { // nolint:dupl
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 3
		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
		assert.NoError(t, err, "failed to create associations")

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		// When we set the reliability value to 0 [msec], then it will cause
		// the chunk to be abandoned immediately after the first transmission.
		s0.SetReliabilityParams(false, ReliabilityTypeTimed, 0)
		s1.SetReliabilityParams(false, ReliabilityTypeTimed, 0) // doesn't matter

		br.DropNextNWrites(0, 1) // drop the first packet (second one should be sacked)

		var n int
		binary.BigEndian.PutUint32(sbuf, uint32(0))
		n, err = s0.WriteSCTP(sbuf, PayloadTypeWebRTCBinary)
		assert.NoError(t, err)
		assert.Equal(t, len(sbuf), n, "unexpected length of written data")

		binary.BigEndian.PutUint32(sbuf, uint32(1))
		n, err = s0.WriteSCTP(sbuf, PayloadTypeWebRTCBinary)
		assert.NoError(t, err)
		assert.Equal(t, len(sbuf), n, "unexpected length of written data")

		// br.Drop(0, 0, 1) // drop the first packet (second one should be sacked)
		flushBuffers(br, a0, a1)

		buf := make([]byte, 2000)
		n, ppi, err := s1.ReadSCTP(buf)
		assert.NoError(t, err, "ReadSCTP failed")

		// should receive the second one only
		assert.Equal(t, len(sbuf), n, "unexpected length of written data")
		assert.Equal(t, uint32(1), binary.BigEndian.Uint32(buf[:n]), "unexpected received data")
		assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

		br.Process()
		assert.False(t, s0.reassemblyQueue.isReadable(), "should no longer be readable")
		closeAssociationPair(br, a0, a1)
	})

	t.Run("Timed unordered", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 3
		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
		assert.NoError(t, err, "failed to create associations")

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		// When we set the reliability value to 0 [msec], then it will cause
		// the chunk to be abandoned immediately after the first transmission.
		s0.SetReliabilityParams(true, ReliabilityTypeTimed, 0)
		s1.SetReliabilityParams(true, ReliabilityTypeTimed, 0) // doesn't matter

		br.DropNextNWrites(0, 1) // drop the first packet (second one should be sacked)

		var n int
		binary.BigEndian.PutUint32(sbuf, uint32(0))
		n, err = s0.WriteSCTP(sbuf, PayloadTypeWebRTCBinary)
		assert.NoError(t, err)
		assert.Equal(t, len(sbuf), n, "unexpected length of written data")

		binary.BigEndian.PutUint32(sbuf, uint32(1))
		n, err = s0.WriteSCTP(sbuf, PayloadTypeWebRTCBinary)
		assert.NoError(t, err)
		assert.Equal(t, len(sbuf), n, "unexpected length of written data")

		flushBuffers(br, a0, a1)

		buf := make([]byte, 2000)
		n, ppi, err := s1.ReadSCTP(buf)
		assert.NoError(t, err, "ReadSCTP failed")

		// should receive the second one only
		assert.Equal(t, len(sbuf), n, "unexpected length of written data")
		assert.Equal(t, uint32(1), binary.BigEndian.Uint32(buf[:n]), "unexpected received data")
		assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

		br.Process()
		assert.False(t, s0.reassemblyQueue.isReadable(), "should no longer be readable")
		assert.Equal(t, 0, len(s0.reassemblyQueue.unordered), "should be nothing in the unordered queue")
		assert.Equal(t, 0, len(s0.reassemblyQueue.unorderedChunks), "should be nothing in the unorderedChunks list")
		closeAssociationPair(br, a0, a1)
	})
}

// This test ensures that verification tag is set to 0 for all INIT packets.
// A test for this PR https://github.com/pion/sctp/pull/341
// We drop the first INIT ACK, and we expect the verification tag to be 0 on
// retransmission.
// maxRetransmits=N must allow N retransmissions: RFC 7496 Section 3.1 abandons
// a message only when a retransmission "would exceed the provided limit", and
// RFC 8832 Section 5.1 says messages "will not be retransmitted more times than
// specified in the Reliability Parameter".
func TestAssocUnreliableRexmitLimit(t *testing.T) {
	for _, tc := range []struct {
		limit     uint32
		drops     int
		sends     int
		delivered bool
	}{
		{limit: 0, drops: 0, sends: 1, delivered: true},
		{limit: 0, drops: 1, sends: 1, delivered: false},
		{limit: 1, drops: 1, sends: 2, delivered: true},
		{limit: 1, drops: 2, sends: 2, delivered: false},
		{limit: 2, drops: 2, sends: 3, delivered: true},
		{limit: 2, drops: 3, sends: 3, delivered: false},
	} {
		t.Run(fmt.Sprintf("limit %d drops %d", tc.limit, tc.drops), func(t *testing.T) {
			sends, delivered := runRexmitLimit(t, tc.limit, tc.drops)
			assert.Equal(t, tc.sends, sends, "unexpected number of transmissions")
			assert.Equal(t, tc.delivered, delivered, "unexpected delivery")
		})
	}
}

// runRexmitLimit writes one message on an unordered stream limited to limit
// retransmissions, discards the first drops copies of it on the wire, and
// reports how many copies were sent and whether the message was delivered.
func runRexmitLimit(t *testing.T, limit uint32, drops int) (int, bool) { //nolint:cyclop
	t.Helper()

	lim := test.TimeOut(time.Second * 10)
	defer lim.Stop()

	br := test.NewBridge()

	a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
	assert.NoError(t, err, "failed to create associations")

	s0, s1, err := establishSessionPair(br, a0, a1, 1)
	assert.NoError(t, err, "failed to establish session pair")
	defer closeAssociationPair(br, a0, a1)

	// Keep the T3-rtx retransmissions well inside the observation window.
	a0.rtoMgr.setRTO(50.0, true)

	s0.SetReliabilityParams(true, ReliabilityTypeRexmit, limit)

	const msgSize = 1000
	var (
		mu        sync.Mutex
		target    uint32
		hasTarget bool
		sends     int
	)
	br.Filter(0, func(raw []byte) bool {
		p := &packet{}
		if p.unmarshal(true, raw) != nil {
			return true
		}

		mu.Lock()
		defer mu.Unlock()

		for _, c := range p.chunks {
			data, ok := c.(*chunkPayloadData)
			if !ok || len(data.userData) != msgSize {
				continue
			}
			if !hasTarget {
				target, hasTarget = data.tsn, true
			}
			if data.tsn == target {
				sends++

				return sends > drops
			}
		}

		return true
	})
	countSends := func() int {
		mu.Lock()
		defer mu.Unlock()

		return sends
	}

	var delivered atomic.Int32
	go func() {
		buf := make([]byte, 2000)
		for {
			n, _, readErr := s1.ReadSCTP(buf)
			if readErr != nil {
				return
			}
			if n == msgSize {
				delivered.Add(1)
			}
		}
	}()

	_, err = s0.WriteSCTP(make([]byte, msgSize), PayloadTypeWebRTCBinary)
	assert.NoError(t, err)
	for countSends() == 0 {
		br.Tick()
		time.Sleep(time.Millisecond)
	}

	// Followers, sent after the message, make the receiver report the gap.
	for range 4 {
		_, err = s0.WriteSCTP(make([]byte, 10), PayloadTypeWebRTCBinary)
		assert.NoError(t, err)
	}

	// Long enough for every allowed retransmission, and for one more to show.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		br.Tick()
		time.Sleep(time.Millisecond)
	}

	return countSends(), delivered.Load() == 1
}

func TestAssocZeroRetransmitKeepsDelayedInitial(t *testing.T) { //nolint:cyclop
	for _, interleaving := range []bool{false, true} {
		for _, size := range []int{1000, 2000} {
			t.Run(fmt.Sprintf("interleaving=%t/bytes=%d", interleaving, size), func(t *testing.T) {
				br := test.NewBridge()
				a0, a1, err := createNewAssociationPairWithInterleaving(br, ackModeNoDelay, 0, interleaving, interleaving)
				require.NoError(t, err)
				defer closeAssociationPair(br, a0, a1)
				s0, s1, err := establishSessionPair(br, a0, a1, 1)
				require.NoError(t, err)
				s0.SetReliabilityParams(false, ReliabilityTypeRexmit, 0)
				// Isolate initial abandonment from RACK's independent early-loss
				// declaration on a sub-millisecond in-memory path.
				a0.lock.Lock()
				a0.rackReorderingSeen = true
				a0.rackReoWnd = 100 * time.Millisecond
				a0.rack.rackReoWndFloor = 100 * time.Millisecond
				a0.srtt.Store(a0.rtoMgr.setNewRTT(400))
				a0.lock.Unlock()

				var mu sync.Mutex
				var held []byte
				released := false
				forwardCount := 0
				var gapAck atomic.Bool
				br.Filter(0, func(raw []byte) bool {
					p := &packet{}
					if p.unmarshal(true, raw) != nil {
						return true
					}
					mu.Lock()
					defer mu.Unlock()
					for _, c := range p.chunks {
						switch c := c.(type) {
						case *chunkForwardTSN, *chunkIForwardTSN:
							forwardCount++
						case *chunkPayloadData:
							if !released && c.beginningFragment && len(c.userData) > 0 && c.userData[0] == 0xa1 {
								held = append([]byte(nil), raw...)

								return false
							}
						}
					}

					return true
				})
				br.Filter(1, func(raw []byte) bool {
					p := &packet{}
					if p.unmarshal(true, raw) == nil {
						for _, c := range p.chunks {
							if sack, ok := c.(*chunkSelectiveAck); ok && len(sack.gapAckBlocks) > 0 {
								gapAck.Store(true)
							}
						}
					}

					return true
				})
				payload := bytes.Repeat([]byte{0xa1}, size)
				tail := bytes.Repeat([]byte{0xb2}, 64)
				_, err = s0.WriteSCTP(payload, PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				require.Eventually(t, func() bool {
					br.Tick()
					mu.Lock()
					defer mu.Unlock()

					return len(held) > 0
				}, time.Second, time.Millisecond)
				_, err = s0.WriteSCTP(tail, PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				require.Eventually(t, func() bool {
					br.Tick()

					return gapAck.Load()
				}, time.Second, time.Millisecond)
				// Let the sender process the gap ACK without declaring a loss:
				// at most two later DATA chunks, below the fast-retry threshold.
				for range 20 {
					br.Tick()
					time.Sleep(time.Millisecond)
				}
				mu.Lock()
				initial, forwarded := held, forwardCount
				released = true
				mu.Unlock()
				require.NotEmpty(t, initial)
				require.Zero(t, forwarded, "initial DATA must not be skipped by Forward-TSN before a retry is needed")
				require.True(t, br.Push(initial, 0))
				received := readPartialReliabilityMessages(t, br, s1, 2)
				require.Equal(t, [][]byte{payload, tail}, received)
			})
		}
	}
}

func TestAssocTimedLifetimeSurvivesRetryAndReleasesOrderedTail(t *testing.T) {
	for _, interleaving := range []bool{false, true} {
		for _, size := range []int{1000, 2000} {
			t.Run(fmt.Sprintf("interleaving=%t/bytes=%d", interleaving, size), func(t *testing.T) {
				br := test.NewBridge()
				a0, a1, err := createNewAssociationPairWithInterleaving(br, ackModeNoDelay, 0, interleaving, interleaving)
				require.NoError(t, err)
				defer closeAssociationPair(br, a0, a1)
				s0, s1, err := establishSessionPair(br, a0, a1, 1)
				require.NoError(t, err)
				a0.rtoMgr.setRTO(50, true)
				const lifetimeMS uint32 = 120
				const lifetime = time.Duration(lifetimeMS) * time.Millisecond
				s0.SetReliabilityParams(false, ReliabilityTypeTimed, lifetimeMS)

				var mu sync.Mutex
				var sends []time.Time
				initialCopies := 0
				forwarded := false
				br.Filter(0, func(raw []byte) bool {
					p := &packet{}
					if p.unmarshal(true, raw) != nil {
						return true
					}
					mu.Lock()
					defer mu.Unlock()
					for _, c := range p.chunks {
						switch c := c.(type) {
						case *chunkForwardTSN, *chunkIForwardTSN:
							forwarded = true
						case *chunkPayloadData:
							if len(c.userData) > 0 && c.userData[0] == 0xa1 {
								sends = append(sends, time.Now())
								if c.beginningFragment {
									initialCopies++
								}

								return false
							}
						}
					}

					return true
				})
				_, err = s0.WriteSCTP(bytes.Repeat([]byte{0xa1}, size), PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				require.Eventually(t, func() bool {
					br.Tick()
					mu.Lock()
					defer mu.Unlock()

					return initialCopies >= 2
				}, time.Second, time.Millisecond, "test must exercise a retry before expiry")
				// Keep the policy unchanged. The later message is received and
				// gap-acknowledged, but ordered delivery waits for the lost head.
				// Expiry must release it without depending on another incoming ACK.
				tail := []byte("ordered tail after timed expiry")
				_, err = s0.WriteSCTP(tail, PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				require.Equal(t, [][]byte{tail}, readPartialReliabilityMessages(t, br, s1, 1))
				mu.Lock()
				first, last, sawForward := sends[0], sends[len(sends)-1], forwarded
				mu.Unlock()
				require.True(t, sawForward, "expired ordered message must advance Forward-TSN")
				require.Less(t, last.Sub(first), lifetime+20*time.Millisecond, "retry reset the message lifetime")
				require.Eventually(t, func() bool {
					br.Tick()

					return a0.BufferedAmount() == 0
				}, time.Second, time.Millisecond)
			})
		}
	}
}

func readPartialReliabilityMessages(t *testing.T, br *test.Bridge, stream *Stream, count int) [][]byte {
	t.Helper()
	type result struct {
		data []byte
		err  error
	}
	require.NoError(t, stream.SetReadDeadline(time.Now().Add(2*time.Second)))
	results := make(chan result, count)
	go func() {
		for range count {
			buf := make([]byte, 4096)
			n, _, err := stream.ReadSCTP(buf)
			results <- result{data: buf[:n], err: err}
			if err != nil {
				return
			}
		}
	}()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	var received [][]byte
	for len(received) < count {
		select {
		case value := <-results:
			require.NoError(t, value.err)
			received = append(received, value.data)
		case <-ticker.C:
			br.Tick()
		case <-timer.C:
			require.FailNow(t, "partial-reliability stream did not make progress")
		}
	}

	return received
}

func TestInitVerificationTagIsZero(t *testing.T) { //nolint:cyclop
	lim := test.TimeOut(time.Second * 10)
	defer lim.Stop()

	const si uint16 = 1
	const msg = "ABC"
	br := test.NewBridge()
	ackCount := 0
	recvBufSize := uint32(0)

	var a0, a1 *Association
	var err0, err1 error
	loggerFactory := logging.NewDefaultLoggerFactory()

	handshake0Ch := make(chan bool)
	handshake1Ch := make(chan bool)
	fatalChannel := make(chan error)

	fitlerFunc := func(pkt []byte) bool {
		t.Helper()

		packetData := packet{}

		assert.NoError(t, packetData.unmarshal(true, pkt))

		// Init chunk and Init Ack chunk are never bundled.
		if len(packetData.chunks) != 1 {
			return true
		}

		switch packetData.chunks[0].(type) {
		case *chunkInit:
			if packetData.verificationTag != 0 {
				// Even without this we will get WARNING:
				// failed validating packet init chunk expects a verification tag of 0 on the packet when out-of-the-blue
				// And the connection will fail silently.
				go func() {
					fatalChannel <- errors.New("verification tag should be 0 for Init chunk") //nolint:err113
				}()

				return false
			}
		// Drop the first two Init Ack chunk.
		case *chunkInitAck:
			ackCount++

			return ackCount > 2
		}

		return true
	}

	br.Filter(0, fitlerFunc)

	br.Filter(1, fitlerFunc)

	go func() {
		a0, err0 = Client(Config{
			Name:                 "a0",
			NetConn:              br.GetConn0(),
			MaxReceiveBufferSize: recvBufSize,
			LoggerFactory:        loggerFactory,
		})

		handshake0Ch <- true
	}()
	go func() {
		a1, err1 = Client(Config{
			Name:                 "a1",
			NetConn:              br.GetConn1(),
			MaxReceiveBufferSize: recvBufSize,
			LoggerFactory:        loggerFactory,
		})
		handshake1Ch <- true
	}()

	a0handshakeDone := false
	a1handshakeDone := false

loop1:
	for range int(1e3) {
		time.Sleep(10 * time.Millisecond)
		br.Tick()

		select {
		case a0handshakeDone = <-handshake0Ch:
			if a1handshakeDone {
				break loop1
			}
		case a1handshakeDone = <-handshake1Ch:
			if a0handshakeDone {
				break loop1
			}
		case err := <-fatalChannel:
			assert.Failf(t, "fatal error during handshake: %v", err.Error())
		default:
		}
	}

	assert.Equal(t, a0handshakeDone, true, "handshake failed e0")
	assert.Equal(t, a1handshakeDone, true, "handshake failed e1")

	assert.NoError(t, err0, "failed to create association a0")
	assert.NoError(t, err1, "failed to create association a1")

	a0.ackMode = ackModeNoDelay
	a1.ackMode = ackModeNoDelay

	s0, s1, err := establishSessionPair(br, a0, a1, si)
	assert.NoError(t, err, "failed to establish session pair")

	assert.Equal(t, 0, a0.BufferedAmount(), "incorrect bufferedAmount")

	n, err := s0.WriteSCTP([]byte(msg), PayloadTypeWebRTCBinary)
	assert.NoError(t, err)
	assert.Equal(t, len(msg), n, "unexpected length of received data")
	assert.Equal(t, len(msg), a0.BufferedAmount(), "incorrect bufferedAmount")

	flushBuffers(br, a0, a1)

	buf := make([]byte, 32)
	n, ppi, err := s1.ReadSCTP(buf)
	assert.NoError(t, err, "ReadSCTP failed")
	assert.Equal(t, n, len(msg), "unexpected length of received data")
	assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

	assert.False(t, s0.reassemblyQueue.isReadable(), "should no longer be readable")
	assert.Equal(t, 0, a0.BufferedAmount(), "incorrect bufferedAmount")

	closeAssociationPair(br, a0, a1)
}

func createTestAssociation(t *testing.T, cfg Config) *Association {
	t.Helper()

	return createTestAssociationWithOptions(t, cfg)
}

func createTestAssociationWithOptions(t *testing.T, cfg Config, opts ...AssociationOption) *Association {
	t.Helper()

	if cfg.NetConn == nil {
		cfg.NetConn = &dumbConn{}
	}
	if cfg.LoggerFactory == nil {
		cfg.LoggerFactory = logging.NewDefaultLoggerFactory()
	}

	serverOpts := make([]ServerOption, 0, len(opts)+1)
	serverOpts = append(serverOpts, cfg)
	for _, opt := range opts {
		serverOpts = append(serverOpts, opt)
	}

	a, err := createServerAssociation(serverOpts...)
	require.NoError(t, err)

	return a
}

func TestCreateForwardTSN(t *testing.T) {
	loggerFactory := logging.NewDefaultLoggerFactory()

	t.Run("forward one abandoned", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})

		assoc.cumulativeTSNAckPoint = 9
		assoc.advancedPeerTSNAckPoint = 10
		assoc.inflightQueue.pushNoCheck(&chunkPayloadData{
			beginningFragment:    true,
			endingFragment:       true,
			tsn:                  10,
			streamIdentifier:     1,
			streamSequenceNumber: 2,
			userData:             []byte("ABC"),
			nSent:                1,
			_abandoned:           true,
		})

		fwdtsn := assoc.createForwardTSN()

		assert.Equal(t, uint32(10), fwdtsn.newCumulativeTSN, "should be able to serialize")
		assert.Equal(t, 1, len(fwdtsn.streams), "there should be one stream")
		assert.Equal(t, uint16(1), fwdtsn.streams[0].identifier, "si should be 1")
		assert.Equal(t, uint16(2), fwdtsn.streams[0].sequence, "ssn should be 2")
	})

	t.Run("forward two abandoned with the same SI", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})

		assoc.cumulativeTSNAckPoint = 9
		assoc.advancedPeerTSNAckPoint = 12
		assoc.inflightQueue.pushNoCheck(&chunkPayloadData{
			beginningFragment:    true,
			endingFragment:       true,
			tsn:                  10,
			streamIdentifier:     1,
			streamSequenceNumber: 2,
			userData:             []byte("ABC"),
			nSent:                1,
			_abandoned:           true,
		})
		assoc.inflightQueue.pushNoCheck(&chunkPayloadData{
			beginningFragment:    true,
			endingFragment:       true,
			tsn:                  11,
			streamIdentifier:     1,
			streamSequenceNumber: 3,
			userData:             []byte("DEF"),
			nSent:                1,
			_abandoned:           true,
		})
		assoc.inflightQueue.pushNoCheck(&chunkPayloadData{
			beginningFragment:    true,
			endingFragment:       true,
			tsn:                  12,
			streamIdentifier:     2,
			streamSequenceNumber: 1,
			userData:             []byte("123"),
			nSent:                1,
			_abandoned:           true,
		})

		fwdtsn := assoc.createForwardTSN()

		assert.Equal(t, uint32(12), fwdtsn.newCumulativeTSN, "should be able to serialize")
		assert.Equal(t, 2, len(fwdtsn.streams), "there should be two stream")

		si1OK := false
		si2OK := false
		for _, s := range fwdtsn.streams {
			switch s.identifier {
			case 1:
				assert.Equal(t, uint16(3), s.sequence, "ssn should be 3")
				si1OK = true
			case 2:
				assert.Equal(t, uint16(1), s.sequence, "ssn should be 1")
				si2OK = true
			default:
				assert.Fail(t, "unexpected stream indentifier")
			}
		}
		assert.True(t, si1OK, "si=1 should be present")
		assert.True(t, si2OK, "si=2 should be present")
	})

	t.Run("omit unordered streams", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})

		assoc.cumulativeTSNAckPoint = 9
		assoc.advancedPeerTSNAckPoint = 10
		assoc.inflightQueue.pushNoCheck(&chunkPayloadData{
			unordered:            true,
			beginningFragment:    true,
			endingFragment:       true,
			tsn:                  10,
			streamIdentifier:     1,
			streamSequenceNumber: 42,
			_abandoned:           true,
			_allInflight:         true,
		})

		forwardTSN := assoc.createForwardTSN()

		assert.Equal(t, uint32(10), forwardTSN.newCumulativeTSN)
		assert.Empty(t, forwardTSN.streams, "unordered DATA has no valid stream sequence number")

		raw, err := forwardTSN.marshal()
		require.NoError(t, err)
		assert.Len(t, raw, 8, "a FORWARD TSN without ordered streams only contains its fixed fields")

		decoded := &chunkForwardTSN{}
		require.NoError(t, decoded.unmarshal(raw))
		assert.Equal(t, forwardTSN.newCumulativeTSN, decoded.newCumulativeTSN)
		assert.Empty(t, decoded.streams)
	})

	t.Run("omit unordered DATA sharing an ordered stream identifier", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})

		assoc.cumulativeTSNAckPoint = 9
		assoc.advancedPeerTSNAckPoint = 11
		assoc.inflightQueue.pushNoCheck(&chunkPayloadData{
			unordered:            true,
			beginningFragment:    true,
			endingFragment:       true,
			tsn:                  10,
			streamIdentifier:     1,
			streamSequenceNumber: 42,
			_abandoned:           true,
			_allInflight:         true,
		})
		assoc.inflightQueue.pushNoCheck(&chunkPayloadData{
			beginningFragment:    true,
			endingFragment:       true,
			tsn:                  11,
			streamIdentifier:     1,
			streamSequenceNumber: 3,
			_abandoned:           true,
			_allInflight:         true,
		})

		forwardTSN := assoc.createForwardTSN()

		require.Equal(t, []chunkForwardTSNStream{{identifier: 1, sequence: 3}}, forwardTSN.streams)
	})
}

func TestCreateIForwardTSN(t *testing.T) {
	loggerFactory := logging.NewDefaultLoggerFactory()

	t.Run("forward one ordered abandoned", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})

		assoc.cumulativeTSNAckPoint = 9
		assoc.advancedPeerTSNAckPoint = 10
		assoc.inflightQueue.pushNoCheck(&chunkPayloadData{
			iData:             true,
			beginningFragment: true,
			endingFragment:    true,
			tsn:               10,
			streamIdentifier:  1,
			messageIdentifier: 2,
			userData:          []byte("ABC"),
			nSent:             1,
			_abandoned:        true,
		})

		fwdtsn := assoc.createIForwardTSN()

		assert.Equal(t, uint32(10), fwdtsn.newCumulativeTSN, "should set new cumulative TSN")
		assert.Equal(t, []chunkIForwardTSNStream{{
			identifier:        1,
			unordered:         false,
			messageIdentifier: 2,
		}}, fwdtsn.streams, "should report the abandoned ordered MID")
	})

	t.Run("retain ordered and unordered I-FORWARD TSN entries", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})

		assoc.cumulativeTSNAckPoint = 9
		assoc.advancedPeerTSNAckPoint = 14
		assoc.inflightQueue.pushNoCheck(&chunkPayloadData{
			iData:             true,
			beginningFragment: true,
			endingFragment:    true,
			tsn:               10,
			streamIdentifier:  1,
			messageIdentifier: 2,
			userData:          []byte("A"),
			nSent:             1,
			_abandoned:        true,
		})
		assoc.inflightQueue.pushNoCheck(&chunkPayloadData{
			iData:             true,
			beginningFragment: true,
			endingFragment:    true,
			tsn:               11,
			streamIdentifier:  1,
			messageIdentifier: 4,
			userData:          []byte("B"),
			nSent:             1,
			_abandoned:        true,
		})
		assoc.inflightQueue.pushNoCheck(&chunkPayloadData{
			iData:             true,
			unordered:         true,
			beginningFragment: true,
			endingFragment:    true,
			tsn:               12,
			streamIdentifier:  1,
			messageIdentifier: 3,
			userData:          []byte("C"),
			nSent:             1,
			_abandoned:        true,
		})
		assoc.inflightQueue.pushNoCheck(&chunkPayloadData{
			iData:             true,
			unordered:         true,
			beginningFragment: true,
			endingFragment:    true,
			tsn:               13,
			streamIdentifier:  1,
			messageIdentifier: 5,
			userData:          []byte("D"),
			nSent:             1,
			_abandoned:        true,
		})
		assoc.inflightQueue.pushNoCheck(&chunkPayloadData{
			iData:             true,
			beginningFragment: true,
			endingFragment:    true,
			tsn:               14,
			streamIdentifier:  2,
			messageIdentifier: 1,
			userData:          []byte("E"),
			nSent:             1,
			_abandoned:        true,
		})

		fwdtsn := assoc.createIForwardTSN()

		assert.Equal(t, uint32(14), fwdtsn.newCumulativeTSN, "should set new cumulative TSN")
		// RFC 8260 gives I-FORWARD TSN entries an ordered flag, so the FORWARD TSN exclusion does not apply.
		assert.ElementsMatch(t, []chunkIForwardTSNStream{
			{
				identifier:        1,
				unordered:         false,
				messageIdentifier: 4,
			},
			{
				identifier:        1,
				unordered:         true,
				messageIdentifier: 5,
			},
			{
				identifier:        2,
				unordered:         false,
				messageIdentifier: 1,
			},
		}, fwdtsn.streams, "should report the highest MID per stream and ordering")
	})
}

func TestAssociationForwardTSNBeforeStreamData(t *testing.T) {
	for _, tc := range []struct {
		name         string
		interleaving bool
	}{
		{name: "DATA"},
		{name: "I-DATA", interleaving: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lim := test.TimeOut(10 * time.Second)
			defer lim.Stop()

			br := test.NewBridge()
			sender, receiver, err := createNewAssociationPairWithInterleaving(br, ackModeNoDelay, 0, tc.interleaving, tc.interleaving)
			require.NoError(t, err)
			defer closeAssociationPair(br, sender, receiver)
			sender.rtoMgr.setRTO(100, true)

			outbound, err := sender.OpenStream(1, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			outbound.SetReliabilityParams(false, ReliabilityTypeRexmit, 0)
			for _, msg := range []string{"first", "second"} {
				br.DropNextNWrites(0, 1)
				_, err = outbound.WriteSCTP([]byte(msg), PayloadTypeWebRTCBinary)
				require.NoError(t, err)
				flushBuffers(br, sender, receiver)
			}
			assert.Empty(t, receiver.acceptCh, "forwarding alone should not offer a stream")

			outbound.SetReliabilityParams(false, ReliabilityTypeReliable, 0)
			const message = "received"
			_, err = outbound.WriteSCTP([]byte(message), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			flushBuffers(br, sender, receiver)

			inbound, err := receiver.AcceptStream()
			require.NoError(t, err)
			require.NoError(t, inbound.SetReadDeadline(time.Now().Add(time.Second)))
			buf := make([]byte, len(message))
			n, ppid, err := inbound.ReadSCTP(buf)
			require.NoError(t, err)
			assert.Equal(t, message, string(buf[:n]))
			assert.Equal(t, PayloadTypeWebRTCBinary, ppid)
		})
	}
}

func TestAssociationForwardTSNForUnopenedStream(t *testing.T) {
	const (
		resetSID    uint16 = 3
		unopenedSID uint16 = 100
		skipped            = 7
	)

	for _, tc := range []struct {
		name         string
		interleaving bool
	}{
		{name: "DATA"},
		{name: "I-DATA", interleaving: true},
	} {
		// forward advances the cumulative TSN by one and skips through `skipped` on each stream.
		forward := func(assoc *Association, identifiers ...uint16) {
			newCumulativeTSN := assoc.peerLastTSN() + 1
			if tc.interleaving {
				chunk := &chunkIForwardTSN{newCumulativeTSN: newCumulativeTSN}
				for _, identifier := range identifiers {
					chunk.streams = append(chunk.streams, chunkIForwardTSNStream{
						identifier: identifier, messageIdentifier: skipped,
					})
				}
				assoc.handleIForwardTSN(chunk)

				return
			}
			chunk := &chunkForwardTSN{newCumulativeTSN: newCumulativeTSN}
			for _, identifier := range identifiers {
				chunk.streams = append(chunk.streams, chunkForwardTSNStream{identifier: identifier, sequence: skipped})
			}
			assoc.handleForwardTSN(chunk)
		}
		nextSequence := func(stream *Stream) uint32 {
			if tc.interleaving {
				return stream.reassemblyQueue.nextMID
			}

			return uint32(stream.reassemblyQueue.nextSSN)
		}
		newAssociation := func(t *testing.T) *Association {
			t.Helper()

			assoc := createTestAssociation(t, Config{})
			assoc.useForwardTSN = !tc.interleaving
			assoc.useIForwardTSN = tc.interleaving
			assoc.lock.Lock()
			t.Cleanup(assoc.lock.Unlock)

			return assoc
		}

		t.Run(tc.name+" above the peer's inbound stream count", func(t *testing.T) {
			assoc := newAssociation(t)
			// The peer can send on more streams than it accepts.
			assoc.myMaxNumInboundStreams = 16

			forward(assoc, unopenedSID)

			stream := assoc.getOrCreateStream(unopenedSID, false, PayloadTypeWebRTCBinary)
			require.NotNil(t, stream)
			assert.Equal(t, uint32(skipped+1), nextSequence(stream))
		})

		t.Run(tc.name+" repeated after an inbound reset", func(t *testing.T) {
			assoc := newAssociation(t)
			require.NotNil(t, assoc.createStream(resetSID, false))

			forward(assoc, resetSID)
			resetRequest := &paramOutgoingResetRequest{
				reconfigRequestSequenceNumber: 1,
				senderLastTSN:                 assoc.peerLastTSN(),
				streamIdentifiers:             []uint16{resetSID},
			}
			require.NotNil(t, assoc.resetStreamsIfAny(resetRequest))
			require.NotContains(t, assoc.streams, resetSID)

			// The peer missed the SACK, so its next FORWARD-TSN repeats the
			// entry for the stream it has since reset.
			forward(assoc, resetSID, unopenedSID)

			recreated := assoc.getOrCreateStream(resetSID, false, PayloadTypeWebRTCBinary)
			require.NotNil(t, recreated)
			assert.Zero(t, nextSequence(recreated), "an entry from before the reset should not skip new messages")

			unopened := assoc.getOrCreateStream(unopenedSID, false, PayloadTypeWebRTCBinary)
			require.NotNil(t, unopened)
			assert.Equal(t, uint32(skipped+1), nextSequence(unopened))

			// Once the stream exists again, later entries apply to it as usual.
			forward(assoc, resetSID)
			assert.Equal(t, uint32(skipped+1), nextSequence(recreated))
		})
	}
}

func TestHandleForwardTSN(t *testing.T) {
	loggerFactory := logging.NewDefaultLoggerFactory()

	t.Run("forward 3 unreceived chunks", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})
		assoc.useForwardTSN = true
		prevTSN := assoc.peerLastTSN()

		fwdtsn := &chunkForwardTSN{
			newCumulativeTSN: prevTSN + 3,
			streams:          []chunkForwardTSNStream{{identifier: 0, sequence: 0}},
		}

		p := assoc.handleForwardTSN(fwdtsn)

		assoc.lock.Lock()
		delayedAckTriggered := assoc.delayedAckTriggered
		immediateAckTriggered := assoc.immediateAckTriggered
		assoc.lock.Unlock()
		assert.Equal(t, assoc.peerLastTSN(), prevTSN+3, "peerLastTSN should advance by 3 ")
		assert.True(t, delayedAckTriggered, "delayed sack should be triggered")
		assert.False(t, immediateAckTriggered, "immediate sack should NOT be triggered")
		assert.Nil(t, p, "should return nil")
	})

	t.Run("forward 1 for 1 missing", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})
		assoc.useForwardTSN = true
		prevTSN := assoc.peerLastTSN()

		// this chunk is blocked by the missing chunk at tsn=1
		assoc.payloadQueue.push(assoc.peerLastTSN() + 2)

		fwdtsn := &chunkForwardTSN{
			newCumulativeTSN: assoc.peerLastTSN() + 1,
			streams: []chunkForwardTSNStream{
				{identifier: 0, sequence: 1},
			},
		}

		p := assoc.handleForwardTSN(fwdtsn)

		assoc.lock.Lock()
		delayedAckTriggered := assoc.delayedAckTriggered
		immediateAckTriggered := assoc.immediateAckTriggered
		assoc.lock.Unlock()
		assert.Equal(t, assoc.peerLastTSN(), prevTSN+2, "peerLastTSN should advance by 3")
		assert.True(t, delayedAckTriggered, "delayed sack should be triggered")
		assert.False(t, immediateAckTriggered, "immediate sack should NOT be triggered")
		assert.Nil(t, p, "should return nil")
	})

	t.Run("forward 1 for 2 missing", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})
		assoc.useForwardTSN = true
		prevTSN := assoc.peerLastTSN()

		// this chunk is blocked by the missing chunk at tsn=1
		assoc.payloadQueue.push(assoc.peerLastTSN() + 3)

		fwdtsn := &chunkForwardTSN{
			newCumulativeTSN: assoc.peerLastTSN() + 1,
			streams: []chunkForwardTSNStream{
				{identifier: 0, sequence: 1},
			},
		}

		p := assoc.handleForwardTSN(fwdtsn)

		assoc.lock.Lock()
		immediateAckTriggered := assoc.immediateAckTriggered
		assoc.lock.Unlock()
		assert.Equal(t, assoc.peerLastTSN(), prevTSN+1, "peerLastTSN should advance by 1")
		assert.True(t, immediateAckTriggered, "immediate sack should be triggered")

		assert.Nil(t, p, "should return nil")
	})

	t.Run("dup forward TSN chunk should generate sack", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})
		assoc.useForwardTSN = true
		prevTSN := assoc.peerLastTSN()

		fwdtsn := &chunkForwardTSN{
			newCumulativeTSN: assoc.peerLastTSN(), // old TSN
			streams: []chunkForwardTSNStream{
				{identifier: 0, sequence: 1},
			},
		}

		p := assoc.handleForwardTSN(fwdtsn)

		assoc.lock.Lock()
		ackState := assoc.ackState
		assoc.lock.Unlock()
		assert.Equal(t, assoc.peerLastTSN(), prevTSN, "peerLastTSN should not advance")
		assert.Equal(t, ackStateImmediate, ackState, "sack should be requested")
		assert.Nil(t, p, "should return nil")
	})

	t.Run("far forward tsn advances in bounded time", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})
		assoc.useForwardTSN = true
		prevTSN := assoc.peerLastTSN()
		newCumulativeTSN := prevTSN + (1<<31 - 1)
		assoc.payloadQueue.push(prevTSN + 2)

		var p []*packet
		requireCompletesWithin(t, time.Second, func() {
			p = assoc.handleForwardTSN(&chunkForwardTSN{
				newCumulativeTSN: newCumulativeTSN,
				streams:          []chunkForwardTSNStream{{identifier: 0, sequence: 0}},
			})
		})

		assert.Equal(t, newCumulativeTSN, assoc.peerLastTSN(), "peerLastTSN should advance")
		assert.Zero(t, assoc.payloadQueue.size(), "payload queue should be cleared")
		assert.Nil(t, p, "should return nil")
	})
}

func TestHandleIForwardTSN(t *testing.T) {
	loggerFactory := logging.NewDefaultLoggerFactory()

	t.Run("forward ordered and unordered mids for named streams", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})
		assoc.useIForwardTSN = true
		prevTSN := assoc.peerLastTSN()

		orderedStream := assoc.createStream(0, false)
		unorderedStream := assoc.createStream(1, false)
		untouchedStream := assoc.createStream(2, false)
		require.NotNil(t, orderedStream)
		require.NotNil(t, unorderedStream)
		require.NotNil(t, untouchedStream)

		require.True(t, orderedStream.reassemblyQueue.push(&chunkPayloadData{
			iData:             true,
			messageIdentifier: 0,
			beginningFragment: true,
			endingFragment:    true,
			tsn:               10,
			streamIdentifier:  0,
			payloadType:       PayloadTypeWebRTCBinary,
			userData:          []byte("OK"),
		}))
		require.False(t, orderedStream.reassemblyQueue.push(&chunkPayloadData{
			iData:             true,
			messageIdentifier: 1,
			beginningFragment: true,
			tsn:               11,
			streamIdentifier:  0,
			payloadType:       PayloadTypeWebRTCBinary,
			userData:          []byte("DROP"),
		}))

		require.True(t, unorderedStream.reassemblyQueue.push(&chunkPayloadData{
			iData:             true,
			unordered:         true,
			messageIdentifier: 1,
			beginningFragment: true,
			endingFragment:    true,
			tsn:               20,
			streamIdentifier:  1,
			payloadType:       PayloadTypeWebRTCBinary,
			userData:          []byte("old"),
		}))
		require.False(t, unorderedStream.reassemblyQueue.push(&chunkPayloadData{
			iData:             true,
			unordered:         true,
			messageIdentifier: 2,
			beginningFragment: true,
			tsn:               21,
			streamIdentifier:  1,
			payloadType:       PayloadTypeWebRTCBinary,
			userData:          []byte("drop"),
		}))
		require.True(t, unorderedStream.reassemblyQueue.push(&chunkPayloadData{
			iData:             true,
			unordered:         true,
			messageIdentifier: 4,
			beginningFragment: true,
			endingFragment:    true,
			tsn:               22,
			streamIdentifier:  1,
			payloadType:       PayloadTypeWebRTCBinary,
			userData:          []byte("keep"),
		}))
		require.False(t, unorderedStream.reassemblyQueue.push(&chunkPayloadData{
			iData:             true,
			unordered:         true,
			messageIdentifier: 5,
			beginningFragment: true,
			tsn:               23,
			streamIdentifier:  1,
			payloadType:       PayloadTypeWebRTCBinary,
			userData:          []byte("later"),
		}))

		require.False(t, untouchedStream.reassemblyQueue.push(&chunkPayloadData{
			iData:             true,
			messageIdentifier: 1,
			beginningFragment: true,
			tsn:               30,
			streamIdentifier:  2,
			payloadType:       PayloadTypeWebRTCBinary,
			userData:          []byte("stay"),
		}))

		pack := assoc.handleIForwardTSN(&chunkIForwardTSN{
			newCumulativeTSN: prevTSN + 1,
			streams: []chunkIForwardTSNStream{
				{identifier: 0, messageIdentifier: 1},
				{identifier: 1, unordered: true, messageIdentifier: 2},
			},
		})

		assoc.lock.Lock()
		delayedAckTriggered := assoc.delayedAckTriggered
		immediateAckTriggered := assoc.immediateAckTriggered
		assoc.lock.Unlock()

		assert.Equal(t, prevTSN+1, assoc.peerLastTSN(), "peerLastTSN should advance by 1")
		assert.True(t, delayedAckTriggered, "delayed sack should be triggered")
		assert.False(t, immediateAckTriggered, "immediate sack should NOT be triggered")
		assert.Nil(t, pack, "should return nil")

		assert.Equal(t, uint32(2), orderedStream.reassemblyQueue.nextMID, "next MID should advance")
		assert.Len(t, orderedStream.reassemblyQueue.orderedMID, 1, "only the complete ordered MID should remain")
		assert.Equal(t, uint32(0), orderedStream.reassemblyQueue.orderedMID[0].mid, "unexpected ordered MID kept")
		_, ok := orderedStream.reassemblyQueue.orderedMIDMap[0]
		assert.True(t, ok, "complete ordered MID should still be mapped")
		_, ok = orderedStream.reassemblyQueue.orderedMIDMap[1]
		assert.False(t, ok, "forwarded incomplete ordered MID should be removed from the map")
		assert.Equal(t, 2, orderedStream.reassemblyQueue.getNumBytes(), "only the kept ordered MID bytes should remain")
		assert.True(t, orderedStream.reassemblyQueue.isReadable(), "kept ordered MID should remain readable")

		assert.Len(t, unorderedStream.reassemblyQueue.unorderedMID, 2, "should keep complete unordered MIDs")
		assert.Equal(t, uint32(1), unorderedStream.reassemblyQueue.unorderedMID[0].mid, "unexpected first unordered MID kept")
		assert.Equal(t, uint32(4), unorderedStream.reassemblyQueue.unorderedMID[1].mid, "unexpected second unordered MID kept")
		_, ok = unorderedStream.reassemblyQueue.unorderedMIDMap[2]
		assert.False(t, ok, "forwarded incomplete unordered MID should be removed from the map")
		assert.Len(t, unorderedStream.reassemblyQueue.unorderedMIDMap, 1, "should only keep newer incomplete unordered MID")
		_, ok = unorderedStream.reassemblyQueue.unorderedMIDMap[5]
		assert.True(t, ok, "newer incomplete unordered MID should remain mapped")
		assert.Equal(t, 12, unorderedStream.reassemblyQueue.getNumBytes(), "only incomplete forwarded unordered MID bytes should be removed")
		assert.True(t, unorderedStream.reassemblyQueue.isReadable(), "complete unordered MID should remain readable")

		_, ok = untouchedStream.reassemblyQueue.orderedMIDMap[1]
		assert.True(t, ok, "unmentioned stream should not be touched")
		assert.Equal(t, uint32(0), untouchedStream.reassemblyQueue.nextMID, "unmentioned stream nextMID should not advance")
		assert.Equal(t, 4, untouchedStream.reassemblyQueue.getNumBytes(), "unmentioned stream bytes should be unchanged")
	})

	t.Run("dup i-forward tsn chunk should generate sack", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})
		assoc.useIForwardTSN = true
		prevTSN := assoc.peerLastTSN()

		pack := assoc.handleIForwardTSN(&chunkIForwardTSN{
			newCumulativeTSN: prevTSN,
			streams: []chunkIForwardTSNStream{
				{identifier: 0, messageIdentifier: 1},
			},
		})

		assoc.lock.Lock()
		ackState := assoc.ackState
		assoc.lock.Unlock()

		assert.Equal(t, prevTSN, assoc.peerLastTSN(), "peerLastTSN should not advance")
		assert.Equal(t, ackStateImmediate, ackState, "sack should be requested")
		assert.Nil(t, pack, "should return nil")
	})

	t.Run("far i-forward tsn advances in bounded time", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})
		assoc.useIForwardTSN = true
		prevTSN := assoc.peerLastTSN()
		newCumulativeTSN := prevTSN + (1<<31 - 1)
		assoc.payloadQueue.push(prevTSN + 2)

		var pack []*packet
		requireCompletesWithin(t, time.Second, func() {
			pack = assoc.handleIForwardTSN(&chunkIForwardTSN{
				newCumulativeTSN: newCumulativeTSN,
				streams: []chunkIForwardTSNStream{
					{identifier: 0, messageIdentifier: 1},
				},
			})
		})

		assert.Equal(t, newCumulativeTSN, assoc.peerLastTSN(), "peerLastTSN should advance")
		assert.Zero(t, assoc.payloadQueue.size(), "payload queue should be cleared")
		assert.Nil(t, pack, "should return nil")
	})
}

func TestHandleDataAckTriggering(t *testing.T) {
	loggerFactory := logging.NewDefaultLoggerFactory()

	newAssoc := func() *Association {
		assoc := createTestAssociation(t, Config{
			LoggerFactory: loggerFactory,
		})
		assoc.payloadQueue.init(0)
		assoc.setState(established)

		return assoc
	}

	t.Run("ordered data uses delayed ack", func(t *testing.T) {
		assoc := newAssoc()
		defer assoc.ackTimer.stop()

		pd := &chunkPayloadData{
			beginningFragment:    true,
			endingFragment:       true,
			tsn:                  assoc.peerLastTSN() + 1,
			streamIdentifier:     1,
			streamSequenceNumber: 1,
			userData:             []byte("ordered"),
		}

		assoc.handleChunksStart()
		assoc.handleData(pd)
		assoc.handleChunksEnd()

		assoc.lock.RLock()
		ackState := assoc.ackState
		delayed := assoc.delayedAckTriggered
		immediate := assoc.immediateAckTriggered
		assoc.lock.RUnlock()

		assert.Equal(t, ackStateDelay, ackState, "ordered DATA should use delayed ack")
		assert.True(t, delayed, "ordered DATA should trigger delayed ack")
		assert.False(t, immediate, "ordered DATA should not trigger immediate ack")
	})

	t.Run("immediateSack flag requests immediate ack", func(t *testing.T) {
		assoc := newAssoc()
		defer assoc.ackTimer.stop()

		pd := &chunkPayloadData{
			immediateSack:        true,
			beginningFragment:    true,
			endingFragment:       true,
			tsn:                  assoc.peerLastTSN() + 1,
			streamIdentifier:     1,
			streamSequenceNumber: 1,
			userData:             []byte("immediate"),
		}

		assoc.handleChunksStart()
		assoc.handleData(pd)
		assoc.handleChunksEnd()

		assoc.lock.RLock()
		ackState := assoc.ackState
		delayed := assoc.delayedAckTriggered
		immediate := assoc.immediateAckTriggered
		assoc.lock.RUnlock()

		assert.Equal(t, ackStateImmediate, ackState, "Immediate SACK flag should trigger immediate ack")
		assert.False(t, delayed, "Immediate SACK flag should not trigger delayed ack")
		assert.True(t, immediate, "Immediate SACK flag should trigger immediate ack")
	})

	t.Run("gap forces immediate ack", func(t *testing.T) {
		assoc := newAssoc()
		defer assoc.ackTimer.stop()

		pd := &chunkPayloadData{
			beginningFragment:    true,
			endingFragment:       true,
			tsn:                  assoc.peerLastTSN() + 2,
			streamIdentifier:     1,
			streamSequenceNumber: 1,
			userData:             []byte("gap"),
		}

		assoc.handleChunksStart()
		assoc.handleData(pd)
		assoc.handleChunksEnd()

		assoc.lock.RLock()
		ackState := assoc.ackState
		delayed := assoc.delayedAckTriggered
		immediate := assoc.immediateAckTriggered
		assoc.lock.RUnlock()

		assert.Equal(t, ackStateImmediate, ackState, "gap should trigger immediate ack")
		assert.False(t, delayed, "gap should not trigger delayed ack")
		assert.True(t, immediate, "gap should trigger immediate ack")
	})

	t.Run("gap forces immediate ack even in always-delay mode", func(t *testing.T) {
		assoc := newAssoc()
		defer assoc.ackTimer.stop()
		assoc.ackMode = ackModeAlwaysDelay

		pd := &chunkPayloadData{
			beginningFragment:    true,
			endingFragment:       true,
			tsn:                  assoc.peerLastTSN() + 3, // leave gaps
			streamIdentifier:     1,
			streamSequenceNumber: 1,
			userData:             []byte("gap-delay"),
		}

		assoc.handleChunksStart()
		assoc.handleData(pd)
		assoc.handleChunksEnd()

		assoc.lock.RLock()
		ackState := assoc.ackState
		delayed := assoc.delayedAckTriggered
		immediate := assoc.immediateAckTriggered
		assoc.lock.RUnlock()

		assert.Equal(t, ackStateImmediate, ackState, "gap should override always-delay mode")
		assert.False(t, delayed, "gap should not trigger delayed ack")
		assert.True(t, immediate, "gap should trigger immediate ack")
	})
}

func TestAssocT1InitTimer(t *testing.T) { //nolint:cyclop
	loggerFactory := logging.NewDefaultLoggerFactory()

	t.Run("Retransmission success", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		br := test.NewBridge()
		a0 := createTestAssociation(t, Config{
			NetConn:       br.GetConn0(),
			LoggerFactory: loggerFactory,
		})
		a1 := createTestAssociation(t, Config{
			NetConn:       br.GetConn1(),
			LoggerFactory: loggerFactory,
		})

		var err0, err1 error
		a0ReadyCh := make(chan bool)
		a1ReadyCh := make(chan bool)

		assert.Equal(t, rtoInitial, a0.rtoMgr.getRTO())
		assert.Equal(t, rtoInitial, a1.rtoMgr.getRTO())

		// modified rto for fast test
		a0.rtoMgr.setRTO(20, false)

		go func() {
			err0 = <-a0.handshakeCompletedCh
			a0ReadyCh <- true
		}()

		go func() {
			err1 = <-a1.handshakeCompletedCh
			a1ReadyCh <- true
		}()

		// Drop the first write
		br.DropNextNWrites(0, 1)

		// Start the handlshake
		a0.initClient()
		a1.initClient()

		a0Ready := false
		a1Ready := false
		for !a0Ready || !a1Ready {
			br.Process()

			select {
			case a0Ready = <-a0ReadyCh:
			case a1Ready = <-a1ReadyCh:
			default:
			}
		}
		flushBuffers(br, a0, a1)

		assert.NoError(t, err0, "should be nil")
		assert.NoError(t, err1, "should be nil")

		closeAssociationPair(br, a0, a1)
	})

	t.Run("Retransmission failure", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		br := test.NewBridge()
		a0 := createTestAssociation(t, Config{
			NetConn:       br.GetConn0(),
			LoggerFactory: loggerFactory,
		})
		a1 := createTestAssociation(t, Config{
			NetConn:       br.GetConn1(),
			LoggerFactory: loggerFactory,
		})

		var err0, err1 error
		a0ReadyCh := make(chan bool)
		a1ReadyCh := make(chan bool)

		assert.Equal(t, rtoInitial, a0.rtoMgr.getRTO())
		assert.Equal(t, rtoInitial, a1.rtoMgr.getRTO())

		// modified rto for fast test
		a0.rtoMgr.setRTO(20, false)
		a1.rtoMgr.setRTO(20, false)

		// fail after 4 retransmission
		a0.t1Init.maxRetrans = 4
		a1.t1Init.maxRetrans = 4

		go func() {
			err0 = <-a0.handshakeCompletedCh
			a0ReadyCh <- true
		}()

		go func() {
			err1 = <-a1.handshakeCompletedCh
			a1ReadyCh <- true
		}()

		// Drop all INIT
		br.DropNextNWrites(0, 99)
		br.DropNextNWrites(1, 99)

		// Start the handlshake
		a0.initClient()
		a1.initClient()

		a0Ready := false
		a1Ready := false
		for !a0Ready || !a1Ready {
			br.Process()

			select {
			case a0Ready = <-a0ReadyCh:
			case a1Ready = <-a1ReadyCh:
			default:
			}
		}

		assert.Error(t, err0)
		assert.Error(t, err1)

		closeAssociationPair(br, a0, a1)
	})
}

func TestAssocT1CookieTimer(t *testing.T) { //nolint:cyclop
	loggerFactory := logging.NewDefaultLoggerFactory()

	t.Run("Retransmission success", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		br := test.NewBridge()
		a0 := createTestAssociation(t, Config{
			NetConn:       br.GetConn0(),
			LoggerFactory: loggerFactory,
		})
		a1 := createTestAssociation(t, Config{
			NetConn:       br.GetConn1(),
			LoggerFactory: loggerFactory,
		})

		var err0, err1 error
		a0ReadyCh := make(chan bool)
		a1ReadyCh := make(chan bool)

		assert.Equal(t, rtoInitial, a0.rtoMgr.getRTO())
		assert.Equal(t, rtoInitial, a1.rtoMgr.getRTO())

		// modified rto for fast test
		a0.rtoMgr.setRTO(20, false)

		go func() {
			err0 = <-a0.handshakeCompletedCh
			a0ReadyCh <- true
		}()

		go func() {
			err1 = <-a1.handshakeCompletedCh
			a1ReadyCh <- true
		}()

		// Start the handlshake
		a0.initClient()
		a1.initClient()

		// Let the INIT go.
		br.Tick()

		// Drop COOKIE-ECHO
		br.DropNextNWrites(0, 1)

		a0Ready := false
		a1Ready := false
		for !a0Ready || !a1Ready {
			br.Process()

			select {
			case a0Ready = <-a0ReadyCh:
			case a1Ready = <-a1ReadyCh:
			default:
			}
		}

		assert.NoError(t, err0, "should be nil")
		assert.NoError(t, err1, "should be nil")

		closeAssociationPair(br, a0, a1)
	})

	t.Run("Retransmission failure", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		br := test.NewBridge()
		a0 := createTestAssociation(t, Config{
			NetConn:       br.GetConn0(),
			LoggerFactory: loggerFactory,
		})
		a1 := createTestAssociation(t, Config{
			NetConn:       br.GetConn1(),
			LoggerFactory: loggerFactory,
		})

		var err0 error
		a0ReadyCh := make(chan bool)

		assert.Equal(t, rtoInitial, a0.rtoMgr.getRTO())
		assert.Equal(t, rtoInitial, a1.rtoMgr.getRTO())

		// modified rto for fast test
		a0.rtoMgr.setRTO(20, false)
		// fail after 4 retransmission
		a0.t1Cookie.maxRetrans = 4

		go func() {
			err0 = <-a0.handshakeCompletedCh
			a0ReadyCh <- true
		}()

		// Drop all COOKIE-ECHO
		br.Filter(0, func(raw []byte) bool {
			p := &packet{}
			err := p.unmarshal(true, raw)
			if !assert.NoError(t, err, "failed to parse packet") {
				return false // drop
			}
			for _, c := range p.chunks {
				switch c.(type) {
				case *chunkCookieEcho:
					return false // drop
				default:
					return true
				}
			}

			return true
		})

		// Start the handlshake
		a0.initClient()
		a1.initServer()

		a0Ready := false
		for !a0Ready {
			br.Process()

			select {
			case a0Ready = <-a0ReadyCh:
			default:
			}
		}

		assert.Error(t, err0)

		time.Sleep(1000 * time.Millisecond)
		br.Process()

		closeAssociationPair(br, a0, a1)
	})
}

func TestAssocCreateNewStream(t *testing.T) {
	loggerFactory := logging.NewDefaultLoggerFactory()

	t.Run("acceptChSize", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})
		assoc.setState(established)

		for i := range acceptChSize {
			s := assoc.createStream(uint16(i), true) //nolint:gosec
			_, ok := assoc.streams[s.streamIdentifier]
			assert.True(t, ok, "should be in a.streams map")
		}

		newSI := uint16(acceptChSize)
		s := assoc.createStream(newSI, true)
		assert.Nil(t, s, "should be nil")
		_, ok := assoc.streams[newSI]
		assert.False(t, ok, "should NOT be in a.streams map")

		toBeIgnored := &chunkPayloadData{
			beginningFragment: true,
			endingFragment:    true,
			tsn:               assoc.peerLastTSN() + 1,
			streamIdentifier:  newSI,
			userData:          []byte("ABC"),
		}

		p := assoc.handleData(toBeIgnored)
		assert.Nil(t, p, "should be nil")
	})
}

func TestAssocT3RtxTimer(t *testing.T) {
	// Send one packet, drop it, then retransmitted successfully.
	t.Run("Retransmission success", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 6
		const msg1 = "ABC"
		var n int
		var ppi PayloadProtocolIdentifier
		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
		assert.NoError(t, err, "failed to create associations")

		// lock RTO value at 20 [msec]
		a0.rtoMgr.setRTO(20.0, false)
		a0.rtoMgr.noUpdate = true

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		n, err = s0.WriteSCTP([]byte(msg1), PayloadTypeWebRTCBinary)
		assert.NoError(t, err, "WriteSCTP failed")
		assert.Equal(t, n, len(msg1), "unexpected length of received data")

		br.Drop(0, 0, 1) // drop the first packet (second one should be sacked)

		// process packets for 100 msec
		for range 10 {
			br.Tick()
			time.Sleep(10 * time.Millisecond)
		}

		buf := make([]byte, 32)

		n, ppi, err = s1.ReadSCTP(buf)
		assert.NoError(t, err, "ReadSCTP failed")
		assert.Equal(t, n, len(msg1), "unexpected length of received data")
		assert.Equal(t, msg1, string(buf[:n]), "unexpected received data")
		assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

		br.Process()
		assert.False(t, s0.reassemblyQueue.isReadable(), "should no longer be readable")
		a0.lock.RLock()
		assert.Equal(t, 0, a0.pendingQueue.size(), "should be no packet pending")
		assert.Equal(t, 0, a0.inflightQueue.size(), "should be no packet inflight")
		a0.lock.RUnlock()

		closeAssociationPair(br, a0, a1)
	})
}

func TestAssocCongestionControl(t *testing.T) { //nolint:cyclop,maintidx
	// sbuf - large enough not to be bundled
	sbuf := make([]byte, 1000)
	for i := range sbuf {
		sbuf[i] = byte(i & 0xcc)
	}

	// 1) Send 4 packets. drop the first one.
	// 2) Last 3 packets will be received, which triggers loss recovery RACK/TLP.
	// 3) The first one is retransmitted, which makes s1 readable.
	// Above should be done before RTO occurs.
	t.Run("Fast retransmission", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 6
		var n int
		var ppi PayloadProtocolIdentifier
		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNormal, 0)
		assert.NoError(t, err, "failed to create associations")

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		// 1) Send 4 packets, drop the first one.
		// 2) Last 3 packets will be received, which triggers loss recovery
		//    (either classic Fast Retransmit or RACK/TLP).
		// 3) The first one is retransmitted, and s1 should see all 4 in order.
		br.DropNextNWrites(0, 1) // drop the next write from a0

		for i := range 4 {
			binary.BigEndian.PutUint32(sbuf, uint32(i)) //nolint:gosec // G115
			n, err = s0.WriteSCTP(sbuf, PayloadTypeWebRTCBinary)
			assert.NoError(t, err, "WriteSCTP failed")
			assert.Equal(t, len(sbuf), n, "unexpected length of sent data")
		}

		// process packets for 500 msec; recovery should complete without relying on RTO
		for range 50 {
			br.Tick()
			time.Sleep(10 * time.Millisecond)
		}

		rbuf := make([]byte, 3000)

		// Try to read all 4 packets
		for i := range 4 {
			// The receiver (s1) should be readable
			s1.lock.RLock()
			readable := s1.reassemblyQueue.isReadable()
			s1.lock.RUnlock()

			if !assert.True(t, readable, "should be readable") {
				return
			}

			n, ppi, err = s1.ReadSCTP(rbuf)
			if !assert.NoError(t, err, "ReadSCTP failed") {
				return
			}
			assert.Equal(t, len(sbuf), n, "unexpected length of received data")
			assert.Equal(t, i, int(binary.BigEndian.Uint32(rbuf)), "unexpected payload sequence")
			assert.Equal(t, PayloadTypeWebRTCBinary, ppi, "unexpected ppi")
		}

		// Log stats for debugging / sanity
		t.Logf("nDATAs      : %d\n", a1.stats.getNumDATAs())
		t.Logf("nSACKs      : %d\n", a0.stats.getNumSACKsReceived())
		t.Logf("nAckTimeouts: %d\n", a1.stats.getNumAckTimeouts())
		t.Logf("nFastRetrans: %d\n", a0.stats.getNumFastRetrans())
		t.Logf("nT3Timeouts : %d\n", a0.stats.getNumT3Timeouts())

		// With RACK enabled, recovery may happen without classic fast retransmit.
		// Require recovery before RTO; allow FR count to be 0 or 1.
		assert.Zero(t, a0.stats.getNumT3Timeouts(), "recovery should complete before any T3 RTO")

		fr := a0.stats.getNumFastRetrans()
		assert.Truef(t, fr == 0 || fr == 1, "expected fast retrans 0 or 1 (RACK may bypass FR), got %d", fr)

		closeAssociationPair(br, a0, a1)
	})

	t.Run("Congestion Avoidance", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const maxReceiveBufferSize uint32 = 64 * 1024
		const si uint16 = 6
		const nPacketsToSend = 2000
		var n int
		var nPacketsReceived int
		var ppi PayloadProtocolIdentifier
		rbuf := make([]byte, 3000)

		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNormal, maxReceiveBufferSize)
		a0.cwndCAStep = 2800 // 2 mtu
		assert.NoError(t, err, "failed to create associations")

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		a0.stats.reset()
		a1.stats.reset()

		for i := range nPacketsToSend {
			binary.BigEndian.PutUint32(sbuf, uint32(i)) //nolint:gosec // G115 uint32 sequence number
			n, err = s0.WriteSCTP(sbuf, PayloadTypeWebRTCBinary)
			assert.NoError(t, err, "WriteSCTP failed")
			assert.Equal(t, n, len(sbuf), "unexpected length of received data")
		}

		// Repeat calling br.Tick() until the buffered amount becomes 0
		for s0.BufferedAmount() > 0 && nPacketsReceived < nPacketsToSend {
			for {
				n = br.Tick()
				if n == 0 {
					break
				}
			}

			for {
				s1.lock.RLock()
				readable := s1.reassemblyQueue.isReadable()
				s1.lock.RUnlock()
				if !readable {
					break
				}
				n, ppi, err = s1.ReadSCTP(rbuf)
				if !assert.NoError(t, err, "ReadSCTP failed") {
					return
				}
				assert.Equal(t, len(sbuf), n, "unexpected length of received data")
				assert.Equal(t, nPacketsReceived, int(binary.BigEndian.Uint32(rbuf)), "unexpected length of received data")
				assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

				nPacketsReceived++
			}
		}

		br.Process()

		a0.lock.RLock()
		inFastRecovery := a0.inFastRecovery
		cwnd := a0.cwnd
		ssthresh := a0.ssthresh
		a0.lock.RUnlock()
		assert.False(t, inFastRecovery, "should not be in fast-recovery")
		assert.True(t, cwnd > ssthresh, "should be in congestion avoidance mode")
		assert.True(t, ssthresh >= maxReceiveBufferSize, "should not be less than the initial size of 128KB")

		assert.Equal(t, nPacketsReceived, nPacketsToSend, "unexpected num of packets received")
		assert.Equal(t, 0, s1.getNumBytesInReassemblyQueue(), "reassembly queue should be empty")

		t.Logf("nDATAs      : %d\n", a1.stats.getNumDATAs())
		t.Logf("nSACKs      : %d\n", a0.stats.getNumSACKsReceived())
		t.Logf("nT3Timeouts : %d\n", a0.stats.getNumT3Timeouts())

		assert.Equal(t, uint64(nPacketsToSend), a1.stats.getNumDATAs(), "packet count mismatch")
		assert.True(t, a0.stats.getNumSACKsReceived() <= nPacketsToSend/2, "too many sacks")
		assert.Equal(t, uint64(0), a0.stats.getNumT3Timeouts(), "should be no retransmit")

		closeAssociationPair(br, a0, a1)
	})

	// This is to test even rwnd becomes 0, sender should be able to send a zero window probe
	// on T3-rtx retramission timeout to complete receiving all the packets.
	t.Run("Slow reader", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const maxReceiveBufferSize uint32 = 64 * 1024
		const si uint16 = 6
		nPacketsToSend := int(math.Floor(float64(maxReceiveBufferSize)/1000.0)) * 2
		var n int
		var nPacketsReceived int
		var ppi PayloadProtocolIdentifier
		rbuf := make([]byte, 3000)

		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, maxReceiveBufferSize)
		assert.NoError(t, err, "failed to create associations")

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		for i := range nPacketsToSend {
			binary.BigEndian.PutUint32(sbuf, uint32(i)) // nolint:gosec // G115 uint32 sequence number
			n, err = s0.WriteSCTP(sbuf, PayloadTypeWebRTCBinary)
			assert.NoError(t, err, "WriteSCTP failed")
			assert.Equal(t, n, len(sbuf), "unexpected length of received data")
		}

		// 1. First forward packets to receiver until rwnd becomes 0
		// 2. Wait until the sender's cwnd becomes 1*MTU (RTO occurred)
		// 3. Stat reading a1's data
		var hasRTOed bool
		for s0.BufferedAmount() > 0 && nPacketsReceived < nPacketsToSend {
			for {
				n = br.Tick()
				if n == 0 {
					break
				}
			}

			if !hasRTOed {
				a1.lock.RLock()
				rwnd := a1.getMyReceiverWindowCredit()
				a1.lock.RUnlock()
				a0.lock.RLock()
				cwnd := a0.cwnd
				a0.lock.RUnlock()
				if cwnd > a0.mtu || rwnd > 0 {
					// Do not read until a1.getMyReceiverWindowCredit() becomes zero
					continue
				}

				hasRTOed = true
			}

			for {
				s1.lock.RLock()
				readable := s1.reassemblyQueue.isReadable()
				s1.lock.RUnlock()
				if !readable {
					break
				}
				n, ppi, err = s1.ReadSCTP(rbuf)
				if !assert.NoError(t, err, "ReadSCTP failed") {
					return
				}
				assert.Equal(t, len(sbuf), n, "unexpected length of received data")
				assert.Equal(t, nPacketsReceived, int(binary.BigEndian.Uint32(rbuf)), "unexpected length of received data")
				assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

				nPacketsReceived++
			}

			time.Sleep(4 * time.Millisecond)
		}

		br.Process()

		assert.Equal(t, nPacketsReceived, nPacketsToSend, "unexpected num of packets received")
		assert.Equal(t, 0, s1.getNumBytesInReassemblyQueue(), "reassembly queue should be empty")

		t.Logf("nDATAs      : %d\n", a1.stats.getNumDATAs())
		t.Logf("nSACKs      : %d\n", a0.stats.getNumSACKsReceived())
		t.Logf("nAckTimeouts: %d\n", a1.stats.getNumAckTimeouts())

		closeAssociationPair(br, a0, a1)
	})
}

func TestAssocDelayedAck(t *testing.T) {
	t.Run("First DATA chunk gets acked with delay", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 6
		var n int
		var nPacketsReceived int
		var ppi PayloadProtocolIdentifier
		sbuf := make([]byte, 1000) // size should be less than initial cwnd (4380)
		rbuf := make([]byte, 1500)

		_, err := cryptoRand.Read(sbuf)
		if !assert.NoError(t, err, "failed to create associations") {
			return
		}

		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeAlwaysDelay, 0)
		assert.NoError(t, err, "failed to create associations")

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		a0.stats.reset()
		a1.stats.reset()

		// Writes data (will fragmented)
		n, err = s0.WriteSCTP(sbuf, PayloadTypeWebRTCBinary)
		assert.NoError(t, err, "WriteSCTP failed")
		assert.Equal(t, n, len(sbuf), "unexpected length of received data")

		// Repeat calling br.Tick() until the buffered amount becomes 0
		since := time.Now()
		for s0.BufferedAmount() > 0 {
			for {
				n = br.Tick()
				if n == 0 {
					break
				}
			}

			for {
				s1.lock.RLock()
				readable := s1.reassemblyQueue.isReadable()
				s1.lock.RUnlock()
				if !readable {
					break
				}
				n, ppi, err = s1.ReadSCTP(rbuf)
				if !assert.NoError(t, err, "ReadSCTP failed") {
					return
				}
				assert.Equal(t, len(sbuf), n, "unexpected length of received data")
				assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")

				nPacketsReceived++
			}
		}
		delay := time.Since(since).Seconds()
		t.Logf("received in %.03f seconds", delay)
		assert.True(t, delay >= 0.2, "should be >= 200msec")

		br.Process()

		assert.Equal(t, 1, nPacketsReceived, "should be one packet received")
		assert.Equal(t, 0, s1.getNumBytesInReassemblyQueue(), "reassembly queue should be empty")

		t.Logf("nDATAs      : %d\n", a1.stats.getNumDATAs())
		t.Logf("nSACKs      : %d\n", a0.stats.getNumSACKsReceived())
		t.Logf("nAckTimeouts: %d\n", a1.stats.getNumAckTimeouts())

		assert.Equal(t, uint64(1), a1.stats.getNumDATAs(), "DATA chunk count mismatch")
		assert.Equal(t, a0.stats.getNumSACKsReceived(), a1.stats.getNumDATAs(), "sack count should be equal to the number of data chunks")
		assert.Equal(t, uint64(1), a1.stats.getNumAckTimeouts(), "ackTimeout count mismatch")
		assert.Equal(t, uint64(0), a0.stats.getNumT3Timeouts(), "should be no retransmit")

		closeAssociationPair(br, a0, a1)
	})
}

func checkGoroutineLeaks(t *testing.T) {
	t.Helper()

	// Get the count of goroutines at the start of the test.
	initialGoroutines := runtime.NumGoroutine()
	// Register a cleanup function to run after the test completes.
	t.Cleanup(func() {
		// Allow for up to 1 second for all goroutines to finish.
		for range 10 {
			time.Sleep(100 * time.Millisecond)
			if goroutines := runtime.NumGoroutine(); goroutines <= initialGoroutines {
				return
			}
		}

		// If we've gotten this far, not all goroutines have finished.
		assert.Failf(t, "goroutine leak", "leaked: %d", runtime.NumGoroutine()-initialGoroutines)
	})
}

func TestAssocReset(t *testing.T) { //nolint:cyclop
	t.Run("Close one way", func(t *testing.T) {
		checkGoroutineLeaks(t)

		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 1
		const msg = "ABC"
		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
		assert.NoError(t, err, "failed to create associations")

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		assert.Equal(t, 0, a0.BufferedAmount(), "incorrect bufferedAmount")

		n, err := s0.WriteSCTP([]byte(msg), PayloadTypeWebRTCBinary)
		assert.NoError(t, err)
		assert.Equal(t, len(msg), n, "unexpected length of received data")
		assert.Equal(t, len(msg), a0.BufferedAmount(), "incorrect bufferedAmount")

		err = s0.Close() // send reset
		assert.NoError(t, err)

		doneCh := make(chan error)
		buf := make([]byte, 32)

		go func() {
			for {
				var ppi PayloadProtocolIdentifier
				n, ppi, err = s1.ReadSCTP(buf)
				if err != nil {
					doneCh <- err

					return
				}

				assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")
				assert.Equal(t, n, len(msg), "unexpected length of received data")
			}
		}()

	loop:
		for {
			br.Process()
			select {
			case err = <-doneCh:
				assert.Equal(t, io.EOF, err, "should end with EOF")

				break loop
			default:
			}
		}

		closeAssociationPair(br, a0, a1)
	})

	t.Run("Close both ways", func(t *testing.T) {
		checkGoroutineLeaks(t)

		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 1
		const msg = "ABC"
		br := test.NewBridge()

		a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
		assert.NoError(t, err, "failed to create associations")

		s0, s1, err := establishSessionPair(br, a0, a1, si)
		assert.NoError(t, err, "failed to establish session pair")

		assert.Equal(t, 0, a0.BufferedAmount(), "incorrect bufferedAmount")

		// send a message from s0 to s1
		n, err := s0.WriteSCTP([]byte(msg), PayloadTypeWebRTCBinary)
		assert.NoError(t, err)
		assert.Equal(t, len(msg), n, "unexpected length of received data")
		assert.Equal(t, len(msg), a0.BufferedAmount(), "incorrect bufferedAmount")

		// close s0 as soon as the message is sent
		err = s0.Close()
		assert.NoError(t, err)

		doneCh := make(chan error)
		buf := make([]byte, 32)

		go func() {
			for {
				var ppi PayloadProtocolIdentifier
				n, ppi, err = s1.ReadSCTP(buf)
				if err != nil {
					doneCh <- err

					return
				}

				assert.Equal(t, ppi, PayloadTypeWebRTCBinary, "unexpected ppi")
				assert.Equal(t, n, len(msg), "unexpected length of received data")
			}
		}()

	loop0:
		for {
			br.Process()
			select {
			case err = <-doneCh:
				assert.Equal(t, io.EOF, err, "should end with EOF")

				break loop0
			default:
			}
		}

		// send reset from s1
		err = s1.Close()
		assert.NoError(t, err)

		go func() {
			for {
				_, _, err = s0.ReadSCTP(buf)
				assert.Equal(t, io.EOF, err, "should be EOF")
				if err != nil {
					doneCh <- err

					return
				}
			}
		}()

	loop1:
		for {
			br.Process()
			select {
			case <-doneCh:
				break loop1
			default:
			}
		}

		time.Sleep(2 * time.Second)

		closeAssociationPair(br, a0, a1)
	})
}

func TestAssocResetResetsInterleavingCounters(t *testing.T) {
	t.Run("outbound reset response resets SSN and ordered and unordered MIDs", func(t *testing.T) {
		lim := test.TimeOut(time.Second * 10)
		defer lim.Stop()

		const si uint16 = 1
		br := test.NewBridge()
		a0, a1, err := createNewAssociationPairWithInterleaving(br, ackModeNoDelay, 0, true, true)
		require.NoError(t, err, "failed to create associations")
		defer closeAssociationPair(br, a0, a1)

		s0, _, err := establishSessionPair(br, a0, a1, si)
		require.NoError(t, err, "failed to establish session pair")

		s0.SetReliabilityParams(false, ReliabilityTypeReliable, 0)
		n, err := s0.WriteSCTP([]byte("ordered"), PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		require.Equal(t, len("ordered"), n)

		s0.SetReliabilityParams(true, ReliabilityTypeReliable, 0)
		n, err = s0.WriteSCTP([]byte("unordered"), PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		require.Equal(t, len("unordered"), n)
		flushBuffers(br, a0, a1)

		s0.lock.Lock()
		s0.sequenceNumber = 9
		require.Greater(t, s0.nextOrderedMID, uint32(0), "ordered MID should have advanced before reset")
		require.Greater(t, s0.nextUnorderedMID, uint32(0), "unordered MID should have advanced before reset")
		s0.lock.Unlock()

		require.NoError(t, s0.Close())
		var (
			pendingReconfigs int
			sequenceNumber   uint16
			nextOrderedMID   uint32
			nextUnorderedMID uint32
		)
		require.Eventually(t, func() bool {
			br.Process()

			a0.lock.RLock()
			pendingReconfigs = len(a0.reconfigs)
			a0.lock.RUnlock()

			s0.lock.RLock()
			sequenceNumber = s0.sequenceNumber
			nextOrderedMID = s0.nextOrderedMID
			nextUnorderedMID = s0.nextUnorderedMID
			s0.lock.RUnlock()

			return pendingReconfigs == 0 &&
				sequenceNumber == 0 &&
				nextOrderedMID == 0 &&
				nextUnorderedMID == 0
		}, 5*time.Second, 10*time.Millisecond,
			"reset response should clear pending reconfig and reset counters: pending=%d ssn=%d orderedMID=%d unorderedMID=%d",
			pendingReconfigs, sequenceNumber, nextOrderedMID, nextUnorderedMID)
	})

	t.Run("inbound reset removes stream so recreated stream starts from zero", func(t *testing.T) {
		const (
			si            uint16 = 1
			unopenedSID   uint16 = 2
			unaffectedSID uint16 = 3
		)
		assoc := &Association{
			payloadQueue:        newReceivePayloadQueue(64),
			streams:             map[uint16]*Stream{},
			pendingInboundSSNs:  map[uint16]uint16{unopenedSID: 5, unaffectedSID: 3},
			pendingInboundMIDs:  map[uint16]uint32{unopenedSID: 9, unaffectedSID: 4},
			reconfigRequests:    map[uint32]*paramOutgoingResetRequest{},
			log:                 logging.NewDefaultLoggerFactory().NewLogger("sctp-test"),
			sourcePort:          5000,
			destinationPort:     5000,
			peerVerificationTag: 1,
		}
		stream := assoc.createStream(si, false)
		require.NotNil(t, stream)

		stream.reassemblyQueue.nextSSN = 7
		stream.reassemblyQueue.nextMID = 11
		stream.sequenceNumber = 13
		stream.nextOrderedMID = 17
		stream.nextUnorderedMID = 19

		resetRequest := &paramOutgoingResetRequest{
			reconfigRequestSequenceNumber: 1,
			senderLastTSN:                 0,
			streamIdentifiers:             []uint16{si, unopenedSID},
		}
		assoc.reconfigRequests[resetRequest.reconfigRequestSequenceNumber] = resetRequest

		assoc.lock.Lock()
		resp := assoc.resetStreamsIfAny(resetRequest)
		assoc.lock.Unlock()
		require.NotNil(t, resp)
		require.NotContains(t, assoc.streams, si, "inbound reset should remove the visible stream")
		assert.Equal(t, map[uint16]uint16{unaffectedSID: 3}, assoc.pendingInboundSSNs)
		assert.Equal(t, map[uint16]uint32{unaffectedSID: 4}, assoc.pendingInboundMIDs)
		assert.Equal(t, map[uint16]struct{}{si: {}, unopenedSID: {}}, assoc.resetInboundStreams)

		stream.lock.RLock()
		assert.Equal(t, io.EOF, stream.readErr, "inbound reset should close reads on the old stream")
		stream.lock.RUnlock()

		recreated := assoc.getOrCreateStream(si, false, PayloadTypeWebRTCBinary)
		require.NotNil(t, recreated)
		assert.Equal(t, uint16(0), recreated.reassemblyQueue.nextSSN, "recreated inbound SSN should start at zero")
		assert.Equal(t, uint32(0), recreated.reassemblyQueue.nextMID, "recreated inbound MID should start at zero")
		assert.Equal(t, uint16(0), recreated.sequenceNumber, "recreated outbound SSN should start at zero")
		assert.Equal(t, uint32(0), recreated.nextOrderedMID, "recreated ordered MID should start at zero")
		assert.Equal(t, uint32(0), recreated.nextUnorderedMID, "recreated unordered MID should start at zero")
	})
}

func TestReconfigRequestLimitAcrossTSNWraparound(t *testing.T) {
	for _, tc := range []struct {
		name          string
		peerLastTSN   uint32
		senderLastTSN uint32
		expectedErr   error
	}{
		{"future TSN", math.MaxUint32, 0, ErrTooManyReconfigRequests},
		{"acknowledged TSN", 0, math.MaxUint32, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assoc := createTestAssociation(t, Config{})
			assoc.payloadQueue.init(tc.peerLastTSN)
			for sequence := range maxReconfigRequests {
				sequenceNumber := uint32(sequence)
				assoc.reconfigRequests[sequenceNumber] = &paramOutgoingResetRequest{
					reconfigRequestSequenceNumber: sequenceNumber,
					senderLastTSN:                 tc.peerLastTSN + 1,
				}
			}

			request := &paramOutgoingResetRequest{
				reconfigRequestSequenceNumber: maxReconfigRequests,
				senderLastTSN:                 tc.senderLastTSN,
			}
			reply, err := assoc.handleReconfigParam(request)
			if tc.expectedErr != nil {
				require.ErrorIs(t, err, tc.expectedErr)
				require.Nil(t, reply)
			} else {
				require.NoError(t, err)
				require.NotNil(t, reply)
			}
			require.Len(t, assoc.reconfigRequests, maxReconfigRequests)
			require.NotContains(t, assoc.reconfigRequests, request.reconfigRequestSequenceNumber)
		})
	}
}

func TestDeferredResetRespondsOnCompletion(t *testing.T) {
	assoc := createTestAssociation(t, Config{})
	assoc.payloadQueue.init(math.MaxUint32 - 1)

	request := &paramOutgoingResetRequest{
		reconfigRequestSequenceNumber: 1,
		senderLastTSN:                 0,
	}
	reply, err := assoc.handleReconfigParam(request)
	require.NoError(t, err)
	require.NotNil(t, reply)
	require.Len(t, reply.chunks, 1)
	progressChunk, ok := reply.chunks[0].(*chunkReconfig)
	require.True(t, ok)
	progress, ok := progressChunk.paramA.(*paramReconfigResponse)
	require.True(t, ok)
	require.Equal(t, reconfigResultInProgress, progress.result)

	require.True(t, assoc.payloadQueue.push(math.MaxUint32))
	require.Empty(t, assoc.handlePeerLastTSNAndAcknowledgement(false))
	require.Contains(t, assoc.reconfigRequests, request.reconfigRequestSequenceNumber)

	require.True(t, assoc.payloadQueue.push(0))
	replies := assoc.handlePeerLastTSNAndAcknowledgement(false)
	require.Len(t, replies, 1)
	require.Len(t, replies[0].chunks, 1)
	completionChunk, ok := replies[0].chunks[0].(*chunkReconfig)
	require.True(t, ok)
	response, ok := completionChunk.paramA.(*paramReconfigResponse)
	require.True(t, ok)
	require.Equal(t, reconfigResultSuccessPerformed, response.result)
	require.Equal(t, request.reconfigRequestSequenceNumber, response.reconfigResponseSequenceNumber)
	require.Empty(t, assoc.reconfigRequests)
}

func TestAssocAbort(t *testing.T) {
	lim := test.TimeOut(time.Second * 10)
	defer lim.Stop()

	const si uint16 = 1
	br := test.NewBridge()

	a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
	assert.NoError(t, err)

	abort := &chunkAbort{
		errorCauses: []errorCause{&errorCauseProtocolViolation{
			errorCauseHeader: errorCauseHeader{code: protocolViolation},
		}},
	}
	packet, err := a0.marshalPacket(a0.createPacket([]chunk{abort}))
	assert.NoError(t, err)

	_, remoteStream, err := establishSessionPair(br, a0, a1, si)
	assert.NoError(t, err)

	// Both associations are established
	assert.Equal(t, established, a0.getState())
	assert.Equal(t, established, a1.getState())

	_, err = a0.netConn.Write(packet)
	assert.NoError(t, err)
	flushBuffers(br, a0, a1)

	// There is a little delay before changing the state to closed
	time.Sleep(10 * time.Millisecond)

	// The receiving association should be closed because it got an ABORT
	assert.Equal(t, established, a0.getState())
	assert.Equal(t, closed, a1.getState())

	_, err = remoteStream.Read(make([]byte, 1))
	assert.ErrorIs(t, err, ErrChunk)
	assert.False(t, errors.Is(err, ErrUserInitiatedAbort))

	closeAssociationPair(br, a0, a1)
}

type fakeEchoConn struct {
	echo      chan []byte
	done      chan struct{}
	closed    chan struct{}
	once      sync.Once
	closeOnce sync.Once
	errClose  error
	mu        sync.Mutex

	bytesSent     uint64
	bytesReceived uint64

	mtu  uint32
	cwnd uint32
	rwnd uint32
	srtt float64
}

func newFakeEchoConn(errClose error) *fakeEchoConn {
	return &fakeEchoConn{
		echo:     make(chan []byte, 1),
		done:     make(chan struct{}),
		closed:   make(chan struct{}),
		mtu:      initialMTU,
		cwnd:     min32(4*initialMTU, max32(2*initialMTU, 4380)),
		rwnd:     initialRecvBufSize,
		errClose: errClose,
	}
}

func (c *fakeEchoConn) Read(b []byte) (int, error) {
	r, ok := <-c.echo
	if ok {
		copy(b, r)
		c.once.Do(func() { close(c.done) })

		c.mu.Lock()
		c.bytesReceived += uint64(len(r))
		c.mu.Unlock()

		return len(r), nil
	}

	return 0, io.EOF
}

func (c *fakeEchoConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.closed:
		return 0, io.EOF
	default:
	}
	c.echo <- b
	c.bytesSent += uint64(len(b))

	return len(b), nil
}

func (c *fakeEchoConn) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		defer c.mu.Unlock()

		close(c.echo)
		close(c.closed)
	})

	return c.errClose
}
func (c *fakeEchoConn) LocalAddr() net.Addr              { return nil }
func (c *fakeEchoConn) RemoteAddr() net.Addr             { return nil }
func (c *fakeEchoConn) SetDeadline(time.Time) error      { return nil }
func (c *fakeEchoConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fakeEchoConn) SetWriteDeadline(time.Time) error { return nil }

func TestRoutineLeak(t *testing.T) {
	loggerFactory := logging.NewDefaultLoggerFactory()
	t.Run("Close failed", func(t *testing.T) {
		checkGoroutineLeaks(t)

		conn := newFakeEchoConn(io.EOF)
		assoc, err := Client(Config{NetConn: conn, LoggerFactory: loggerFactory})
		assert.Equal(t, nil, err, "errored to initialize Client")

		<-conn.done

		err = assoc.Close()
		assert.Equal(t, io.EOF, err, "Close() should fail with EOF")

		select {
		case _, ok := <-assoc.closeWriteLoopCh:
			assert.False(t, ok, "closeWriteLoopCh should be closed")
		default:
			assert.Fail(t, "closeWriteLoopCh is expected to be closed, but not")
		}
		_ = assoc
	})
	t.Run("Connection closed by remote host", func(t *testing.T) {
		checkGoroutineLeaks(t)

		conn := newFakeEchoConn(nil)
		a, err := Client(Config{NetConn: conn, LoggerFactory: loggerFactory})
		assert.Equal(t, nil, err, "errored to initialize Client")

		<-conn.done

		err = conn.Close() // close connection
		assert.Equal(t, nil, err, "fake connection returned unexpected error")
		<-conn.closed
		<-time.After(10 * time.Millisecond) // switch context to make read/write loops finished

		select {
		case _, ok := <-a.closeWriteLoopCh:
			assert.False(t, ok, "closeWriteLoopCh should be closed")
		default:
			assert.Fail(t, "closeWriteLoopCh is expected to be closed, but not")
		}
	})
}

func TestStats(t *testing.T) {
	loggerFactory := logging.NewDefaultLoggerFactory()

	conn := newFakeEchoConn(nil)
	assoc, err := Client(Config{NetConn: conn, LoggerFactory: loggerFactory})
	assert.Equal(t, nil, err, "errored to initialize Client")

	<-conn.done

	assert.NoError(t, assoc.Close())

	conn.mu.Lock()
	defer conn.mu.Unlock()
	assert.Equal(t, conn.bytesReceived, assoc.BytesReceived())
	assert.Equal(t, conn.bytesSent, assoc.BytesSent())
	assert.Equal(t, conn.mtu, assoc.MTU())
	assert.Equal(t, conn.cwnd, assoc.CWND())
	assert.Equal(t, conn.rwnd, assoc.RWND())
	assert.Equal(t, conn.srtt, assoc.SRTT())
}

func TestAssocHandleInit(t *testing.T) {
	loggerFactory := logging.NewDefaultLoggerFactory()

	handleInitTest := func(t *testing.T, initialState uint32, expectErr bool) {
		t.Helper()

		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})
		assoc.setState(initialState)
		pkt := &packet{
			sourcePort:      5001,
			destinationPort: 5002,
		}
		init := &chunkInit{}
		init.initialTSN = 1234
		init.numOutboundStreams = 1001
		init.numInboundStreams = 1002
		init.initiateTag = 5678
		init.advertisedReceiverWindowCredit = 512 * 1024
		setSupportedExtensions(&init.chunkInitCommon, false)

		_, err := assoc.handleInit(pkt, init)
		if expectErr {
			assert.Error(t, err, "should fail")

			return
		}
		assert.NoError(t, err, "should succeed")
		assert.Equal(t, init.initialTSN-1, assoc.peerLastTSN(), "should match")
		assert.Equal(t, uint16(1001), assoc.myMaxNumOutboundStreams, "should match")
		assert.Equal(t, uint16(1002), assoc.myMaxNumInboundStreams, "should match")
		assert.Equal(t, uint32(5678), assoc.peerVerificationTag, "should match")
		assert.Equal(t, pkt.sourcePort, assoc.destinationPort, "should match")
		assert.Equal(t, pkt.destinationPort, assoc.sourcePort, "should match")
		assert.True(t, assoc.useForwardTSN, "should be set to true")
	}

	t.Run("normal", func(t *testing.T) {
		handleInitTest(t, closed, false)
	})

	t.Run("unexpected new association in established state", func(t *testing.T) {
		handleInitTest(t, established, true)
	})

	t.Run("duplicate init in established state", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})
		assoc.setState(established)
		assoc.sourcePort = 5002
		assoc.destinationPort = 5001
		assoc.peerVerificationTag = 5678
		assoc.payloadQueue.init(99)
		pkt := &packet{
			sourcePort:      5001,
			destinationPort: 5002,
		}
		init := &chunkInit{
			chunkInitCommon: chunkInitCommon{
				initialTSN:                     1234,
				numOutboundStreams:             1001,
				numInboundStreams:              1002,
				initiateTag:                    5678,
				advertisedReceiverWindowCredit: 512 * 1024,
			},
		}

		packets, err := assoc.handleInit(pkt, init)
		require.NoError(t, err)
		assert.Empty(t, packets)
		assert.Equal(t, established, assoc.getState())
		assert.Equal(t, uint32(5678), assoc.peerVerificationTag)
		assert.Equal(t, uint32(99), assoc.peerLastTSN())
	})

	t.Run("shutdownAckSent matching ports retransmits shutdown ack", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})
		assoc.setState(shutdownAckSent)
		assoc.sourcePort = 5002
		assoc.destinationPort = 5001
		assoc.willSendShutdown = true
		require.True(t, assoc.t2Shutdown.start(1000))
		t.Cleanup(assoc.t2Shutdown.close)

		pkt := &packet{
			sourcePort:      5001,
			destinationPort: 5002,
		}
		init := &chunkInit{
			chunkInitCommon: chunkInitCommon{
				initialTSN:                     1234,
				numOutboundStreams:             1001,
				numInboundStreams:              1002,
				initiateTag:                    5678,
				advertisedReceiverWindowCredit: 512 * 1024,
			},
		}

		packets, err := assoc.handleInit(pkt, init)
		require.NoError(t, err)
		assert.Empty(t, packets)
		assert.Equal(t, shutdownAckSent, assoc.getState())
		assert.False(t, assoc.willSendShutdown)
		assert.True(t, assoc.willSendShutdownAck)
		assert.False(t, assoc.t2Shutdown.isRunning())

		rawPackets, ok := assoc.gatherOutbound()
		require.True(t, ok)
		require.Len(t, rawPackets, 1)
		assert.True(t, assoc.t2Shutdown.isRunning())

		shutdownAckPacket := &packet{}
		require.NoError(t, shutdownAckPacket.unmarshal(false, rawPackets[0]))
		require.Len(t, shutdownAckPacket.chunks, 1)
		require.IsType(t, &chunkShutdownAck{}, shutdownAckPacket.chunks[0])
	})

	t.Run("shutdownAckSent mismatched ports does not retransmit shutdown ack", func(t *testing.T) {
		assoc := createTestAssociation(t, Config{
			NetConn:       &dumbConn{},
			LoggerFactory: loggerFactory,
		})
		assoc.setState(shutdownAckSent)
		assoc.sourcePort = 6002
		assoc.destinationPort = 6001
		require.True(t, assoc.t2Shutdown.start(1000))
		t.Cleanup(assoc.t2Shutdown.close)

		pkt := &packet{
			sourcePort:      5001,
			destinationPort: 5002,
		}
		init := &chunkInit{
			chunkInitCommon: chunkInitCommon{
				initialTSN:                     1234,
				numOutboundStreams:             1001,
				numInboundStreams:              1002,
				initiateTag:                    5678,
				advertisedReceiverWindowCredit: 512 * 1024,
			},
		}

		packets, err := assoc.handleInit(pkt, init)
		require.NoError(t, err)
		assert.Empty(t, packets)
		assert.Equal(t, shutdownAckSent, assoc.getState())
		assert.False(t, assoc.willSendShutdown)
		assert.False(t, assoc.willSendShutdownAck)
		assert.True(t, assoc.t2Shutdown.isRunning())

		rawPackets, ok := assoc.gatherOutbound()
		assert.True(t, ok)
		assert.Empty(t, rawPackets)
	})

	t.Run("unexpected state shutdownPending", func(t *testing.T) {
		handleInitTest(t, shutdownPending, true)
	})

	t.Run("unexpected state shutdownReceived", func(t *testing.T) {
		handleInitTest(t, shutdownReceived, true)
	})

	t.Run("unexpected state shutdownSent", func(t *testing.T) {
		handleInitTest(t, shutdownSent, true)
	})
}

func TestAssocMaxMessageSize(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		loggerFactory := logging.NewDefaultLoggerFactory()
		a := createTestAssociation(t, Config{
			LoggerFactory: loggerFactory,
		})
		assert.NotNil(t, a, "should succeed")
		assert.Equal(t, uint32(65536), a.MaxMessageSize(), "should match")

		s := a.createStream(1, false)
		assert.NotNil(t, s, "should succeed")

		p := make([]byte, 65537)
		var err error
		_, err = s.WriteSCTP(p[:65536], s.defaultPayloadType)
		assert.False(t, strings.Contains(err.Error(), "larger than maximum"), "should be false")

		_, err = s.WriteSCTP(p[:65537], s.defaultPayloadType)
		assert.True(t, strings.Contains(err.Error(), "larger than maximum"), "should be false")
	})

	t.Run("explicit", func(t *testing.T) {
		loggerFactory := logging.NewDefaultLoggerFactory()
		a := createTestAssociation(t, Config{
			MaxMessageSize: 30000,
			LoggerFactory:  loggerFactory,
		})
		assert.NotNil(t, a, "should succeed")
		assert.Equal(t, uint32(30000), a.MaxMessageSize(), "should match")

		s := a.createStream(1, false)
		assert.NotNil(t, s, "should succeed")

		p := make([]byte, 30001)
		var err error
		_, err = s.WriteSCTP(p[:30000], s.defaultPayloadType)
		assert.False(t, strings.Contains(err.Error(), "larger than maximum"), "should be false")

		_, err = s.WriteSCTP(p[:30001], s.defaultPayloadType)
		assert.True(t, strings.Contains(err.Error(), "larger than maximum"), "should be false")
	})

	t.Run("set value", func(t *testing.T) {
		loggerFactory := logging.NewDefaultLoggerFactory()
		a := createTestAssociation(t, Config{
			LoggerFactory: loggerFactory,
		})
		assert.NotNil(t, a, "should succeed")
		assert.Equal(t, uint32(65536), a.MaxMessageSize(), "should match")
		a.SetMaxMessageSize(20000)
		assert.Equal(t, uint32(20000), a.MaxMessageSize(), "should match")
	})
}

type dumbConnInboundHandler func([]byte)

type dumbConn2 struct {
	net.Conn
	packets              [][]byte
	closed               bool
	localAddr            net.Addr
	remoteAddr           net.Addr
	remoteInboundHandler dumbConnInboundHandler
	mutex                sync.Mutex
	cond                 *sync.Cond
}

func newDumbConn2(localAddr, remoteAddr net.Addr) *dumbConn2 {
	c := &dumbConn2{
		packets:    [][]byte{},
		localAddr:  localAddr,
		remoteAddr: remoteAddr,
	}
	c.cond = sync.NewCond(&c.mutex)

	return c
}

func (c *dumbConn2) setRemoteHandler(handler dumbConnInboundHandler) {
	c.mutex.Lock()
	c.remoteInboundHandler = handler
	c.mutex.Unlock()
}

// Implement the net.Conn interface methods.
func (c *dumbConn2) Read(b []byte) (n int, err error) {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	for {
		if len(c.packets) > 0 {
			packet := c.packets[0]
			c.packets = c.packets[1:]
			n := copy(b, packet)

			return n, nil
		}

		if c.closed {
			return 0, io.EOF
		}

		c.cond.Wait()
	}
}

func (c *dumbConn2) Write(b []byte) (int, error) {
	c.mutex.Lock()
	closed := c.closed
	c.mutex.Unlock()

	if closed {
		return 0, &net.OpError{Op: "write", Net: "udp", Addr: c.remoteAddr, Err: net.ErrClosed}
	}
	c.remoteInboundHandler(b)

	return len(b), nil
}

func (c *dumbConn2) Close() error {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	c.closed = true
	c.cond.Signal()

	return nil
}

func (c *dumbConn2) LocalAddr() net.Addr {
	// Unused by Association
	return c.localAddr
}

func (c *dumbConn2) RemoteAddr() net.Addr {
	// Unused by Association
	return c.remoteAddr
}

func (c *dumbConn2) SetDeadline(time.Time) error      { return nil }
func (c *dumbConn2) SetReadDeadline(time.Time) error  { return nil }
func (c *dumbConn2) SetWriteDeadline(time.Time) error { return nil }

func (c *dumbConn2) inboundHandler(packet []byte) {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	if !c.closed {
		c.packets = append(c.packets, packet)
		c.cond.Signal()
	}
}

// crateUDPConnPair creates a pair of net.UDPConn objects that are connected with each other.
func createUDPConnPair() (net.Conn, net.Conn) {
	addr1 := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1234}
	addr2 := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5678}
	conn1 := newDumbConn2(addr1, addr2)
	conn2 := newDumbConn2(addr2, addr1)
	conn1.setRemoteHandler(conn2.inboundHandler)
	conn2.setRemoteHandler(conn1.inboundHandler)

	return conn1, conn2
}

func createAssocs() (*Association, *Association, error) { //nolint:cyclop
	udp1, udp2 := createUDPConnPair()

	loggerFactory := logging.NewDefaultLoggerFactory()

	a1Chan := make(chan any)
	a2Chan := make(chan any)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go func() {
		a, err2 := ClientContext(ctx, Config{
			NetConn:       udp1,
			LoggerFactory: loggerFactory,
		})
		if err2 != nil {
			a1Chan <- err2
		} else {
			a1Chan <- a
		}
	}()

	go func() {
		a, err2 := ClientContext(ctx, Config{
			NetConn:       udp2,
			LoggerFactory: loggerFactory,
		})
		if err2 != nil {
			a2Chan <- err2
		} else {
			a2Chan <- a
		}
	}()

	var a1 *Association
	var a2 *Association

loop:
	for {
		select {
		case v1 := <-a1Chan:
			switch v := v1.(type) {
			case *Association:
				a1 = v
				if a2 != nil {
					break loop
				}
			case error:
				return nil, nil, v
			}
		case v2 := <-a2Chan:
			switch v := v2.(type) {
			case *Association:
				a2 = v
				if a1 != nil {
					break loop
				}
			case error:
				return nil, nil, v
			}
		}
	}

	return a1, a2, nil
}

// udpDiscardReader blocks all reads after block is set to true.
// This allows us to send arbitrary packets on a stream and block the packets received in response.
type udpDiscardReader struct {
	net.Conn
	ctx   context.Context //nolint:containedctx
	block atomic.Bool
}

func (d *udpDiscardReader) Read(b []byte) (n int, err error) {
	if d.block.Load() {
		<-d.ctx.Done()

		return 0, d.ctx.Err()
	}

	return d.Conn.Read(b)
}

func createAssociationPair(udpConn1 net.Conn, udpConn2 net.Conn) (*Association, *Association, error) {
	return createAssociationPairWithConfig(udpConn1, udpConn2, Config{})
}

//nolint:cyclop
func createAssociationPairWithConfig(udpConn1 net.Conn, udpConn2 net.Conn, config Config) (*Association, *Association, error) {
	loggerFactory := logging.NewDefaultLoggerFactory()

	a1Chan := make(chan any)
	a2Chan := make(chan any)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go func() {
		cfg := config
		cfg.NetConn = udpConn1
		cfg.LoggerFactory = loggerFactory
		a, err2 := ClientContext(ctx, cfg)
		if err2 != nil {
			a1Chan <- err2
		} else {
			a1Chan <- a
		}
	}()

	go func() {
		cfg := config
		cfg.NetConn = udpConn2
		cfg.LoggerFactory = loggerFactory
		if cfg.MaxReceiveBufferSize == 0 {
			cfg.MaxReceiveBufferSize = 100_000
		}
		a, err2 := ClientContext(ctx, cfg)
		if err2 != nil {
			a2Chan <- err2
		} else {
			a2Chan <- a
		}
	}()

	var a1 *Association
	var a2 *Association

loop:
	for {
		select {
		case v1 := <-a1Chan:
			switch v := v1.(type) {
			case *Association:
				a1 = v
				if a2 != nil {
					break loop
				}
			case error:
				return nil, nil, v
			}
		case v2 := <-a2Chan:
			switch v := v2.(type) {
			case *Association:
				a2 = v
				if a1 != nil {
					break loop
				}
			case error:
				return nil, nil, v
			}
		}
	}

	return a1, a2, nil
}

func noErrorClose(t *testing.T, closeF func() error) {
	t.Helper()
	require.NoError(t, closeF())
}

// blockingCloseConn simulates a TCP/TLS connection where Close blocks, and Read
// only unblocks when a past read deadline is set.
type blockingCloseConn struct {
	readBlocked  chan struct{}
	closeBlocked chan struct{}
	once         sync.Once
}

func newBlockingCloseConn() *blockingCloseConn {
	return &blockingCloseConn{
		readBlocked:  make(chan struct{}),
		closeBlocked: make(chan struct{}),
	}
}

func (c *blockingCloseConn) unblockRead() {
	c.once.Do(func() { close(c.readBlocked) })
}

func (c *blockingCloseConn) Read(_ []byte) (int, error) {
	<-c.readBlocked

	return 0, os.ErrDeadlineExceeded
}

func (c *blockingCloseConn) Write(p []byte) (int, error) { return len(p), nil }

func (c *blockingCloseConn) Close() error {
	<-c.closeBlocked
	c.unblockRead()

	return nil
}

func (c *blockingCloseConn) LocalAddr() net.Addr                { return &net.IPAddr{} }
func (c *blockingCloseConn) RemoteAddr() net.Addr               { return &net.IPAddr{} }
func (c *blockingCloseConn) SetDeadline(_ time.Time) error      { return nil }
func (c *blockingCloseConn) SetWriteDeadline(_ time.Time) error { return nil }

func (c *blockingCloseConn) SetReadDeadline(t time.Time) error {
	if !t.IsZero() && !t.After(time.Now()) {
		c.unblockRead()
	}

	return nil
}

func TestAssociationAbortUnblocksStuckRead(t *testing.T) {
	conn := newBlockingCloseConn()
	assoc := createTestAssociation(t, Config{
		NetConn:       conn,
		LoggerFactory: logging.NewDefaultLoggerFactory(),
	})
	assoc.initServer()

	done := make(chan struct{})
	go func() {
		assoc.Abort("abort read")
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
		require.FailNow(t, "Abort did not return while read loop was blocked")
	}

	close(conn.closeBlocked)
}

// blockingWriteConn simulates a connection whose Write blocks until a write
// deadline is set, SetWriteDeadline unblocks the pending Write immediately.
type blockingWriteConn struct {
	readBlocked         chan struct{}
	writeBlocked        chan struct{}
	writeDeadlineCalled chan struct{}
	unblockReadOnce     sync.Once
	unblockWriteOnce    sync.Once
}

func newBlockingWriteConn() *blockingWriteConn {
	return &blockingWriteConn{
		readBlocked:         make(chan struct{}),
		writeBlocked:        make(chan struct{}),
		writeDeadlineCalled: make(chan struct{}, 1),
	}
}

func (c *blockingWriteConn) Read(_ []byte) (int, error) {
	<-c.readBlocked

	return 0, os.ErrDeadlineExceeded
}

func (c *blockingWriteConn) Write(p []byte) (int, error) {
	<-c.writeBlocked

	return len(p), nil
}

func (c *blockingWriteConn) Close() error                  { return nil }
func (c *blockingWriteConn) LocalAddr() net.Addr           { return &net.IPAddr{} }
func (c *blockingWriteConn) RemoteAddr() net.Addr          { return &net.IPAddr{} }
func (c *blockingWriteConn) SetDeadline(_ time.Time) error { return nil }

func (c *blockingWriteConn) SetWriteDeadline(_ time.Time) error {
	c.unblockWriteOnce.Do(func() { close(c.writeBlocked) })
	select {
	case c.writeDeadlineCalled <- struct{}{}:
	default:
	}

	return nil
}

func (c *blockingWriteConn) SetReadDeadline(t time.Time) error {
	if !t.IsZero() && !t.After(time.Now()) {
		c.unblockReadOnce.Do(func() { close(c.readBlocked) })
	}

	return nil
}

func TestAssociationAbortSetsWriteDeadline(t *testing.T) {
	conn := newBlockingWriteConn()
	assoc := createTestAssociation(t, Config{
		NetConn:       conn,
		LoggerFactory: logging.NewDefaultLoggerFactory(),
	})
	assoc.initServer()

	done := make(chan struct{})
	go func() {
		assoc.Abort("abort write deadline")
		close(done)
	}()

	select {
	case <-conn.writeDeadlineCalled:
	case <-time.After(200 * time.Millisecond):
		require.FailNow(t, "Abort did not call SetWriteDeadline")
	}

	select {
	case <-done:
	case <-time.After(300 * time.Millisecond):
		require.FailNow(t, "Abort did not return promptly")
	}
}

type writeErrorConn struct {
	readStarted  chan struct{}
	writeStarted chan struct{}
	failWrite    chan struct{}
	closed       chan struct{}
	readOnce     sync.Once
	writeOnce    sync.Once
	closeOnce    sync.Once
	closeCalls   atomic.Int32
}

func newWriteErrorConn() *writeErrorConn {
	return &writeErrorConn{
		readStarted:  make(chan struct{}),
		writeStarted: make(chan struct{}),
		failWrite:    make(chan struct{}),
		closed:       make(chan struct{}),
	}
}

func (c *writeErrorConn) Read(_ []byte) (int, error) {
	c.readOnce.Do(func() { close(c.readStarted) })
	<-c.closed

	return 0, net.ErrClosed
}

func (c *writeErrorConn) Write(_ []byte) (int, error) {
	c.writeOnce.Do(func() { close(c.writeStarted) })
	<-c.failWrite

	return 0, errConnWrite
}

func (c *writeErrorConn) Close() error {
	c.closeCalls.Add(1)
	c.closeOnce.Do(func() { close(c.closed) })

	return nil
}

func (c *writeErrorConn) LocalAddr() net.Addr                { return &net.IPAddr{} }
func (c *writeErrorConn) RemoteAddr() net.Addr               { return &net.IPAddr{} }
func (c *writeErrorConn) SetDeadline(_ time.Time) error      { return nil }
func (c *writeErrorConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *writeErrorConn) SetWriteDeadline(_ time.Time) error { return nil }

func TestAssociationWriteFailureClosesTransport(t *testing.T) { //nolint:cyclop
	conn := newWriteErrorConn()
	assoc := createTestAssociation(t, Config{
		NetConn:       conn,
		LoggerFactory: logging.NewDefaultLoggerFactory(),
	})
	assoc.initClient()

	select {
	case <-conn.readStarted:
	case <-time.After(time.Second):
		require.FailNow(t, "read loop did not start")
	}
	select {
	case <-conn.writeStarted:
	case <-time.After(time.Second):
		require.FailNow(t, "write loop did not start")
	}

	stream, err := assoc.OpenStream(1, PayloadTypeWebRTCString)
	require.NoError(t, err)

	streamReadDone := make(chan error, 1)
	go func() {
		_, readErr := stream.Read(make([]byte, 1))
		streamReadDone <- readErr
	}()

	close(conn.failWrite)

	select {
	case err = <-streamReadDone:
		require.Error(t, err)
	case <-time.After(time.Second):
		require.FailNow(t, "stream read remained blocked after write failure")
	}
	select {
	case <-assoc.readLoopCloseCh:
	case <-time.After(time.Second):
		require.FailNow(t, "association teardown remained blocked after write failure")
	}
	select {
	case <-assoc.closeWriteLoopCh:
	default:
		require.FailNow(t, "association shutdown waiters were not released after write failure")
	}

	require.Equal(t, int32(1), conn.closeCalls.Load())
	require.NoError(t, assoc.Close())
	require.Equal(t, int32(1), conn.closeCalls.Load())
}

// readMyNextTSN uses a lock to read the myNextTSN field of the association.
// Avoids a data race.
func readMyNextTSN(a *Association) uint32 {
	a.lock.Lock()
	defer a.lock.Unlock()

	return a.myNextTSN
}

func TestAssociationReceiveWindow(t *testing.T) {
	udp1, udp2 := createUDPConnPair()
	ctx, cancel := context.WithCancel(context.Background())
	dudp1 := &udpDiscardReader{Conn: udp1, ctx: ctx}
	// a1 is the association used for sending data
	// a2 is the association with receive window of 100kB which we will
	// try to bypass
	a1, a2, err := createAssociationPair(dudp1, udp2)
	require.NoError(t, err)
	defer noErrorClose(t, a2.Close)
	defer noErrorClose(t, a1.Close)
	s1, err := a1.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	defer s1.Close() // nolint:errcheck,gosec
	_, err = s1.WriteSCTP([]byte("hello"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	dudp1.block.Store(true)

	_, err = s1.WriteSCTP([]byte("hello"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	s2, err := a2.AcceptStream()
	require.NoError(t, err)
	require.Equal(t, uint16(1), s2.streamIdentifier)

	done := make(chan bool)
	go func() {
		chunks, _ := s1.packetize(make([]byte, 1000), PayloadTypeWebRTCBinary)
		chunks = chunks[:1]
		chunk := chunks[0]
		// Fake the TSN and enqueue 1 chunk with a very high tsn in the payload queue
		chunk.tsn = readMyNextTSN(a1) + 1e9
		for chunk.tsn > readMyNextTSN(a1) {
			select {
			case <-done:
				return
			default:
			}
			chunk.tsn--
			pp := a1.bundleDataChunksIntoPackets(chunks)
			for _, p := range pp {
				raw, err := p.marshal(true)
				if err != nil {
					return
				}
				_, err = a1.netConn.Write(raw)
				if err != nil {
					return
				}
			}
			if chunk.tsn%10 == 0 {
				time.Sleep(10 * time.Millisecond)
			}
		}
	}()

	for range 15 {
		bytesQueued := s2.getNumBytesInReassemblyQueue()

		if assert.Less(t, bytesQueued, 5_000_000, "too many bytes enqueued with receive window of 10kb") {
			break
		}
		t.Log("bytes queued", bytesQueued)
		time.Sleep(1 * time.Second)
	}
	close(done)
	cancel()
}

func TestAssociationFastRtxWnd(t *testing.T) {
	udp1, udp2 := createUDPConnPair()
	a1, a2, err := createAssociationPairWithConfig(udp1, udp2, Config{MinCwnd: 14000, FastRtxWnd: 14000})
	require.NoError(t, err)
	defer noErrorClose(t, a2.Close)
	defer noErrorClose(t, a1.Close)
	s1, err := a1.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	defer noErrorClose(t, s1.Close)
	_, err = s1.WriteSCTP([]byte("hello"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	_, err = a2.AcceptStream()
	require.NoError(t, err)

	a1.rtoMgr.setRTO(1000, true)
	// ack the hello packet
	time.Sleep(1 * time.Second)

	require.Equal(t, a1.minCwnd, a1.CWND())

	var shouldDrop atomic.Bool
	var dropCounter atomic.Uint32
	dbConn1, ok := udp1.(*dumbConn2)
	require.True(t, ok)
	dbConn2, ok := udp2.(*dumbConn2)
	require.True(t, ok)
	dbConn1.setRemoteHandler(func(packet []byte) {
		if !shouldDrop.Load() {
			dbConn2.inboundHandler(packet)
		} else {
			dropCounter.Add(1)
		}
	})

	// intercept SACK
	var lastSACK atomic.Pointer[chunkSelectiveAck]
	dbConn2.setRemoteHandler(func(buf []byte) {
		p := &packet{}
		require.NoError(t, p.unmarshal(true, buf))
		for _, c := range p.chunks {
			if ack, aok := c.(*chunkSelectiveAck); aok {
				lastSACK.Store(ack)
			}
		}
		dbConn1.inboundHandler(buf)
	})

	_, err = s1.WriteSCTP([]byte("hello"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return lastSACK.Load() != nil }, 1*time.Second, 10*time.Millisecond)

	shouldDrop.Store(true)
	// send packets and dropped
	buf := make([]byte, 700)
	for range 20 {
		_, err = s1.WriteSCTP(buf, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
	}

	require.Eventuallyf(t, func() bool { return dropCounter.Load() >= 15 }, 5*time.Second, 10*time.Millisecond, "drop %d", dropCounter.Load())

	require.Zero(t, a1.stats.getNumFastRetrans())
	require.False(t, a1.inFastRecovery)

	// sack to trigger fast retransmit
	ack := *(lastSACK.Load())
	ack.gapAckBlocks = []gapAckBlock{{start: 11}}
	for i := 11; i < 14; i++ {
		ack.gapAckBlocks[0].end = uint16(i) //nolint:gosec // G115
		pkt := a1.createPacket([]chunk{&ack})
		pktBuf, err1 := pkt.marshal(true)
		require.NoError(t, err1)
		dbConn1.inboundHandler(pktBuf)
	}

	require.Eventually(t, func() bool {
		a1.lock.RLock()
		defer a1.lock.RUnlock()

		return a1.inFastRecovery
	}, 5*time.Second, 10*time.Millisecond)
	require.GreaterOrEqual(t, uint64(10), a1.stats.getNumFastRetrans())

	// 7.2.4 b)  In fast-recovery AND the Cumulative TSN Ack Point advanced
	//     the miss indications are incremented for all TSNs reported missing
	//     in the SACK.
	a1.lock.Lock()
	lastTSN := a1.inflightQueue.chunks.Back().tsn
	lastTSNMinusTwo := lastTSN - 2
	lastChunk := a1.inflightQueue.chunks.Back()
	lastChunkMinusTwo, ok := a1.inflightQueue.get(lastTSNMinusTwo)
	a1.lock.Unlock()
	require.True(t, ok)
	require.True(t, lastTSN > ack.cumulativeTSNAck+uint32(ack.gapAckBlocks[0].end)+3)

	// sack with cumAckPoint advanced, lastTSN should not be marked as missing
	ack.cumulativeTSNAck++
	end := lastTSN - 1 - ack.cumulativeTSNAck
	//nolint:gosec // G115
	ack.gapAckBlocks = append(ack.gapAckBlocks, gapAckBlock{start: uint16(end), end: uint16(end)})
	pkt := a1.createPacket([]chunk{&ack})
	pktBuf, err := pkt.marshal(true)
	require.NoError(t, err)
	dbConn1.inboundHandler(pktBuf)
	require.Eventually(t, func() bool {
		a1.lock.Lock()
		defer a1.lock.Unlock()

		return lastChunkMinusTwo.missIndicator == 1 && lastChunk.missIndicator == 0
	}, 5*time.Second, 10*time.Millisecond)
}

func TestAssociationMaxTSNOffset(t *testing.T) {
	udp1, udp2 := createUDPConnPair()
	// a1 is the association used for sending data
	// a2 is the association with receive window of 100kB which we will
	// try to bypass
	a1, a2, err := createAssociationPair(udp1, udp2)
	require.NoError(t, err)
	defer noErrorClose(t, a2.Close)
	defer noErrorClose(t, a1.Close)
	s1, err := a1.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	defer noErrorClose(t, s1.Close)
	_, err = s1.WriteSCTP([]byte("hello"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	_, err = s1.WriteSCTP([]byte("hello"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	s2, err := a2.AcceptStream()
	require.NoError(t, err)
	require.Equal(t, uint16(1), s2.streamIdentifier)

	chunks, _ := s1.packetize(make([]byte, 1000), PayloadTypeWebRTCBinary)
	chunks = chunks[:1]
	sendChunk := func(tsn uint32) {
		chunk := chunks[0]
		// Fake the TSN and enqueue 1 chunk with a very high tsn in the payload queue
		chunk.tsn = tsn
		pp := a1.bundleDataChunksIntoPackets(chunks)
		for _, p := range pp {
			raw, err := p.marshal(true)
			assert.NoError(t, err)

			_, err = a1.netConn.Write(raw)
			assert.NoError(t, err)
		}
	}
	sendChunk(readMyNextTSN(a1) + 100_000)
	time.Sleep(100 * time.Millisecond)
	require.Less(t, s2.getNumBytesInReassemblyQueue(), 1000)

	sendChunk(readMyNextTSN(a1) + 10_000)
	time.Sleep(100 * time.Millisecond)
	require.Less(t, s2.getNumBytesInReassemblyQueue(), 1000)

	sendChunk(readMyNextTSN(a1) + minTSNOffset - 100)
	time.Sleep(100 * time.Millisecond)
	require.Greater(t, s2.getNumBytesInReassemblyQueue(), 1000)
}

func TestAssociation_Shutdown(t *testing.T) {
	checkGoroutineLeaks(t)

	a1, a2, err := createAssocs()
	require.NoError(t, err)

	s11, err := a1.OpenStream(1, PayloadTypeWebRTCString)
	require.NoError(t, err)

	s21, err := a2.OpenStream(1, PayloadTypeWebRTCString)
	require.NoError(t, err)

	testData := []byte("test")

	i, err := s11.Write(testData)
	assert.Equal(t, len(testData), i)
	assert.NoError(t, err)

	buf := make([]byte, len(testData))
	i, err = s21.Read(buf)
	assert.Equal(t, len(testData), i)
	assert.NoError(t, err)
	assert.Equal(t, testData, buf)

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	err = a1.Shutdown(ctx)
	require.NoError(t, err)

	// Wait for close read loop channels to prevent flaky tests.
	select {
	case <-a2.readLoopCloseCh:
	case <-time.After(1 * time.Second):
		assert.Fail(t, "timed out waiting for a2 read loop to close")
	}
}

func TestAssociation_ShutdownDuringWrite(t *testing.T) {
	checkGoroutineLeaks(t)

	a1, a2, err := createAssocs()
	require.NoError(t, err)

	s11, err := a1.OpenStream(1, PayloadTypeWebRTCString)
	require.NoError(t, err)

	s21, err := a2.OpenStream(1, PayloadTypeWebRTCString)
	require.NoError(t, err)

	writingDone := make(chan struct{})

	go func() {
		defer close(writingDone)

		var i byte

		for {
			i++

			if i%100 == 0 {
				time.Sleep(20 * time.Millisecond)
			}

			_, writeErr := s21.Write([]byte{i})
			if writeErr != nil {
				return
			}
		}
	}()

	testData := []byte("test")

	i, err := s11.Write(testData)
	assert.Equal(t, len(testData), i)
	assert.NoError(t, err)

	buf := make([]byte, len(testData))
	i, err = s21.Read(buf)
	assert.Equal(t, len(testData), i)
	assert.NoError(t, err)
	assert.Equal(t, testData, buf)

	// running this test with -race flag is very slow so timeout needs to be high.
	timeout := 5 * time.Minute

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	err = a1.Shutdown(ctx)
	require.NoError(t, err, "timed out waiting for a1 shutdown to complete")

	select {
	case <-writingDone:
	case <-time.After(timeout):
		assert.Fail(t, "timed out waiting writing goroutine to exit")
	}

	// Wait for close read loop channels to prevent flaky tests.
	select {
	case <-a2.readLoopCloseCh:
	case <-time.After(timeout):
		assert.Fail(t, "timed out waiting for a2 read loop to close")
	}
}

func TestAssociation_HandlePacketInCookieWaitState(t *testing.T) {
	loggerFactory := logging.NewDefaultLoggerFactory()

	testCases := map[string]struct {
		inputPacket *packet
		skipClose   bool
	}{
		"InitAck": {
			inputPacket: &packet{
				sourcePort:      1,
				destinationPort: 1,
				chunks: []chunk{
					&chunkInitAck{
						chunkInitCommon: chunkInitCommon{
							initiateTag:                    1,
							numInboundStreams:              1,
							numOutboundStreams:             1,
							advertisedReceiverWindowCredit: 1500,
						},
					},
				},
			},
		},
		"Abort": {
			inputPacket: &packet{
				sourcePort:      1,
				destinationPort: 1,
				chunks:          []chunk{&chunkAbort{}},
			},
			// Prevent "use of close network connection" error on close.
			skipClose: true,
		},
		"CookieEcho": {
			inputPacket: &packet{
				sourcePort:      1,
				destinationPort: 1,
				chunks: []chunk{&chunkCookieEcho{
					cookie: []byte{0x01},
				}},
			},
		},
		"HeartBeat": {
			inputPacket: &packet{
				sourcePort:      1,
				destinationPort: 1,
				chunks:          []chunk{&chunkHeartbeat{}},
			},
		},
		"PayloadData": {
			inputPacket: &packet{
				sourcePort:      1,
				destinationPort: 1,
				chunks: []chunk{&chunkPayloadData{
					beginningFragment: true,         // B = 1
					endingFragment:    true,         // E = 1
					userData:          []byte{0x00}, // L > 0
				}},
			},
		},
		"Sack": {
			inputPacket: &packet{
				sourcePort:      1,
				destinationPort: 1,
				chunks: []chunk{&chunkSelectiveAck{
					cumulativeTSNAck:               1000,
					advertisedReceiverWindowCredit: 1500,
					gapAckBlocks: []gapAckBlock{
						{start: 100, end: 200},
					},
				}},
			},
		},
		"Reconfig": {
			inputPacket: &packet{
				sourcePort:      1,
				destinationPort: 1,
				chunks: []chunk{&chunkReconfig{
					paramA: &paramOutgoingResetRequest{},
					paramB: &paramReconfigResponse{},
				}},
			},
		},
		"ForwardTSN": {
			inputPacket: &packet{
				sourcePort:      1,
				destinationPort: 1,
				chunks: []chunk{&chunkForwardTSN{
					newCumulativeTSN: 100,
				}},
			},
		},
		"Error": {
			inputPacket: &packet{
				sourcePort:      1,
				destinationPort: 1,
				chunks: []chunk{&chunkError{
					errorCauses: []errorCause{&errorCauseUnrecognizedChunkType{}},
				}},
			},
		},
		"Shutdown": {
			inputPacket: &packet{
				sourcePort:      1,
				destinationPort: 1,
				chunks:          []chunk{&chunkShutdown{}},
			},
		},
		"ShutdownAck": {
			inputPacket: &packet{
				sourcePort:      1,
				destinationPort: 1,
				chunks:          []chunk{&chunkShutdownAck{}},
			},
		},
		"ShutdownComplete": {
			inputPacket: &packet{
				sourcePort:      1,
				destinationPort: 1,
				chunks:          []chunk{&chunkShutdownComplete{}},
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			aConn, charlieConn := pipeDump(t)
			assoc := createTestAssociation(t, Config{
				NetConn:              aConn,
				MaxReceiveBufferSize: 0,
				LoggerFactory:        loggerFactory,
			})
			assoc.initClient()

			if !testCase.skipClose {
				defer func() {
					assert.NoError(t, assoc.close())
				}()
			}

			packet, err := assoc.marshalPacket(testCase.inputPacket)
			assert.NoError(t, err)
			_, err = charlieConn.Write(packet)
			assert.NoError(t, err)

			// Should not panic.
			time.Sleep(100 * time.Millisecond)
		})
	}
}

func TestAssociation_Abort(t *testing.T) {
	checkGoroutineLeaks(t)

	a1, a2, err := createAssocs()
	require.NoError(t, err)

	s11, err := a1.OpenStream(1, PayloadTypeWebRTCString)
	require.NoError(t, err)

	s21, err := a2.OpenStream(1, PayloadTypeWebRTCString)
	require.NoError(t, err)

	testData := []byte("test")

	i, err := s11.Write(testData)
	assert.Equal(t, len(testData), i)
	assert.NoError(t, err)

	buf := make([]byte, len(testData))
	i, err = s21.Read(buf)
	assert.Equal(t, len(testData), i)
	assert.NoError(t, err)
	assert.Equal(t, testData, buf)

	a1.Abort("1234")

	// Wait for close read loop channels to prevent flaky tests.
	select {
	case <-a2.readLoopCloseCh:
	case <-time.After(1 * time.Second):
		assert.Fail(t, "timed out waiting for a2 read loop to close")
	}

	i, err = s21.Read(buf)
	assert.Equal(t, i, 0, "expected no data read")
	assert.ErrorContains(t, err, "(User Initiated Abort: 1234)")
	assert.ErrorIs(t, err, ErrChunk)
	assert.ErrorIs(t, err, ErrUserInitiatedAbort)

	// a2 is already closed, Abort has nothing to wait for.
	start := time.Now()
	a2.Abort("5678")
	assert.Less(t, time.Since(start), 200*time.Millisecond)
}

// clientContextConn signals when the handshake starts and can block deadline updates.
type clientContextConn struct {
	net.Conn
	writeStarted    chan struct{}
	deadlineBlocked chan struct{}
	writeOnce       sync.Once
}

// Write signals that the client has started sending its handshake.
func (c *clientContextConn) Write(packet []byte) (int, error) {
	c.writeOnce.Do(func() { close(c.writeStarted) })

	return c.Conn.Write(packet)
}

// SetReadDeadline optionally waits before forwarding the deadline to the connection.
func (c *clientContextConn) SetReadDeadline(deadline time.Time) error {
	if c.deadlineBlocked != nil {
		<-c.deadlineBlocked
	}

	return c.Conn.SetReadDeadline(deadline)
}

// clientContextLoggerFactory runs a callback at a deterministic point during setup.
type clientContextLoggerFactory struct {
	logging.LoggerFactory
	onCreate func()
}

// NewLogger invokes the setup callback before creating the association logger.
func (f clientContextLoggerFactory) NewLogger(scope string) logging.LeveledLogger {
	f.onCreate()

	return f.LoggerFactory.NewLogger(scope)
}

// requirePipeClosed observes library cleanup without causing a read timeout itself.
func requirePipeClosed(t *testing.T, conn net.Conn) {
	t.Helper()

	require.Eventually(t, func() bool {
		return errors.Is(conn.SetReadDeadline(time.Time{}), io.ErrClosedPipe)
	}, time.Second, time.Millisecond, "ClientContext did not close the connection")
}

func TestClientContextAlreadyDone(t *testing.T) {
	checkGoroutineLeaks(t)

	init, err := GenerateOutOfBandToken(Config{})
	require.NoError(t, err)

	for _, snap := range []bool{false, true} {
		t.Run(map[bool]string{false: "handshake", true: "SNAP"}[snap], func(t *testing.T) {
			conn, peer := net.Pipe()
			t.Cleanup(func() { assert.NoError(t, conn.Close()) })
			t.Cleanup(func() { assert.NoError(t, peer.Close()) })

			created := false
			opts := []ClientOption{WithNetConn(conn), WithLoggerFactory(clientContextLoggerFactory{
				LoggerFactory: logging.NewDefaultLoggerFactory(),
				onCreate:      func() { created = true },
			})}
			if snap {
				opts = append(opts, WithSNAP(init, init))
			}

			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			assoc, err := ClientContext(ctx, opts...)
			assert.ErrorIs(t, err, context.Canceled)
			assert.Nil(t, assoc)
			assert.False(t, created, "a canceled context must not start an association")
			assert.NoError(t, conn.SetReadDeadline(time.Now()), "the caller still owns the connection")
		})
	}
}

func TestClientContextCancelBlockingConnection(t *testing.T) {
	for _, blockDeadline := range []bool{false, true} {
		t.Run(map[bool]string{false: "Close", true: "SetReadDeadline"}[blockDeadline], func(t *testing.T) {
			checkGoroutineLeaks(t)

			underlying := newBlockingCloseConn()
			t.Cleanup(func() { close(underlying.closeBlocked) })
			conn := &clientContextConn{Conn: underlying, writeStarted: make(chan struct{})}
			if blockDeadline {
				conn.deadlineBlocked = make(chan struct{})
				t.Cleanup(func() { close(conn.deadlineBlocked) })
			}

			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			result := make(chan error, 1)
			optionCalls := 0
			go func() {
				assoc, err := ClientContext(ctx, WithNetConn(conn), sharedOption(func(*Config) error {
					optionCalls++

					return nil
				}))
				assert.Nil(t, assoc)
				result <- err
			}()

			select {
			case <-conn.writeStarted:
			case <-time.After(time.Second):
				require.FailNow(t, "the client did not start its handshake")
			}
			cancel()

			select {
			case err := <-result:
				assert.ErrorIs(t, err, context.Canceled)
				assert.Equal(t, 1, optionCalls, "client options must be applied once")
			case <-time.After(time.Second):
				require.FailNow(t, "ClientContext waited for a blocked connection")
			}
		})
	}
}

// clientContextShutdownConn simulates a transport that sends a notification during Close.
type clientContextShutdownConn struct {
	net.Conn
	shutdownResult chan error
}

// Close attempts the shutdown write before closing the underlying connection.
func (c *clientContextShutdownConn) Close() error {
	_, err := c.Conn.Write([]byte("close"))
	c.shutdownResult <- err

	return c.Conn.Close()
}

func TestClientContextCancelShutdownWrite(t *testing.T) {
	checkGoroutineLeaks(t)

	underlying, peer := net.Pipe()
	t.Cleanup(func() { assert.NoError(t, underlying.Close()) })
	t.Cleanup(func() { assert.NoError(t, peer.Close()) })
	transport := &clientContextShutdownConn{Conn: underlying, shutdownResult: make(chan error, 1)}
	conn := &clientContextConn{Conn: transport, writeStarted: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	result := make(chan error, 1)
	go func() {
		assoc, err := ClientContext(ctx, WithNetConn(conn))
		assert.Nil(t, assoc)
		result <- err
	}()

	// Keep the peer unread so both the handshake and shutdown writes would block.
	select {
	case <-conn.writeStarted:
	case <-time.After(time.Second):
		require.FailNow(t, "the client did not start its handshake")
	}
	cancel()
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		require.FailNow(t, "ClientContext waited for a blocked write")
	}
	select {
	case err := <-transport.shutdownResult:
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	case <-time.After(time.Second):
		require.FailNow(t, "the shutdown write did not observe a write deadline")
	}
	requirePipeClosed(t, underlying)
}

func TestClientContextSNAPCanceledDuringSetup(t *testing.T) {
	checkGoroutineLeaks(t)

	init, err := GenerateOutOfBandToken(Config{})
	require.NoError(t, err)
	conn, peer := net.Pipe()
	t.Cleanup(func() { assert.NoError(t, conn.Close()) })
	t.Cleanup(func() { assert.NoError(t, peer.Close()) })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	assoc, err := ClientContext(ctx, WithNetConn(conn), WithSNAP(init, init),
		WithLoggerFactory(clientContextLoggerFactory{
			LoggerFactory: logging.NewDefaultLoggerFactory(),
			onCreate:      cancel,
		}))
	if assoc != nil {
		t.Cleanup(func() { assert.NoError(t, assoc.Close()) })
	}
	assert.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, assoc)
	requirePipeClosed(t, conn)
}

func TestClientContextDeadlineExceeded(t *testing.T) {
	checkGoroutineLeaks(t)

	conn, peer := net.Pipe()
	t.Cleanup(func() { assert.NoError(t, conn.Close()) })
	t.Cleanup(func() { assert.NoError(t, peer.Close()) })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	assoc, err := ClientContext(ctx, WithNetConn(conn))
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Nil(t, assoc)
	requirePipeClosed(t, conn)
}

type customLogger struct {
	expectZeroChecksum bool
	t                  *testing.T
}

func (c customLogger) Trace(string)          {}
func (c customLogger) Tracef(string, ...any) {}
func (c customLogger) Debug(string)          {}
func (c customLogger) Debugf(format string, args ...any) {
	if format == "[%s] sendZeroChecksum=%t (on initAck)" {
		assert.Equal(c.t, args[1], c.expectZeroChecksum)
	}
}
func (c customLogger) Info(string)           {}
func (c customLogger) Infof(string, ...any)  {}
func (c customLogger) Warn(string)           {}
func (c customLogger) Warnf(string, ...any)  {}
func (c customLogger) Error(string)          {}
func (c customLogger) Errorf(string, ...any) {}

func (c customLogger) NewLogger(string) logging.LeveledLogger {
	return c
}

func TestAssociation_ZeroChecksum(t *testing.T) {
	checkGoroutineLeaks(t)

	lim := test.TimeOut(time.Second * 10)
	defer lim.Stop()

	for _, testCase := range []struct {
		clientZeroChecksum, serverZeroChecksum, expectChecksumEnabled bool
	}{
		{true, true, true},
		{false, false, false},
		{true, false, false},
		{false, true, true},
	} {
		a1chan, a2chan := make(chan *Association), make(chan *Association)

		udp1, udp2 := createUDPConnPair()

		go func() {
			a1, err := Client(Config{
				NetConn:            udp1,
				LoggerFactory:      &customLogger{testCase.expectChecksumEnabled, t},
				EnableZeroChecksum: testCase.clientZeroChecksum,
			})
			assert.NoError(t, err)
			a1chan <- a1
		}()

		go func() {
			a2, err := Server(Config{
				NetConn:            udp2,
				LoggerFactory:      &customLogger{testCase.expectChecksumEnabled, t},
				EnableZeroChecksum: testCase.serverZeroChecksum,
			})
			assert.NoError(t, err)
			a2chan <- a2
		}()

		a1, a2 := <-a1chan, <-a2chan

		writeStream, err := a1.OpenStream(1, PayloadTypeWebRTCString)
		require.NoError(t, err)

		readStream, err := a2.OpenStream(1, PayloadTypeWebRTCString)
		require.NoError(t, err)

		testData := []byte("test")
		_, err = writeStream.Write(testData)
		require.NoError(t, err)

		buf := make([]byte, len(testData))
		_, err = readStream.Read(buf)
		assert.NoError(t, err)
		assert.Equal(t, testData, buf)

		require.NoError(t, a1.Close())
		require.NoError(t, a2.Close())
	}
}

func TestDataChunkBundlingIntoPacket(t *testing.T) {
	a := &Association{mtu: initialMTU}
	chunks := make([]*chunkPayloadData, 300)
	for i := range 300 {
		chunks[i] = &chunkPayloadData{userData: []byte{1}}
	}
	packets := a.bundleDataChunksIntoPackets(chunks)
	for _, p := range packets {
		raw, err := p.marshal(false)
		require.NoError(t, err)

		assert.Less(t, len(raw), int(initialMTU), "packet too long")
	}
}

func TestAssociation_ReconfigRequestsLimited(t *testing.T) {
	checkGoroutineLeaks(t)

	lim := test.TimeOut(time.Second * 10)
	defer lim.Stop()

	a1chan, a2chan := make(chan *Association), make(chan *Association)

	udp1, udp2 := createUDPConnPair()

	go func() {
		a1, err := Client(Config{
			NetConn:       udp1,
			LoggerFactory: logging.NewDefaultLoggerFactory(),
		})
		assert.NoError(t, err)
		a1chan <- a1
	}()

	go func() {
		a2, err := Server(Config{
			NetConn:       udp2,
			LoggerFactory: logging.NewDefaultLoggerFactory(),
		})
		assert.NoError(t, err)
		a2chan <- a2
	}()

	a1, a2 := <-a1chan, <-a2chan

	writeStream, err := a1.OpenStream(1, PayloadTypeWebRTCString)
	require.NoError(t, err)

	readStream, err := a2.OpenStream(1, PayloadTypeWebRTCString)
	require.NoError(t, err)

	// exchange some data
	testData := []byte("test")
	_, err = writeStream.Write(testData)
	require.NoError(t, err)

	buf := make([]byte, len(testData))
	_, err = readStream.Read(buf)
	assert.NoError(t, err)
	assert.Equal(t, testData, buf)

	a1.lock.RLock()
	tsn := a1.myNextTSN
	a1.lock.RUnlock()
	for i := range maxReconfigRequests + 100 {
		c := &chunkReconfig{
			paramA: &paramOutgoingResetRequest{
				reconfigRequestSequenceNumber: 10 + uint32(i),      //nolint:gosec // G115
				senderLastTSN:                 tsn + 10,            // has to be enqueued
				streamIdentifiers:             []uint16{uint16(i)}, //nolint:gosec // G115
			},
		}
		p := a1.createPacket([]chunk{c})
		buf, err := p.marshal(true)
		require.NoError(t, err)
		_, err = a1.netConn.Write(buf)
		require.NoError(t, err)
		if i%100 == 0 {
			time.Sleep(100 * time.Millisecond)
		}
	}
	// Let a2 process the requests
	time.Sleep(2 * time.Second)
	a2.lock.RLock()
	require.LessOrEqual(t, len(a2.reconfigRequests), maxReconfigRequests)
	a2.lock.RUnlock()

	require.NoError(t, a1.Close())
	require.NoError(t, a2.Close())
}

func TestAssociation_OpenStreamAfterClose(t *testing.T) {
	checkGoroutineLeaks(t)

	a1, a2, err := createAssocs()
	require.NoError(t, err)

	require.NoError(t, a1.Close())
	require.NoError(t, a2.Close())

	_, err = a1.OpenStream(1, PayloadTypeWebRTCString)
	require.ErrorIs(t, err, ErrAssociationClosed)

	_, err = a2.OpenStream(1, PayloadTypeWebRTCString)
	require.ErrorIs(t, err, ErrAssociationClosed)
}

// https://github.com/pion/sctp/pull/350
// may need to run with a high test count to reproduce if there
// is ever a regression.
func TestAssociation_OpenStreamAfterInternalClose(t *testing.T) {
	checkGoroutineLeaks(t)

	a1, a2, err := createAssocs()
	require.NoError(t, err)

	require.NoError(t, a1.netConn.Close())
	require.NoError(t, a2.netConn.Close())

	_, err = a1.OpenStream(1, PayloadTypeWebRTCString)
	require.True(t, err == nil || errors.Is(err, ErrAssociationClosed))

	_, err = a2.OpenStream(1, PayloadTypeWebRTCString)
	require.True(t, err == nil || errors.Is(err, ErrAssociationClosed))

	require.NoError(t, a1.Close())
	require.NoError(t, a2.Close())

	require.Equal(t, 0, len(a1.streams))
	require.Equal(t, 0, len(a2.streams))
}

func TestAssociation_BlockWrite(t *testing.T) {
	checkGoroutineLeaks(t)

	conn1, conn2 := createUDPConnPair()
	a1, a2, err := createAssociationPairWithConfig(conn1, conn2, Config{BlockWrite: true, MaxReceiveBufferSize: 4000})
	require.NoError(t, err)

	defer noErrorClose(t, a2.Close)
	defer noErrorClose(t, a1.Close)
	s1, err := a1.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	defer noErrorClose(t, s1.Close)
	_, err = s1.WriteSCTP([]byte("hello"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	s2, err := a2.AcceptStream()
	require.NoError(t, err)

	data := make([]byte, 4000)
	n, err := s2.Read(data)
	require.NoError(t, err)
	require.Equal(t, "hello", string(data[:n]))

	// Write should block until data is sent
	dbConn1, ok := conn1.(*dumbConn2)
	require.True(t, ok)
	dbConn2, ok := conn2.(*dumbConn2)
	require.True(t, ok)

	dbConn1.setRemoteHandler(dbConn2.inboundHandler)

	_, err = s1.WriteSCTP(data, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	_, err = s1.WriteSCTP(data, PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	// test write deadline
	// a2's awnd is 0, so write should be blocked
	require.NoError(t, s1.SetWriteDeadline(time.Now().Add(100*time.Millisecond)))
	n, err = s1.WriteSCTP(data, PayloadTypeWebRTCBinary)
	require.Zero(t, n)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	// test write deadline cancel
	require.NoError(t, s1.SetWriteDeadline(time.Time{}))
	var deadLineCanceled atomic.Bool
	writeCanceled := make(chan error, 2)
	// both write should be blocked and canceled by deadline
	for range 2 {
		go func() {
			written, writeErr := s1.WriteSCTP(data, PayloadTypeWebRTCBinary)
			assert.Zero(t, written)
			assert.True(t, deadLineCanceled.Load())
			writeCanceled <- writeErr
		}()
	}
	time.Sleep(100 * time.Millisecond)
	deadLineCanceled.Store(true)
	require.NoError(t, s1.SetWriteDeadline(time.Now().Add(-1*time.Second)))
	for range 2 {
		require.ErrorIs(t, <-writeCanceled, context.DeadlineExceeded)
	}
	require.NoError(t, s1.SetWriteDeadline(time.Time{}))

	rn, rerr := s2.Read(data)
	require.NoError(t, rerr)
	require.Equal(t, 4000, rn)

	// slow reader and fast writer, make sure all write is blocked
	go func() {
		for {
			bytes := make([]byte, 4000)
			rn, rerr = s2.Read(bytes)
			if errors.Is(rerr, io.EOF) {
				return
			}
			require.NoError(t, rerr)
			require.Equal(t, 4000, rn)
			time.Sleep(5 * time.Millisecond)
		}
	}()

	for range 10 {
		_, err = s1.Write(data)
		require.NoError(t, err)
		// bufferedAmount should not exceed RWND+message size (inflight + pending)
		require.LessOrEqual(t, s1.BufferedAmount(), uint64(4000*2))
	}
}

func TestAssociation_BlockWriteUnblocksOnClose(t *testing.T) {
	checkGoroutineLeaks(t)

	conn1, conn2 := createUDPConnPair()
	a1, a2, err := createAssociationPairWithConfig(conn1, conn2, Config{BlockWrite: true, MaxReceiveBufferSize: 4000})
	require.NoError(t, err)

	defer noErrorClose(t, a2.Close)

	s1, err := a1.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	s3, err := a1.OpenStream(3, PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	_, err = s1.WriteSCTP([]byte("hii"), PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	s2, err := a2.AcceptStream()
	require.NoError(t, err)

	data := make([]byte, 4000)
	n, err := s2.Read(data)
	require.NoError(t, err)
	require.Equal(t, "hii", string(data[:n]))

	_, err = s1.WriteSCTP(data, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	_, err = s1.WriteSCTP(data, PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	writeDone := make(chan error, 2)
	for _, s := range []*Stream{s1, s3} {
		go func(stream *Stream) {
			_, writeErr := stream.WriteSCTP(data, PayloadTypeWebRTCBinary)
			writeDone <- writeErr
		}(s)
	}

	select {
	case writeErr := <-writeDone:
		require.FailNow(t, "WriteSCTP returned before close", "err=%v", writeErr)
	case <-time.After(50 * time.Millisecond):
	}

	require.NoError(t, a1.Close())

	for range 2 {
		select {
		case writeErr := <-writeDone:
			require.ErrorIs(t, writeErr, ErrPayloadDataStateNotExist)
		case <-time.After(500 * time.Millisecond):
			require.FailNow(t, "blocked WriteSCTP did not return after association close")
		}
	}
}

func TestConfigMTU(t *testing.T) {
	const expectedMTU = uint32(8765)
	conn1, conn2 := createUDPConnPair()
	a1, a2, err := createAssociationPairWithConfig(conn1, conn2, Config{MTU: 8765})
	require.NoError(t, err)

	require.Equal(t, expectedMTU, a1.MTU())
	require.Equal(t, expectedMTU, a2.MTU())

	require.NoError(t, a1.Close())
	require.NoError(t, conn1.Close())

	require.NoError(t, a2.Close())
	require.NoError(t, conn2.Close())
}

// makes an Association without starting read/write loops, skips init(), just the minimal state.
func newRackTestAssoc(t *testing.T) *Association {
	t.Helper()

	lg := logging.NewDefaultLoggerFactory()
	assoc := createTestAssociation(t, Config{
		LoggerFactory: lg,
	})

	// Put the association into a sane "established" state with fresh queues.
	assoc.setState(established)
	assoc.peerVerificationTag = 1
	assoc.sourcePort = defaultSCTPSrcDstPort
	assoc.destinationPort = defaultSCTPSrcDstPort

	// Deterministic TSN base.
	assoc.initialTSN = 100
	assoc.myNextTSN = 102 // we'll populate TSN=100,101 manually below
	assoc.cumulativeTSNAckPoint = 99
	assoc.advancedPeerTSNAckPoint = 99

	// fresh queues
	assoc.inflightQueue = newPayloadQueue()
	assoc.payloadQueue = newReceivePayloadQueue(getMaxTSNOffset(assoc.maxReceiveBufferSize))

	// RACK defaults for tests
	assoc.rackReorderingSeen = false
	assoc.rack.rackReoWndFloor = 0

	// Have a non-zero SRTT so SRTT-bounding code runs deterministically.
	assoc.srtt.Store(float64(100.0)) // 100 ms

	return assoc
}

func mkChunk(tsn uint32, since time.Time) *chunkPayloadData {
	return &chunkPayloadData{
		streamIdentifier:     1,
		streamSequenceNumber: 1,
		beginningFragment:    true,
		endingFragment:       true,
		userData:             []byte("x"),
		tsn:                  tsn,
		since:                since,
		nSent:                1, // original transmission
	}
}

func TestRACK_MarkLossOnACK(t *testing.T) {
	assoc := newRackTestAssoc(t)

	assoc.lock.Lock()

	if assoc.rack.rackMinRTTWnd == nil {
		assoc.rack.rackMinRTTWnd = newWindowedMin(30 * time.Second)
	}

	// MinRTT = 40ms → base reoWnd = 10ms
	assoc.rackMinRTT = 40 * time.Millisecond
	assoc.rackReoWnd = 10 * time.Millisecond

	now := time.Now()
	olderSend := now.Add(-50 * time.Millisecond)
	newerSend := now.Add(-1 * time.Millisecond)

	// Outstanding: TSN=100 (older), TSN=101 (newer, just delivered)
	cOld := mkChunk(100, olderSend)
	cNew := mkChunk(101, newerSend)

	// Treat them as original transmissions.
	cOld.nSent = 1
	cNew.nSent = 1

	assoc.inflightQueue.pushNoCheck(cOld)
	assoc.inflightQueue.pushNoCheck(cNew)

	// Track them in the RACK xmit-time list (ordered by send time).
	assoc.rackInsert(cOld)
	assoc.rackInsert(cNew)

	assoc.lock.Unlock()

	// Simulate an ACK that delivers TSN 101 with send-time newerSend.
	assoc.onRackAfterSACK(
		true,                 // deliveredFound
		newerSend,            // newestDeliveredSendTime
		101,                  // newestDeliveredOrigTSN
		&chunkSelectiveAck{}, // SACK contents don't matter for this test
	)

	got, ok := assoc.inflightQueue.get(100)
	require.True(t, ok, "TSN 100 should still be in inflightQueue")
	require.NotNil(t, got)
	assert.True(t, got.retransmit, "RACK should mark older TSN lost on ACK")
}

func TestRACK_TimerMarksLost(t *testing.T) {
	assoc := newRackTestAssoc(t)

	assoc.lock.Lock()

	// Reordering window and delivered time such that the chunk is clearly overdue.
	assoc.rackReoWnd = 10 * time.Millisecond
	assoc.rackDeliveredTime = time.Now()

	now := time.Now()
	olderSend := now.Add(-50 * time.Millisecond)

	// One outstanding original transmission far in the past.
	c := mkChunk(100, olderSend)
	c.nSent = 1

	assoc.inflightQueue.pushNoCheck(c)
	assoc.rackInsert(c)
	assoc.lock.Unlock()

	// Simulate the RACK timer firing.
	assoc.onRackTimeout()

	got, ok := assoc.inflightQueue.get(100)
	require.True(t, ok, "TSN 100 should still be in inflightQueue")
	require.NotNil(t, got)
	assert.True(t, got.retransmit, "RACK timer should mark overdue original as lost")
}

func TestRACK_DSACKInflatesAndDecays(t *testing.T) {
	assoc := newRackTestAssoc(t)

	assoc.rackMinRTT = 100 * time.Millisecond
	assoc.rackReoWnd = 25 * time.Millisecond // base is 25ms; will inflate by +25ms
	assoc.rackKeepInflatedRecoveries = 0

	// DSACK (duplicate TSN) present -> inflate by max(minRTT/4, floor) and set counter=16
	sack := &chunkSelectiveAck{
		cumulativeTSNAck: 99,
		duplicateTSN:     []uint32{123},
	}

	// Note that we're checking for 15 and 14 instead of 16 and 15 because it immediately
	// decrements when not in fast recovery.
	assoc.onRackAfterSACK(false, time.Time{}, 0, sack)
	assert.Equal(t, 50*time.Millisecond, assoc.rackReoWnd, "reoWnd should inflate on DSACK")
	assert.Equal(t, 15, assoc.rackKeepInflatedRecoveries, "keep-inflated counter should be 15")

	// When not in fast recovery, the counter decays each pass.
	assoc.inFastRecovery = false
	assoc.onRackAfterSACK(false, time.Time{}, 0, &chunkSelectiveAck{})
	assert.Equal(t, 14, assoc.rackKeepInflatedRecoveries)

	// Drive counter to zero and ensure reoWnd resets to base (minRTT/4).
	assoc.rackKeepInflatedRecoveries = 1
	assoc.onRackAfterSACK(false, time.Time{}, 0, &chunkSelectiveAck{})
	assert.Equal(t, 0, assoc.rackKeepInflatedRecoveries)
	assert.Equal(t, 25*time.Millisecond, assoc.rackReoWnd, "reoWnd should reset to base after decay")
}

func TestRACK_SuppressReoWndDuringRecovery_NoReorderingSeen(t *testing.T) {
	assoc := newRackTestAssoc(t)

	// Start with an empty rolling window (no RTT samples).
	assoc.rackReoWnd = 40 * time.Millisecond
	assoc.rackReorderingSeen = false
	assoc.inFastRecovery = true

	// During recovery with no reordering observed, reoWnd must go to zero.
	assoc.onRackAfterSACK(false, time.Time{}, 0, &chunkSelectiveAck{})
	assert.Equal(t, time.Duration(0), assoc.rackReoWnd, "reoWnd should be suppressed during recovery w/o reordering")

	assoc.inFastRecovery = false
	assoc.onRackAfterSACK(false, time.Time{}, 0, &chunkSelectiveAck{})
	assert.Equal(t, time.Duration(0), assoc.rackReoWnd, "reoWnd should stay 0 until a minRTT sample exists")

	now := time.Now()
	assoc.rack.rackMinRTTWnd.Push(now, 120*time.Millisecond)

	assoc.onRackAfterSACK(false, time.Time{}, 0, &chunkSelectiveAck{})
	assert.Equal(t, 30*time.Millisecond, assoc.rackReoWnd, "reoWnd should re-initialize to base (minRTT/4) after first sample")
}

func TestRACK_ReoWndBoundedBySRTT(t *testing.T) {
	a := newRackTestAssoc(t)

	// Set a very large reoWnd, and a small SRTT (10ms).
	a.rackReoWnd = 200 * time.Millisecond
	a.srtt.Store(float64(10.0))

	// Any onRackAfterSACK pass should bound reoWnd by SRTT.
	a.onRackAfterSACK(false, time.Time{}, 0, &chunkSelectiveAck{})
	assert.Equal(t, 10*time.Millisecond, a.rackReoWnd, "reoWnd must be bounded by SRTT")
}

func TestRACK_PTO_ProbesLatestOutstanding_WhenNoPending(t *testing.T) {
	assoc := newRackTestAssoc(t)

	// Two outstanding, none acked/abandoned.
	now := time.Now()
	c0 := mkChunk(100, now.Add(-10*time.Millisecond))
	c1 := mkChunk(101, now)
	assoc.inflightQueue.pushNoCheck(c0)
	assoc.inflightQueue.pushNoCheck(c1)

	// No pending -> PTO should mark latest outstanding for retransmit.
	assoc.onPTOTimer()

	got0, _ := assoc.inflightQueue.get(100)
	got1, _ := assoc.inflightQueue.get(101)
	require.NotNil(t, got0)
	require.NotNil(t, got1)

	assert.False(t, got0.retransmit, "older TSN should not be probed by PTO")
	assert.True(t, got1.retransmit, "latest outstanding should be probed by PTO")
}

// Drive sends and timeouts explicitly so no timer races the assertions.
func newRetryTestStream(t *testing.T, opts ...AssociationOption) (*Association, *Stream) {
	t.Helper()
	assoc := createTestAssociationWithOptions(t, Config{}, opts...)
	close(assoc.closeWriteLoopCh)
	assoc.closeAllTimers()
	assoc.setState(established)
	assoc.setRWND(65536)
	assoc.useForwardTSN = true
	stream, err := assoc.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)

	return assoc, stream
}

func TestAssocRetryUsesMessagePolicy(t *testing.T) {
	for _, tc := range []struct {
		name    string
		initial byte
		next    byte
		ppi     PayloadProtocolIdentifier
		retry   bool
	}{
		{"reliable", ReliabilityTypeReliable, ReliabilityTypeRexmit, PayloadTypeWebRTCBinary, true},
		{"zero retries", ReliabilityTypeRexmit, ReliabilityTypeReliable, PayloadTypeWebRTCBinary, false},
		{"zero lifetime", ReliabilityTypeTimed, ReliabilityTypeReliable, PayloadTypeWebRTCBinary, false},
		{"DCEP", ReliabilityTypeRexmit, ReliabilityTypeRexmit, PayloadTypeWebRTCDCEP, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assoc, stream := newRetryTestStream(t)
			stream.SetReliabilityParams(false, tc.initial, 0)
			_, err := stream.WriteSCTP([]byte("first"), tc.ppi)
			require.NoError(t, err)
			chunks, _ := assoc.popPendingDataChunksToSend(nil, nil)
			require.Len(t, chunks, 1)
			stream.SetReliabilityParams(false, tc.next, 0)

			assoc.onPTOTimer()
			assert.Equal(t, tc.retry, chunks[0].retransmit, "PTO must respect the original policy")
			assert.False(t, chunks[0].abandoned())

			assoc.onRetransmissionTimeout(timerT3RTX, 1)
			packets, _ := assoc.gatherOutbound()
			require.Len(t, packets, 1)
			if tc.retry {
				assert.Equal(t, ctPayloadData, chunkType(packets[0][commonHeaderSize]))
			} else {
				assert.Equal(t, ctForwardTSN, chunkType(packets[0][commonHeaderSize]))
			}
		})
	}
}

func TestAssocTimedTailSentFirst(t *testing.T) {
	assoc, stream := newRetryTestStream(t, WithInterleavingOptions(
		WithInterleavingStreamSchedulerFactory(func() InterleavingStreamScheduler { return &lifoStreamScheduler{} }),
	))
	assoc.peerInterleaving, assoc.peerIForwardTSN = true, true
	require.NoError(t, assoc.updateInterleavingState())
	assoc.setRWND(1500)
	stream.SetReliabilityParams(false, ReliabilityTypeTimed, 60000)
	_, err := stream.Write(make([]byte, 2000))
	require.NoError(t, err)

	chunks, _ := assoc.popPendingDataChunksToSend(nil, nil)
	require.Len(t, chunks, 1)
	tail := chunks[0]
	require.True(t, tail.endingFragment)
	require.NotNil(t, tail.head)
	first := tail.since
	assoc.inflightQueue.markAllToRetrasmit()
	require.Len(t, assoc.getDataPacketsToRetransmit(nil, nil), 1, "the tail is still within its lifetime")

	assoc.setRWND(1500)
	chunks, _ = assoc.popPendingDataChunksToSend(nil, nil)
	require.Len(t, chunks, 1)
	require.Same(t, tail.head, chunks[0])
	assert.Equal(t, first, tail.head.firstSent, "sending the beginning fragment must not restart the lifetime")
}

func TestAssocAbandonedRetryDoesNotRepeatForwardTSN(t *testing.T) {
	assoc, stream := newRetryTestStream(t)
	stream.SetReliabilityParams(false, ReliabilityTypeRexmit, 0)
	_, err := stream.Write([]byte("lost"))
	require.NoError(t, err)
	chunks, _ := assoc.popPendingDataChunksToSend(nil, nil)
	require.Len(t, chunks, 1)

	// Only another timeout should repeat the skip while the SACK is pending.
	for timeout := uint(1); timeout <= 2; timeout++ {
		assoc.onRetransmissionTimeout(timerT3RTX, timeout)
		packets, _ := assoc.gatherOutbound()
		require.Len(t, packets, 1)
		assert.Equal(t, ctForwardTSN, chunkType(packets[0][commonHeaderSize]))
		assoc.ActiveHeartbeat()
		packets, _ = assoc.gatherOutbound()
		require.Len(t, packets, 1)
		assert.Equal(t, ctHeartbeat, chunkType(packets[0][commonHeaderSize]))
	}
}

func TestAssocForwardTSNAckReleasesBufferWithoutDeliveryCredit(t *testing.T) {
	for _, interleaving := range []bool{false, true} {
		t.Run(fmt.Sprintf("interleaving=%t", interleaving), func(t *testing.T) {
			assoc, stream := newRetryTestStream(t)
			forwardType := ctForwardTSN
			if interleaving {
				assoc.peerInterleaving, assoc.peerIForwardTSN = true, true
				require.NoError(t, assoc.updateInterleavingState())
				forwardType = ctIForwardTSN
			}
			stream.SetReliabilityParams(false, ReliabilityTypeTimed, 20)
			_, err := stream.Write(make([]byte, 2000))
			require.NoError(t, err)
			chunks, _ := assoc.popPendingDataChunksToSend(nil, nil)
			require.Len(t, chunks, 2)
			chunks[0].firstSent = time.Now().Add(-time.Second)

			// Pending data makes slow start eligible to grow cwnd on a real delivery.
			pending, err := assoc.OpenStream(2, PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			_, err = pending.Write([]byte("pending"))
			require.NoError(t, err)
			assoc.onRetransmissionTimeout(timerT3RTX, 1)
			packets, _ := assoc.gatherOutbound()
			require.Len(t, packets, 1)
			require.Equal(t, forwardType, chunkType(packets[0][commonHeaderSize]))
			require.Equal(t, assoc.MTU(), assoc.CWND())

			assoc.lock.Lock()
			err = assoc.handleSack(&chunkSelectiveAck{cumulativeTSNAck: chunks[1].tsn})
			assoc.lock.Unlock()
			require.NoError(t, err)
			assert.Zero(t, stream.BufferedAmount())
			assert.Zero(t, assoc.inflightQueue.size())
			assert.Equal(t, assoc.MTU(), assoc.CWND())
			assert.Zero(t, assoc.SRTT())
			assert.True(t, assoc.rackDeliveredTime.IsZero())
		})
	}
}

func TestAssocMixedSackCreditsOnlyDeliveredData(t *testing.T) {
	assoc, stream := newRetryTestStream(t)
	for _, policy := range []byte{ReliabilityTypeRexmit, ReliabilityTypeReliable, ReliabilityTypeReliable, ReliabilityTypeRexmit} {
		stream.SetReliabilityParams(false, policy, 0)
		_, err := stream.Write([]byte("data"))
		require.NoError(t, err)
	}
	chunks, _ := assoc.popPendingDataChunksToSend(nil, nil)
	require.Len(t, chunks, 4)
	now := time.Now()
	for i, c := range chunks {
		c.since = now.Add(-time.Duration(len(chunks)-i) * time.Millisecond)
	}
	assoc.rackHighestDeliveredOrigTSN = assoc.cumulativeTSNAckPoint
	assoc.checkPartialReliabilityStatus(chunks[0])
	assoc.checkPartialReliabilityStatus(chunks[3])
	assoc.ssthresh = assoc.CWND() - 1 // congestion avoidance

	// The cumulative ACK covers a skip and a delivery. The gap ACK covers
	// another abandoned chunk, leaving only the third chunk outstanding.
	assoc.lock.Lock()
	err := assoc.handleSack(&chunkSelectiveAck{
		cumulativeTSNAck: chunks[1].tsn,
		gapAckBlocks:     []gapAckBlock{{start: 2, end: 2}},
	})
	assoc.lock.Unlock()
	require.NoError(t, err)
	assert.Equal(t, uint64(4), stream.BufferedAmount())
	assert.Equal(t, uint32(4), assoc.partialBytesAcked)
	assert.Equal(t, chunks[1].since, assoc.rackDeliveredTime)
	assert.Equal(t, chunks[1].tsn, assoc.rackHighestDeliveredOrigTSN)
	assert.Positive(t, assoc.SRTT())
}

func TestRACK_PTO_DoesNotProbe_WhenPendingExists(t *testing.T) {
	assoc := newRackTestAssoc(t)

	// One outstanding
	assoc.inflightQueue.pushNoCheck(mkChunk(100, time.Now()))

	// Add something pending (generic non-nil chunk).
	assoc.pendingQueue.push(&chunkPayloadData{
		streamIdentifier:  2,
		beginningFragment: true,
		endingFragment:    true,
		userData:          []byte("pending"),
	})

	// With pending data, PTO should NOT mark retransmit and simply wake sender.
	assoc.onPTOTimer()

	got, _ := assoc.inflightQueue.get(100)
	require.NotNil(t, got)
	assert.False(t, got.retransmit, "PTO must prefer sending pending data over probing")
}

func TestFastRecoveryExitOnAckedExitPoint(t *testing.T) {
	assoc := newRackTestAssoc(t)

	now := time.Now()
	assoc.inflightQueue.pushNoCheck(mkChunk(100, now.Add(-20*time.Millisecond)))
	assoc.inflightQueue.pushNoCheck(mkChunk(101, now.Add(-10*time.Millisecond)))

	assoc.inflightQueue.markAsAcked(101)
	assoc.inFastRecovery = true
	assoc.fastRecoverExitPoint = 101

	assoc.lock.Lock()
	_, err := assoc.processSelectiveAck(&chunkSelectiveAck{
		cumulativeTSNAck: 101,
	})
	exited := !assoc.inFastRecovery
	assoc.lock.Unlock()

	require.NoError(t, err)
	assert.True(t, exited, "fast recovery should exit when exit point is cumulatively acked")
}

// TestProcessSelectiveAck_GapBlockUint16Max verifies that a gap block with
// start=65535 and end=65535 (uint16 max) is processed exactly once and
// returns no error.
//
// Before the fix the inner loop used a uint16 counter: after processing
// i=65535 the post-increment wrapped to 0, the condition 0<=65535 was true,
// and the loop tried to look up TSN cumulativeTSNAck+0 which was not in the
// inflight queue, causing an ErrTSNRequestNotExist.
// With the uint32 counter the post-increment produces 65536 > 65535 and the
// loop exits cleanly.
func TestProcessSelectiveAck_GapBlockUint16Max(t *testing.T) {
	assoc := newRackTestAssoc(t)
	// cumulativeTSNAckPoint == 99; place a chunk at TSN 99+65535 = 65634.
	tsnInGap := assoc.cumulativeTSNAckPoint + 65535
	assoc.inflightQueue.pushNoCheck(mkChunk(tsnInGap, time.Now()))

	assoc.lock.Lock()
	_, err := assoc.processSelectiveAck(&chunkSelectiveAck{
		cumulativeTSNAck: assoc.cumulativeTSNAckPoint,
		gapAckBlocks:     []gapAckBlock{{start: 65535, end: 65535}},
	})
	assoc.lock.Unlock()

	require.NoError(t, err, "gap block {65535,65535} should be processed without error")
	got, ok := assoc.inflightQueue.get(tsnInGap)
	require.True(t, ok, "chunk at tsnInGap should still be in inflightQueue (only marked acked)")
	assert.True(t, got.acked, "chunk should be marked as acked after SACK gap-block processing")
}

func TestProcessSelectiveAck_ValidationDoesNotMutateInflightQueue(t *testing.T) {
	for _, test := range []struct {
		name        string
		inflightTSN []uint32
		sack        chunkSelectiveAck
		expectedErr error
	}{
		{
			name:        "missing first cumulative TSN",
			inflightTSN: []uint32{101},
			sack:        chunkSelectiveAck{cumulativeTSNAck: 100},
			expectedErr: ErrInflightQueueTSNPop,
		},
		{
			name:        "missing last cumulative TSN",
			inflightTSN: []uint32{100},
			sack:        chunkSelectiveAck{cumulativeTSNAck: 101},
			expectedErr: ErrInflightQueueTSNPop,
		},
		{
			name:        "missing gap start",
			inflightTSN: []uint32{100, 101},
			sack: chunkSelectiveAck{
				cumulativeTSNAck: 100,
				gapAckBlocks:     []gapAckBlock{{start: 2, end: 2}},
			},
			expectedErr: ErrTSNRequestNotExist,
		},
		{
			name:        "missing gap end",
			inflightTSN: []uint32{100, 101},
			sack: chunkSelectiveAck{
				cumulativeTSNAck: 100,
				gapAckBlocks:     []gapAckBlock{{start: 1, end: 2}},
			},
			expectedErr: ErrTSNRequestNotExist,
		},
		{
			name:        "zero gap offset",
			inflightTSN: []uint32{100, 101},
			sack: chunkSelectiveAck{
				cumulativeTSNAck: 100,
				gapAckBlocks:     []gapAckBlock{{start: 0, end: 0}},
			},
			expectedErr: ErrTSNRequestNotExist,
		},
		{
			name:        "reversed gap",
			inflightTSN: []uint32{100, 101},
			sack: chunkSelectiveAck{
				cumulativeTSNAck: 99,
				gapAckBlocks:     []gapAckBlock{{start: 2, end: 1}},
			},
			expectedErr: ErrTSNRequestNotExist,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			assoc := newRackTestAssoc(t)
			chunks := make([]*chunkPayloadData, 0, len(test.inflightTSN))
			for _, tsn := range test.inflightTSN {
				chunk := mkChunk(tsn, time.Now())
				chunks = append(chunks, chunk)
				assoc.inflightQueue.pushNoCheck(chunk)
			}

			assoc.lock.Lock()
			_, err := assoc.processSelectiveAck(&test.sack)
			assoc.lock.Unlock()

			if test.expectedErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, test.expectedErr)
			}
			for i, tsn := range test.inflightTSN {
				got, ok := assoc.inflightQueue.get(tsn)
				require.Truef(t, ok, "TSN %d was removed", tsn)
				assert.Same(t, chunks[i], got)
			}
		})
	}
}

func TestHandleSack_ReversedGapDoesNotPartiallyProcess(t *testing.T) {
	assoc := newRackTestAssoc(t)
	first := mkChunk(100, time.Now())
	second := mkChunk(101, time.Now())
	assoc.inflightQueue.pushNoCheck(first)
	assoc.inflightQueue.pushNoCheck(second)

	const initialRWND = 1234
	assoc.setRWND(initialRWND)
	assoc.inFastRecovery = true
	assoc.fastRecoverExitPoint = 101
	require.False(t, assoc.t3RTX.isRunning())
	defer assoc.t3RTX.stop()

	sack := &chunkSelectiveAck{
		cumulativeTSNAck:               100,
		advertisedReceiverWindowCredit: 4096,
		gapAckBlocks:                   []gapAckBlock{{start: 4, end: 3}},
	}

	assoc.lock.Lock()
	err := assoc.handleSack(sack)
	assoc.lock.Unlock()

	require.ErrorIs(t, err, ErrTSNRequestNotExist)
	assert.Equal(t, uint32(99), assoc.cumulativeTSNAckPoint)
	assert.Equal(t, uint32(initialRWND), assoc.RWND())
	assert.Equal(t, 2, assoc.inflightQueue.size())
	assert.Equal(t, 2, assoc.inflightQueue.getNumBytes())

	got, ok := assoc.inflightQueue.get(100)
	require.True(t, ok)
	assert.Same(t, first, got)
	assert.False(t, got.acked)
	assert.False(t, got.retransmit)
	assert.Zero(t, got.missIndicator)

	got, ok = assoc.inflightQueue.get(101)
	require.True(t, ok)
	assert.Same(t, second, got)
	assert.False(t, got.acked)
	assert.False(t, got.retransmit)
	assert.Zero(t, got.missIndicator)

	assert.True(t, assoc.inFastRecovery)
	assert.Equal(t, uint32(101), assoc.fastRecoverExitPoint)
	assert.False(t, assoc.willRetransmitFast)
	assert.False(t, assoc.t3RTX.isRunning())
}

func TestHandleSackCreditsOriginalStreamAfterIDReuse(t *testing.T) {
	const streamID = 1

	// newGeneration removes the stream that sent chunks 100 and 101 and
	// reuses its identifier for a new stream with its own buffered bytes.
	newGeneration := func(t *testing.T) (*Association, *Stream, *Stream) {
		t.Helper()
		assoc := newRackTestAssoc(t)
		t.Cleanup(assoc.closeAllTimers)
		assoc.setRWND(1024)

		oldStream := assoc.createStream(streamID, false)
		oldStream.bufferedAmount = 2
		for _, tsn := range []uint32{100, 101} {
			chunk := mkChunk(tsn, time.Now())
			chunk.stream = oldStream
			assoc.inflightQueue.pushNoCheck(chunk)
		}

		delete(assoc.streams, streamID)
		newStream := assoc.createStream(streamID, false)
		newStream.bufferedAmount = 7

		return assoc, oldStream, newStream
	}
	sack := func(t *testing.T, assoc *Association, sack *chunkSelectiveAck) {
		t.Helper()
		sack.advertisedReceiverWindowCredit = 1024
		assoc.lock.Lock()
		err := assoc.handleSack(sack)
		assoc.lock.Unlock()
		require.NoError(t, err)
	}

	t.Run("cumulative ack", func(t *testing.T) {
		assoc, oldStream, newStream := newGeneration(t)
		sack(t, assoc, &chunkSelectiveAck{cumulativeTSNAck: 101})

		assert.Zero(t, oldStream.BufferedAmount())
		assert.Equal(t, uint64(7), newStream.BufferedAmount())
	})

	t.Run("gap ack block", func(t *testing.T) {
		assoc, oldStream, newStream := newGeneration(t)
		sack(t, assoc, &chunkSelectiveAck{
			cumulativeTSNAck: 99,
			gapAckBlocks:     []gapAckBlock{{start: 2, end: 2}},
		})

		assert.Equal(t, uint64(1), oldStream.BufferedAmount())
		assert.Equal(t, uint64(7), newStream.BufferedAmount())
	})

	t.Run("sender stream no longer known", func(t *testing.T) {
		assoc := newRackTestAssoc(t)
		t.Cleanup(assoc.closeAllTimers)
		assoc.setRWND(1024)
		for _, tsn := range []uint32{100, 101, 102} {
			assoc.inflightQueue.pushNoCheck(mkChunk(tsn, time.Now()))
		}
		other := assoc.createStream(streamID+1, false)
		other.bufferedAmount = 7

		sack(t, assoc, &chunkSelectiveAck{
			cumulativeTSNAck: 100,
			gapAckBlocks:     []gapAckBlock{{start: 2, end: 2}},
		})
		sack(t, assoc, &chunkSelectiveAck{cumulativeTSNAck: 102})

		assert.Equal(t, uint64(7), other.BufferedAmount())
		assert.Zero(t, assoc.inflightQueue.size())
	})
}

func TestProcessSelectiveAck_CumulativeTSNWrap(t *testing.T) {
	assoc := newRackTestAssoc(t)
	assoc.cumulativeTSNAckPoint = math.MaxUint32 - 1

	for _, tsn := range []uint32{math.MaxUint32, 0, 1} {
		assoc.inflightQueue.pushNoCheck(mkChunk(tsn, time.Now()))
	}

	assoc.lock.Lock()
	_, err := assoc.processSelectiveAck(&chunkSelectiveAck{
		cumulativeTSNAck: 1,
	})
	assoc.lock.Unlock()

	require.NoError(t, err)
	assert.Zero(t, assoc.inflightQueue.size())
}

func TestRTOClearsFastRecovery(t *testing.T) {
	assoc := newRackTestAssoc(t)

	assoc.inFastRecovery = true
	assoc.willRetransmitFast = true
	assoc.fastRecoverExitPoint = assoc.cumulativeTSNAckPoint + 10
	assoc.partialBytesAcked = 1234
	assoc.setCWND(6 * assoc.MTU())

	assoc.onRetransmissionTimeout(timerT3RTX, 1)

	assert.False(t, assoc.inFastRecovery, "RTO should exit fast recovery")
	assert.False(t, assoc.willRetransmitFast, "RTO should clear pending fast retransmit")
	assert.Equal(t, uint32(0), assoc.partialBytesAcked, "RTO should reset partial bytes acked")
	assert.Equal(t, assoc.MTU(), assoc.CWND(), "RTO should reset cwnd to MTU")
	assert.Equal(t, uint32(0), assoc.fastRecoverExitPoint, "RTO should clear fast recovery exit point")
}

func newTLRAssociationForTest(t *testing.T) (*Association, net.Conn) {
	t.Helper()

	c1, c2 := net.Pipe()

	a := createTestAssociation(t, Config{
		Name:          "tlr-test",
		NetConn:       c1,
		MTU:           1200,
		LoggerFactory: logging.NewDefaultLoggerFactory(),
		RTOMax:        1000,
	})

	return a, c2
}

func shutdownTLRAssociationForTest(a *Association, peer net.Conn) {
	if peer != nil {
		_ = peer.Close()
	}

	if a == nil {
		return
	}

	a.closeWriteLoopOnce.Do(func() { close(a.closeWriteLoopCh) })
	a.closeAllTimers()

	_ = a.netConn.Close()
}

func pushPendingFullPacketChunks(t *testing.T, a *Association, n int) {
	t.Helper()

	userLen := int(maxPayloadSizeForMTU(a.MTU(), false))
	assert.True(t, userLen > 0)

	for range n {
		a.pendingQueue.push(&chunkPayloadData{
			streamIdentifier:  0,
			beginningFragment: true,
			endingFragment:    true,
			userData:          make([]byte, userLen),
		})
	}
}

func pushInflightRetransmitFullPacketChunks(t *testing.T, a *Association, startTSN uint32, n int) {
	t.Helper()

	userLen := int(maxPayloadSizeForMTU(a.MTU(), false))
	assert.True(t, userLen > 0)

	for i := range n {
		tsn := startTSN + uint32(i) //nolint:gosec
		a.inflightQueue.pushNoCheck(&chunkPayloadData{
			tsn:              tsn,
			streamIdentifier: 0,
			userData:         make([]byte, userLen),
			nSent:            1,
			retransmit:       true,
		})
	}
}

func TestTLR_AllowSend_BudgetGatingAndFirstSendAlwaysAllowed(t *testing.T) {
	assoc, peer := newTLRAssociationForTest(t)
	defer shutdownTLRAssociationForTest(assoc, peer)

	assoc.lock.Lock()
	assoc.tlrActive = true
	assoc.tlrFirstRTT = true
	assoc.tlrStartTime = time.Now()
	assoc.tlrBurstFirstRTTUnits = tlrBurstDefaultFirstRTT
	assoc.lock.Unlock()

	t.Run("GatesAfterBudgetExhausted_FirstRTT_AllowsExactly4MTUsWorth", func(t *testing.T) {
		assoc.lock.Lock()
		defer assoc.lock.Unlock()

		budget := assoc.tlrCurrentBurstBudgetScaledLocked()
		consumed := false

		allowed := 0
		mtu := int(assoc.MTU())
		for assoc.tlrAllowSendLocked(&budget, &consumed, mtu) {
			allowed++
		}

		assert.Equal(t, 4, allowed)
	})

	t.Run("FirstSendAllowedEvenIfBudgetTooSmall", func(t *testing.T) {
		assoc.lock.Lock()
		defer assoc.lock.Unlock()

		budget := int64(1000)
		consumed := false

		ok1 := assoc.tlrAllowSendLocked(&budget, &consumed, int(assoc.MTU()))
		ok2 := assoc.tlrAllowSendLocked(&budget, &consumed, int(assoc.MTU()))

		assert.True(t, ok1)
		assert.False(t, ok2)
		assert.True(t, consumed)
		assert.Equal(t, int64(0), budget)
	})
}

func TestTLR_Begin_SetsEndTSNToHighestOutstanding(t *testing.T) {
	assoc, peer := newTLRAssociationForTest(t)
	defer shutdownTLRAssociationForTest(assoc, peer)

	assoc.lock.Lock()
	defer assoc.lock.Unlock()

	assoc.cumulativeTSNAckPoint = 99
	pushInflightRetransmitFullPacketChunks(t, assoc, 100, 5) // TSN 100..104 exist

	assoc.tlrBeginLocked()

	assert.True(t, assoc.tlrActive)
	assert.True(t, assoc.tlrFirstRTT)
	assert.False(t, assoc.tlrHadAdditionalLoss)
	assert.Equal(t, uint32(104), assoc.tlrEndTSN)
	assert.False(t, assoc.tlrStartTime.IsZero())
}

func TestTLR_PhaseSwitchesToLaterOnAckProgress(t *testing.T) {
	assoc, peer := newTLRAssociationForTest(t)
	defer shutdownTLRAssociationForTest(assoc, peer)

	assoc.lock.Lock()
	defer assoc.lock.Unlock()

	assoc.tlrActive = true
	assoc.tlrFirstRTT = true
	assoc.tlrStartTime = time.Now()
	assoc.tlrEndTSN = assoc.cumulativeTSNAckPoint + 100 // ensure we don't finish
	assoc.tlrBurstFirstRTTUnits = tlrBurstDefaultFirstRTT
	assoc.tlrBurstLaterRTTUnits = tlrBurstDefaultLaterRTT

	assoc.tlrMaybeFinishLocked(true) // ackProgress triggers phase change

	assert.False(t, assoc.tlrFirstRTT)
	assert.Equal(t, int64(tlrBurstDefaultLaterRTT), assoc.tlrCurrentBurstUnitsLocked())
}

func TestTLR_FirstRTTExpiresByTime_SRTTAndFallback(t *testing.T) {
	assoc, peer := newTLRAssociationForTest(t)
	defer shutdownTLRAssociationForTest(assoc, peer)

	t.Run("UsesSRTTWhenAvailable", func(t *testing.T) {
		assoc.lock.Lock()
		defer assoc.lock.Unlock()

		assoc.srtt.Store(float64(100)) // 100ms
		now := time.Now()

		assoc.tlrActive = true
		assoc.tlrFirstRTT = true
		assoc.tlrStartTime = now.Add(-150 * time.Millisecond)

		assoc.tlrUpdatePhaseLocked(now)
		assert.False(t, assoc.tlrFirstRTT)
	})

	t.Run("FallsBackTo1sWhenNoSRTT", func(t *testing.T) {
		assoc.lock.Lock()
		defer assoc.lock.Unlock()

		assoc.srtt.Store(float64(0))
		now := time.Now()

		assoc.tlrActive = true
		assoc.tlrFirstRTT = true
		assoc.tlrStartTime = now.Add(-500 * time.Millisecond)

		assoc.tlrUpdatePhaseLocked(now)
		assert.True(t, assoc.tlrFirstRTT)

		assoc.tlrStartTime = now.Add(-1100 * time.Millisecond)
		assoc.tlrUpdatePhaseLocked(now)
		assert.False(t, assoc.tlrFirstRTT)
	})
}

func TestTLR_ApplyAdditionalLoss_FirstRTT_StepDownAndClamp(t *testing.T) {
	assoc, peer := newTLRAssociationForTest(t)
	defer shutdownTLRAssociationForTest(assoc, peer)

	assoc.lock.Lock()
	defer assoc.lock.Unlock()

	assoc.srtt.Store(float64(1000))
	now := time.Now()

	assoc.tlrActive = true
	assoc.tlrFirstRTT = true
	assoc.tlrStartTime = now
	assoc.tlrHadAdditionalLoss = false
	assoc.tlrGoodOps = 7
	assoc.tlrBurstFirstRTTUnits = tlrBurstDefaultFirstRTT
	assoc.tlrBurstLaterRTTUnits = tlrBurstDefaultLaterRTT

	assoc.tlrApplyAdditionalLossLocked(now.Add(10 * time.Millisecond))
	assert.True(t, assoc.tlrHadAdditionalLoss)
	assert.Equal(t, uint32(0), assoc.tlrGoodOps)
	assert.Equal(t, int64(12), assoc.tlrBurstFirstRTTUnits) // 16-4
	assert.Equal(t, int64(tlrBurstDefaultLaterRTT), assoc.tlrBurstLaterRTTUnits)

	// should clamp at 8.
	assoc.tlrApplyAdditionalLossLocked(now.Add(20 * time.Millisecond)) // 12 -> 8
	assoc.tlrApplyAdditionalLossLocked(now.Add(30 * time.Millisecond)) // 8 -> 8 (clamped)
	assert.Equal(t, int64(tlrBurstMinFirstRTT), assoc.tlrBurstFirstRTTUnits)
}

func TestTLR_ApplyAdditionalLoss_LaterRTT_StepDownAndClamp(t *testing.T) {
	assoc, peer := newTLRAssociationForTest(t)
	defer shutdownTLRAssociationForTest(assoc, peer)

	assoc.lock.Lock()
	defer assoc.lock.Unlock()

	now := time.Now()

	assoc.tlrActive = true
	assoc.tlrFirstRTT = false
	assoc.tlrStartTime = now.Add(-10 * time.Second) // irrelevant when tlrFirstRTT=false
	assoc.tlrBurstFirstRTTUnits = tlrBurstDefaultFirstRTT
	assoc.tlrBurstLaterRTTUnits = tlrBurstDefaultLaterRTT

	for range 10 {
		assoc.tlrApplyAdditionalLossLocked(now)
	}

	assert.Equal(t, int64(tlrBurstDefaultFirstRTT), assoc.tlrBurstFirstRTTUnits)
	assert.Equal(t, int64(tlrBurstMinLaterRTT), assoc.tlrBurstLaterRTTUnits) // clamped at 5
}

func TestTLR_MaybeFinish_EndsAndClearsState_AndGoodOpsReset(t *testing.T) {
	assoc, peer := newTLRAssociationForTest(t)
	defer shutdownTLRAssociationForTest(assoc, peer)

	assoc.lock.Lock()
	defer assoc.lock.Unlock()

	// pretend about to complete the 16th "good op".
	assoc.tlrActive = true
	assoc.tlrFirstRTT = false
	assoc.tlrHadAdditionalLoss = false
	assoc.tlrEndTSN = 200
	assoc.cumulativeTSNAckPoint = 200

	assoc.tlrBurstFirstRTTUnits = tlrBurstMinFirstRTT
	assoc.tlrBurstLaterRTTUnits = tlrBurstMinLaterRTT
	assoc.tlrGoodOps = tlrGoodOpsResetThreshold - 1

	assoc.tlrMaybeFinishLocked(false)

	// finished -> cleared
	assert.False(t, assoc.tlrActive)
	assert.False(t, assoc.tlrFirstRTT)
	assert.False(t, assoc.tlrHadAdditionalLoss)
	assert.Equal(t, uint32(0), assoc.tlrEndTSN)

	// reset after 16 good ops
	assert.Equal(t, int64(tlrBurstDefaultFirstRTT), assoc.tlrBurstFirstRTTUnits)
	assert.Equal(t, int64(tlrBurstDefaultLaterRTT), assoc.tlrBurstLaterRTTUnits)
	assert.Equal(t, uint32(0), assoc.tlrGoodOps)
}

func TestTLR_PopPendingDataChunksToSend_RespectsBurstBudget_FirstRTT_OnePacketPerChunk(t *testing.T) {
	assoc, peer := newTLRAssociationForTest(t)
	defer shutdownTLRAssociationForTest(assoc, peer)

	assoc.lock.Lock()
	defer assoc.lock.Unlock()

	assoc.setCWND(1_000_000)
	assoc.setRWND(1_000_000)

	assoc.tlrActive = true
	assoc.tlrFirstRTT = true
	assoc.tlrStartTime = time.Now()
	assoc.tlrBurstFirstRTTUnits = tlrBurstDefaultFirstRTT // 4 MTU

	pushPendingFullPacketChunks(t, assoc, 10)

	budget := assoc.tlrCurrentBurstBudgetScaledLocked()
	consumed := false

	chunks, _ := assoc.popPendingDataChunksToSend(&budget, &consumed)

	// 4 MTU burst, each chunk == 1 full MTU packet, so 4 chunks moved.
	assert.Equal(t, 4, len(chunks))
	assert.Equal(t, 4, assoc.inflightQueue.size())
	assert.Equal(t, 6, assoc.pendingQueue.size())
	assert.True(t, consumed)
	assert.Equal(t, int64(0), budget)
}

func TestTLR_GetDataPacketsToRetransmit_RespectsBurstBudget_LaterRTT(t *testing.T) {
	assoc, peer := newTLRAssociationForTest(t)
	defer shutdownTLRAssociationForTest(assoc, peer)

	assoc.lock.Lock()
	defer assoc.lock.Unlock()

	assoc.setCWND(1_000_000)
	assoc.setRWND(1_000_000)

	assoc.tlrActive = true
	assoc.tlrFirstRTT = false
	assoc.tlrBurstLaterRTTUnits = tlrBurstDefaultLaterRTT // 2 MTU
	assoc.cumulativeTSNAckPoint = 99

	// 6 full-MTU packets are eligible for retransmit.
	pushInflightRetransmitFullPacketChunks(t, assoc, 100, 6)

	budget := assoc.tlrCurrentBurstBudgetScaledLocked()
	consumed := false

	pkts := assoc.getDataPacketsToRetransmit(&budget, &consumed)

	// Later RTT burst is 2 MTU; each retransmit is a full MTU packet => 2 packets.
	assert.Equal(t, 2, len(pkts))
	nChunks := 0
	for _, p := range pkts {
		nChunks += len(p.chunks)
	}
	assert.Equal(t, 2, nChunks)
	assert.True(t, consumed)
}

func TestPopPendingDataChunksToSend_UsesIDataChunkSizeForBudget(t *testing.T) {
	assoc, peer := newTLRAssociationForTest(t)
	defer shutdownTLRAssociationForTest(assoc, peer)

	assoc.lock.Lock()
	defer assoc.lock.Unlock()

	assoc.setCWND(1_000_000)
	assoc.setRWND(1_000_000)
	assoc.tlrActive = true

	first := &chunkPayloadData{
		beginningFragment: true,
		endingFragment:    true,
		userData:          []byte{0x01},
	}
	second := &chunkPayloadData{
		iData:             true,
		beginningFragment: true,
		endingFragment:    true,
		userData:          make([]byte, 100),
	}
	assoc.pendingQueue.push(first)
	assoc.pendingQueue.push(second)

	firstBytes := first.chunkSizeInPacket()
	oldSecondBytes := int(dataChunkHeaderSize) + len(second.userData)
	oldSecondBytes += getPadding(oldSecondBytes)
	budget := int64(int(commonHeaderSize)+firstBytes+oldSecondBytes) * tlrUnitsPerMTU
	consumed := false

	chunks, _ := assoc.popPendingDataChunksToSend(&budget, &consumed)

	require.Len(t, chunks, 1)
	assert.Same(t, first, chunks[0])
	assert.Equal(t, 1, assoc.inflightQueue.size())
	assert.Equal(t, 1, assoc.pendingQueue.size())
}

func TestGetDataPacketsToRetransmit_UsesIDataChunkSizeForBudget(t *testing.T) {
	assoc, peer := newTLRAssociationForTest(t)
	defer shutdownTLRAssociationForTest(assoc, peer)

	assoc.lock.Lock()
	defer assoc.lock.Unlock()

	assoc.setCWND(1_000_000)
	assoc.setRWND(1_000_000)
	assoc.tlrActive = true
	assoc.cumulativeTSNAckPoint = 99

	first := &chunkPayloadData{
		tsn:        100,
		userData:   []byte{0x01},
		nSent:      1,
		retransmit: true,
	}
	second := &chunkPayloadData{
		tsn:        101,
		iData:      true,
		userData:   make([]byte, 100),
		nSent:      1,
		retransmit: true,
	}
	assoc.inflightQueue.pushNoCheck(first)
	assoc.inflightQueue.pushNoCheck(second)

	firstBytes := first.chunkSizeInPacket()
	oldSecondBytes := int(dataChunkHeaderSize) + len(second.userData)
	oldSecondBytes += getPadding(oldSecondBytes)
	budget := int64(int(commonHeaderSize)+firstBytes+oldSecondBytes) * tlrUnitsPerMTU
	consumed := false

	pkts := assoc.getDataPacketsToRetransmit(&budget, &consumed)

	require.Len(t, pkts, 1)
	require.Len(t, pkts[0].chunks, 1)
	assert.Same(t, first, pkts[0].chunks[0])
	assert.False(t, first.retransmit)
	assert.True(t, second.retransmit)
}

func TestGatherOutboundFastRetransmissionPackets_UsesFullDataChunkSizeForBudget(t *testing.T) {
	assoc, peer := newTLRAssociationForTest(t)
	defer shutdownTLRAssociationForTest(assoc, peer)

	assoc.lock.Lock()
	defer assoc.lock.Unlock()

	assoc.tlrActive = true
	assoc.willRetransmitFast = true
	assoc.cumulativeTSNAckPoint = 99

	chunkPayload := &chunkPayloadData{
		tsn:           100,
		userData:      []byte{0x01},
		nSent:         1,
		missIndicator: 3,
	}
	assoc.inflightQueue.pushNoCheck(chunkPayload)

	oldChunkBytes := payloadDataHeaderSize + len(chunkPayload.userData)
	oldChunkBytes += getPadding(oldChunkBytes)
	budget := int64(int(commonHeaderSize)+oldChunkBytes) * tlrUnitsPerMTU
	consumed := true

	rawPackets := assoc.gatherOutboundFastRetransmissionPackets(nil, &budget, &consumed)

	assert.Empty(t, rawPackets)
	assert.Equal(t, uint32(1), chunkPayload.nSent)
	assert.Equal(t, uint64(0), assoc.stats.getNumFastRetrans())
}

type dummyAddr struct{}

func (dummyAddr) Network() string { return "dummy" }
func (dummyAddr) String() string  { return "dummy" }

var errFailingErrorCauseMarshal = errors.New("marshal failed")

type failingErrorCause struct{}

func (failingErrorCause) unmarshal(_ []byte) error { return nil }
func (failingErrorCause) marshal() ([]byte, error) { return nil, errFailingErrorCauseMarshal }
func (failingErrorCause) length() uint16           { return 0 }
func (failingErrorCause) String() string           { return "failing" }
func (failingErrorCause) errorCauseCode() errorCauseCode {
	return userInitiatedAbort
}

type recordConn struct {
	mu       sync.Mutex
	writes   [][]byte
	done     chan struct{}
	doneOnce sync.Once
}

func (c *recordConn) Read(_ []byte) (int, error) {
	<-c.done

	return 0, io.EOF
}

func (c *recordConn) Write(p []byte) (int, error) {
	cp := make([]byte, len(p))
	copy(cp, p)

	c.mu.Lock()
	c.writes = append(c.writes, cp)
	c.mu.Unlock()

	return len(p), nil
}

func (c *recordConn) Close() error {
	if c.done == nil {
		return nil
	}

	c.doneOnce.Do(func() {
		close(c.done)
	})

	return nil
}
func (c *recordConn) LocalAddr() net.Addr                { return dummyAddr{} }
func (c *recordConn) RemoteAddr() net.Addr               { return dummyAddr{} }
func (c *recordConn) SetDeadline(_ time.Time) error      { return nil }
func (c *recordConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *recordConn) SetWriteDeadline(_ time.Time) error { return nil }

func (c *recordConn) firstWrite() ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.writes) == 0 {
		return nil, false
	}

	return c.writes[0], true
}

func TestAbortStillSendsWhenWriteLoopClosing(t *testing.T) {
	conn := &recordConn{done: make(chan struct{})}
	defer conn.Close() // nolint:errcheck

	cfg := Config{
		NetConn:            conn,
		LoggerFactory:      logging.NewDefaultLoggerFactory(),
		EnableZeroChecksum: false,
	}
	cfg.applyDefaults()
	assoc, err := createAssociationFromConfig(&cfg)
	assert.NoError(t, err)
	assoc.initServer()

	// Simulate the problematic timing: writeLoop is sitting in its select and
	// closeWriteLoopCh gets closed (e.g. readLoop exited) while an ABORT is pending.
	assoc.lock.Lock()
	assoc.willSendAbort = true
	assoc.willSendAbortCause = &errorCauseUserInitiatedAbort{upperLayerAbortReason: []byte("x")}
	assoc.lock.Unlock()

	assoc.closeWriteLoopOnce.Do(func() { close(assoc.closeWriteLoopCh) })

	require.Eventually(t, func() bool {
		raw, ok := conn.firstWrite()
		if !ok || len(raw) <= int(commonHeaderSize) {
			return false
		}

		return raw[commonHeaderSize] == uint8(ctAbort)
	}, 1*time.Second, 5*time.Millisecond)

	require.NoError(t, assoc.close())
}

type abortOrderingConn struct {
	readDeadlineOnce sync.Once
	readDeadlineCh   chan struct{}

	wroteAbortOnce sync.Once
	wroteAbortCh   chan struct{}
}

func newAbortOrderingConn() *abortOrderingConn {
	return &abortOrderingConn{
		readDeadlineCh: make(chan struct{}),
		wroteAbortCh:   make(chan struct{}),
	}
}

func (c *abortOrderingConn) Read(_ []byte) (int, error) {
	<-c.readDeadlineCh

	return 0, net.ErrClosed
}

func (c *abortOrderingConn) Write(b []byte) (int, error) {
	isAbort := len(b) > int(commonHeaderSize) && b[commonHeaderSize] == byte(ctAbort)
	if isAbort {
		time.Sleep(100 * time.Millisecond)
		c.wroteAbortOnce.Do(func() { close(c.wroteAbortCh) })
	}

	return len(b), nil
}

func (c *abortOrderingConn) Close() error { return nil }

func (c *abortOrderingConn) LocalAddr() net.Addr  { return &net.IPAddr{} }
func (c *abortOrderingConn) RemoteAddr() net.Addr { return &net.IPAddr{} }

func (c *abortOrderingConn) SetDeadline(_ time.Time) error { return nil }

func (c *abortOrderingConn) SetReadDeadline(_ time.Time) error {
	c.readDeadlineOnce.Do(func() { close(c.readDeadlineCh) })

	return nil
}

func (c *abortOrderingConn) SetWriteDeadline(_ time.Time) error { return nil }

func TestAbort_WaitsForAbortWriteAttempt(t *testing.T) {
	conn := newAbortOrderingConn()

	cfg := Config{
		NetConn:        conn,
		LoggerFactory:  logging.NewDefaultLoggerFactory(),
		MaxMessageSize: 1200,
	}
	cfg.applyDefaults()
	assoc, err := createAssociationFromConfig(&cfg)
	assert.NoError(t, err)
	assoc.initServer()

	assoc.Abort("test")

	select {
	case <-conn.wroteAbortCh:
		// ok
	default:
		require.Fail(t, "Abort returned before ABORT write attempt")
	}
}

func TestAbortSentChClosedWhenAbortMarshalFails(t *testing.T) {
	conn := &recordConn{done: make(chan struct{})}
	defer conn.Close() // nolint:errcheck

	cfg := Config{
		NetConn:        conn,
		LoggerFactory:  logging.NewDefaultLoggerFactory(),
		MaxMessageSize: 1200,
	}
	cfg.applyDefaults()
	assoc, err := createAssociationFromConfig(&cfg)
	assert.NoError(t, err)
	assoc.initServer()

	assoc.lock.Lock()
	assoc.willSendAbort = true
	assoc.willSendAbortCause = failingErrorCause{}
	assoc.lock.Unlock()

	assoc.awakeWriteLoop()

	select {
	case <-assoc.abortSentCh:
		// ok
	case <-time.After(200 * time.Millisecond):
		require.Fail(t, "abortSentCh was not closed when ABORT marshaling failed")
	}
}

func TestAssociationAbortProtocolViolation(t *testing.T) {
	const reason = "received DATA with interleaving negotiated"

	assoc := &Association{
		awakeWriteLoopCh: make(chan struct{}, 1),
		name:             "test-association",
		log:              logging.NewDefaultLoggerFactory().NewLogger("sctp-test"),
	}

	assoc.lock.Lock()
	assoc.abortProtocolViolation(reason)
	assoc.lock.Unlock()

	require.True(t, assoc.willSendAbort)

	cause, ok := assoc.willSendAbortCause.(*errorCauseProtocolViolation)
	require.True(t, ok)
	assert.Equal(t, protocolViolation, cause.errorCauseCode())
	assert.Equal(t, []byte(reason), cause.additionalInformation)

	select {
	case <-assoc.awakeWriteLoopCh:
	default:
		require.Fail(t, "abortProtocolViolation did not wake the write loop")
	}
}

func TestAssociationSNAPInvalidInit(t *testing.T) {
	br := test.NewBridge()
	tokenConfig := Config{
		MaxReceiveBufferSize: 65535,
		EnableZeroChecksum:   false,
	}
	init, err := GenerateOutOfBandToken(tokenConfig)
	assert.NoError(t, err)

	_, err = ClientWithOptions(WithNetConn(br.GetConn0()), WithSNAP([]byte{1, 2}, init))
	assert.ErrorIs(t, err, ErrChunkHeaderTooSmall)

	_, err = ClientWithOptions(WithNetConn(br.GetConn1()), WithSNAP(init, []byte{1, 2}))
	assert.ErrorIs(t, err, ErrChunkHeaderTooSmall)
}

func TestAssociationSNAP(t *testing.T) {
	lim := test.TimeOut(time.Second * 10)
	defer lim.Stop()

	loggerFactory := logging.NewDefaultLoggerFactory()
	br := test.NewBridge()

	// Use GenerateOutOfBandToken to create the init chunks
	tokenConfig := Config{
		MaxReceiveBufferSize: 65535,
		EnableZeroChecksum:   false,
	}
	initA, err := GenerateOutOfBandToken(tokenConfig)
	assert.NoError(t, err)

	initB, err := GenerateOutOfBandToken(tokenConfig)
	assert.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	assocA, err := ClientContext(ctx, WithName("a"), WithNetConn(br.GetConn0()), WithLoggerFactory(loggerFactory), WithSNAP(initA, initB))
	assert.NoError(t, err)
	assert.NotNil(t, assocA)

	assocB, err := ClientWithOptions(WithName("b"), WithNetConn(br.GetConn1()), WithLoggerFactory(loggerFactory), WithSNAP(initB, initA))
	assert.NoError(t, err)
	assert.NotNil(t, assocB)

	// The context only controls setup; established associations remain usable.
	cancel()

	const si uint16 = 1
	const msg = "SNAP is snappy"

	streamA, err := assocA.OpenStream(si, PayloadTypeWebRTCBinary)
	assert.NoError(t, err)

	_, err = streamA.WriteSCTP([]byte(msg), PayloadTypeWebRTCBinary)
	assert.NoError(t, err)

	br.Process()

	accepted := make(chan *Stream)
	go func() {
		s, errAccept := assocB.AcceptStream()
		assert.NoError(t, errAccept)
		accepted <- s
	}()

	flushBuffers(br, assocA, assocB)

	var streamB *Stream
	select {
	case streamB = <-accepted:
	case <-time.After(5 * time.Second):
		assert.Fail(t, "timed out waiting for accept stream")
	}

	buf := make([]byte, 64)
	n, ppi, err := streamB.ReadSCTP(buf)
	assert.NoError(t, err, "ReadSCTP failed")
	assert.Equal(t, len(msg), n, "unexpected length of received data")
	assert.Equal(t, PayloadTypeWebRTCBinary, ppi, "unexpected ppi")
	assert.Equal(t, msg, string(buf[:n]))

	closeAssociationPair(br, assocA, assocB)
}

func TestAssociationSNAPInterleavingNegotiationPayloadChunkType(t *testing.T) {
	tests := []struct {
		name                string
		localInterleaving   bool
		remoteInterleaving  bool
		useInterleaving     bool
		expectedPayloadType chunkType
	}{
		{
			name:                "enabled enabled uses I-DATA",
			localInterleaving:   true,
			remoteInterleaving:  true,
			useInterleaving:     true,
			expectedPayloadType: ctIData,
		},
		{
			name:                "enabled disabled uses DATA",
			localInterleaving:   true,
			remoteInterleaving:  false,
			useInterleaving:     false,
			expectedPayloadType: ctPayloadData,
		},
		{
			name:                "disabled enabled uses DATA",
			localInterleaving:   false,
			remoteInterleaving:  true,
			useInterleaving:     false,
			expectedPayloadType: ctPayloadData,
		},
		{
			name:                "disabled disabled uses DATA",
			localInterleaving:   false,
			remoteInterleaving:  false,
			useInterleaving:     false,
			expectedPayloadType: ctPayloadData,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lim := test.TimeOut(time.Second * 10)
			defer lim.Stop()

			loggerFactory := logging.NewDefaultLoggerFactory()
			br := test.NewBridge()

			localInit, err := GenerateOutOfBandToken(WithEnableInterleaving(tt.localInterleaving))
			require.NoError(t, err)

			remoteInit, err := GenerateOutOfBandToken(WithEnableInterleaving(tt.remoteInterleaving))
			require.NoError(t, err)

			assocA, err := ClientWithOptions(WithName("a"), WithNetConn(br.GetConn0()), WithLoggerFactory(loggerFactory), WithSNAP(localInit, remoteInit))
			require.NoError(t, err)
			require.NotNil(t, assocA)

			assocB, err := ClientWithOptions(WithName("b"), WithNetConn(br.GetConn1()), WithLoggerFactory(loggerFactory), WithSNAP(remoteInit, localInit))
			require.NoError(t, err)
			require.NotNil(t, assocB)
			defer closeAssociationPair(br, assocA, assocB)

			require.Equal(t, tt.useInterleaving, assocA.useInterleaving)
			require.Equal(t, tt.useInterleaving, assocB.useInterleaving)

			const si uint16 = 1
			const msg = "SNAP interleaving"

			streamA, err := assocA.OpenStream(si, PayloadTypeWebRTCBinary)
			require.NoError(t, err)

			chunkTypes := capturePayloadChunkTypes(br, 0)

			n, err := streamA.WriteSCTP([]byte(msg), PayloadTypeWebRTCBinary)
			require.NoError(t, err)
			require.Equal(t, len(msg), n)

			br.Process()
			requireNextPayloadChunkType(t, chunkTypes, tt.expectedPayloadType)

			accepted := make(chan *Stream)
			go func() {
				s, errAccept := assocB.AcceptStream()
				assert.NoError(t, errAccept)
				accepted <- s
			}()

			flushBuffers(br, assocA, assocB)

			var streamB *Stream
			select {
			case streamB = <-accepted:
			case <-time.After(5 * time.Second):
				require.Fail(t, "timed out waiting for accept stream")
			}

			buf := make([]byte, 64)
			n, ppi, err := streamB.ReadSCTP(buf)
			require.NoError(t, err, "ReadSCTP failed")
			require.Equal(t, len(msg), n, "unexpected length of received data")
			require.Equal(t, PayloadTypeWebRTCBinary, ppi, "unexpected ppi")
			require.Equal(t, msg, string(buf[:n]))
		})
	}
}

func TestSelectiveAckMTU(t *testing.T) {
	for _, tc := range []struct {
		name           string
		mtu            uint32
		gaps           int
		duplicates     int
		wantGaps       int
		wantDuplicates int
	}{
		{"scattered loss", 1228, 4500, 0, 300, 0},
		{"gaps take priority", 1228, 4500, 500, 300, 0},
		{"duplicates fill remainder", 1228, 299, 500, 299, 1},
		{"duplicates only", 1228, 0, 500, 0, 300},
		{"exact fit", 1228, 300, 0, 300, 0},
		{"unaligned MTU", 1191, 4500, 0, 290, 0},
		{"small MTU", 36, 20, 20, 2, 0},
		{"all entries fit", 1228, 3, 2, 3, 2},
		{"empty", 1228, 0, 0, 0, 0},
		{"chunk length limit", 100000, 0, 20000, 0, 16379},
	} {
		t.Run(tc.name, func(t *testing.T) {
			queue := newReceivePayloadQueue(16384)
			cumulativeTSN := uint32(0xfffffff0)
			queue.init(cumulativeTSN)
			for i := 1; i <= tc.gaps; i++ {
				require.True(t, queue.push(cumulativeTSN+uint32(2*i))) //nolint:gosec // G115
			}
			for i := 0; i < tc.duplicates; i++ {
				require.False(t, queue.push(cumulativeTSN))
			}
			assoc := &Association{
				mtu:                  tc.mtu,
				payloadQueue:         queue,
				maxReceiveBufferSize: 24 * 1024 * 1024,
				ackState:             ackStateImmediate,
				stats:                &associationStats{},
				log:                  logging.NewDefaultLoggerFactory().NewLogger("sctp-test"),
			}
			rawPackets := assoc.gatherOutboundSackPackets(nil)
			require.Len(t, rawPackets, 1)
			require.LessOrEqual(t, len(rawPackets[0]), int(tc.mtu))
			var decoded packet
			require.NoError(t, decoded.unmarshal(true, rawPackets[0]))
			require.Len(t, decoded.chunks, 1)
			sack, ok := decoded.chunks[0].(*chunkSelectiveAck)
			require.True(t, ok)
			require.Len(t, sack.gapAckBlocks, tc.wantGaps)
			require.Len(t, sack.duplicateTSN, tc.wantDuplicates)
			require.Equal(t, cumulativeTSN, sack.cumulativeTSNAck)
			require.Equal(t, assoc.maxReceiveBufferSize, sack.advertisedReceiverWindowCredit)
			for i, block := range sack.gapAckBlocks {
				offset := uint16(2 * (i + 1)) //nolint:gosec // G115
				require.Equal(t, gapAckBlock{start: offset, end: offset}, block)
			}
			for _, duplicate := range sack.duplicateTSN {
				require.Equal(t, cumulativeTSN, duplicate)
			}
			require.Empty(t, queue.popDuplicates())
			require.Equal(t, tc.gaps, queue.size())
			require.Len(t, queue.getGapAckBlocks(queue.size()), tc.gaps)
		})
	}
}

// Replace one endpoint on the same UDP port while retaining the other
// Association object.
func TestAssociationPeerRestartEndToEnd(t *testing.T) {
	persistent, peer, err := association(t, pipeDump, WithEnableInterleaving(true), WithEnableZeroChecksum(true), WithBlockWrite(true))
	require.NoError(t, err)
	t.Cleanup(func() { _ = persistent.Close() })
	t.Cleanup(func() { _ = peer.Close() })
	var previous *Stream
	for generation, interleaving := range []bool{true, true, false, true} {
		zeroChecksum := generation == 0 || generation == 3
		if generation != 0 {
			require.Eventually(t, func() bool { return previous.BufferedAmount() == 0 }, time.Second, time.Millisecond)
			persistent.lock.Lock()
			persistent.writePending = true
			persistent.lock.Unlock()
			released := make(chan uint64, 1)
			previous.OnBufferedAmountLow(func() { released <- previous.BufferedAmount() })
			interrupted := make(chan error, 1)
			go func() {
				_, writeErr := previous.Write([]byte("interrupted by restart"))
				interrupted <- writeErr
			}()
			require.Eventually(t, func() bool { return previous.BufferedAmount() != 0 }, time.Second, time.Millisecond)
			local, ok := peer.netConn.LocalAddr().(*net.UDPAddr)
			require.True(t, ok)
			remote, ok := peer.netConn.RemoteAddr().(*net.UDPAddr)
			require.True(t, ok)
			require.NoError(t, peer.Close())
			conn, err := net.DialUDP("udp4", local, remote)
			require.NoError(t, err)
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
			replacement, err := ClientWithOptions(WithNetConn(conn), WithEnableInterleaving(interleaving), WithEnableZeroChecksum(zeroChecksum))
			require.NoError(t, err)
			peer = replacement
			require.NoError(t, conn.SetReadDeadline(time.Time{}))
			select {
			case writeErr := <-interrupted:
				require.ErrorIs(t, writeErr, ErrAssociationRestarted)
			case <-time.After(5 * time.Second):
				require.FailNow(t, "old write did not unblock on restart")
			}
			select {
			case amount := <-released:
				require.Zero(t, amount)
			case <-time.After(time.Second):
				require.FailNow(t, "discarded data did not release the buffered amount")
			}
			previous.OnBufferedAmountLow(nil)
			require.Zero(t, previous.BufferedAmount())
			require.Equal(t, StreamStateOpen, previous.State())
		}
		outbound, err := peer.OpenStream(0, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		inbound, err := persistent.OpenStream(0, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		require.NoError(t, outbound.SetReadDeadline(time.Now().Add(5*time.Second)))
		require.NoError(t, inbound.SetReadDeadline(time.Now().Add(5*time.Second)))
		require.NoError(t, inbound.SetWriteDeadline(time.Now().Add(5*time.Second)))
		if previous != nil {
			require.Same(t, previous, inbound)
		}
		payload := bytes.Repeat([]byte{byte(generation), 42}, 1536)
		for _, pair := range [][2]*Stream{{outbound, inbound}, {inbound, outbound}} {
			_, err = pair[0].Write(payload)
			require.NoError(t, err)
			received := make([]byte, len(payload))
			n, err := pair[1].Read(received)
			require.NoError(t, err)
			require.Equal(t, payload, received[:n])
		}
		previous = inbound
	}
}

func TestAssociationRestartRejectsStaleWriteWhileBlocked(t *testing.T) {
	a := &Association{
		state: established, blockWrite: true, restartGeneration: 1,
		writePending: true, writeNotify: make(chan struct{}, 1),
	}
	notify := a.writeNotify
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	err := a.sendPayloadData(ctx, []*chunkPayloadData{{associationGeneration: 0}})
	require.ErrorIs(t, err, ErrAssociationRestarted)
	require.True(t, a.writePending, "the new write must remain pending")
	require.Equal(t, notify, a.writeNotify)
	select {
	case <-notify:
		assert.Fail(t, "rejecting an old write must not unblock new writes")
	default:
	}
}

// https://github.com/pion/sctp/pull/531
// A write racing Close must either fail or be queued before the stream's
// reset. A write queued after the reset reaches the peer past senderLastTSN,
// and the peer, which has already removed the stream, accepts it as a new
// stream whose first SSN is not 0. Nothing can ever be read from that stream.
func TestAssociation_StreamWriteRacingCloseIsNotQueuedAfterReset(t *testing.T) {
	checkGoroutineLeaks(t)

	a1, a2, err := createAssocs()
	require.NoError(t, err)

	var mu sync.Mutex
	accepted := map[uint16]int{}
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			stream, err := a2.AcceptStream()
			if err != nil {
				return
			}
			mu.Lock()
			accepted[stream.StreamIdentifier()]++
			mu.Unlock()
			go func() {
				buf := make([]byte, 1024)
				for {
					if _, err := stream.Read(buf); err != nil {
						return
					}
				}
			}()
		}
	}()

	const streams = 200
	payload := make([]byte, 64)
	for i := uint16(1); i <= streams; i++ {
		stream, err := a1.OpenStream(i, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
		_, err = stream.WriteSCTP(payload, PayloadTypeWebRTCBinary)
		require.NoError(t, err)

		start := make(chan struct{})
		var writers sync.WaitGroup
		for range 4 {
			writers.Add(1)
			go func() {
				defer writers.Done()
				<-start
				for {
					if _, err := stream.WriteSCTP(payload, PayloadTypeWebRTCBinary); err != nil {
						assert.True(t, errors.Is(err, ErrStreamClosed), "unexpected write error: %v", err)

						return
					}
				}
			}()
		}
		close(start)
		time.Sleep(200 * time.Microsecond)
		require.NoError(t, stream.Close())
		writers.Wait()
	}

	// Wait for the peer to accept every stream, then give any DATA queued after a reset time to
	// arrive and be accepted a second time.
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()

		return len(accepted) == streams
	}, 10*time.Second, 10*time.Millisecond)
	time.Sleep(100 * time.Millisecond)

	mu.Lock()
	for sid, n := range accepted {
		assert.Equal(t, 1, n, "peer accepted stream %d %d times: DATA arrived after its reset", sid, n)
	}
	assert.Len(t, accepted, streams)
	mu.Unlock()

	require.NoError(t, a1.Close())
	require.NoError(t, a2.Close())
	<-acceptDone
}

func TestAssociationHandleReconfig_InvalidCombination(t *testing.T) {
	assoc := createTestAssociation(t, Config{})
	assoc.setState(established)
	t.Cleanup(assoc.closeAllTimers)

	assoc.lock.Lock()
	assoc.createStream(1, false)
	peerLastTSN := assoc.peerLastTSN()
	assoc.lock.Unlock()

	// Two Outgoing SSN Reset Requests is not an allowed combination
	// (RFC 6525 Section 3.1). Either request alone would reset stream 1.
	reconfig := &chunkReconfig{
		paramA: &paramOutgoingResetRequest{
			reconfigRequestSequenceNumber: 1,
			senderLastTSN:                 peerLastTSN,
			streamIdentifiers:             []uint16{1},
		},
		paramB: &paramOutgoingResetRequest{
			reconfigRequestSequenceNumber: 2,
			senderLastTSN:                 peerLastTSN,
			streamIdentifiers:             []uint16{1},
		},
	}
	require.NoError(t, assoc.handleChunk(&packet{chunks: []chunk{reconfig}}, reconfig))

	assoc.lock.RLock()
	assert.Contains(t, assoc.streams, uint16(1), "rejected RE-CONFIG must not reset streams")
	assert.Empty(t, assoc.reconfigRequests, "rejected RE-CONFIG must not record requests")
	assoc.lock.RUnlock()

	rawPackets, ok := assoc.gatherOutbound()
	require.True(t, ok)
	require.Len(t, rawPackets, 1)

	pkt := &packet{}
	require.NoError(t, pkt.unmarshal(false, rawPackets[0]))
	require.Len(t, pkt.chunks, 1)
	errChunk, ok := pkt.chunks[0].(*chunkError)
	require.True(t, ok, "expected ERROR chunk, got %T", pkt.chunks[0])
	require.Len(t, errChunk.errorCauses, 1)
	assert.Equal(t, protocolViolation, errChunk.errorCauses[0].errorCauseCode())
}

func TestAssociationHandleReconfig_ResponseAndRequest(t *testing.T) {
	newResponse := func() *paramReconfigResponse {
		return &paramReconfigResponse{
			reconfigResponseSequenceNumber: 7,
			result:                         reconfigResultSuccessPerformed,
		}
	}
	newRequest := func(peerLastTSN uint32) *paramOutgoingResetRequest {
		return &paramOutgoingResetRequest{
			reconfigRequestSequenceNumber: 1,
			senderLastTSN:                 peerLastTSN,
			streamIdentifiers:             []uint16{1},
		}
	}

	for name, build := range map[string]func(peerLastTSN uint32) *chunkReconfig{
		"response, request": func(peerLastTSN uint32) *chunkReconfig {
			return &chunkReconfig{paramA: newResponse(), paramB: newRequest(peerLastTSN)}
		},
		"request, response": func(peerLastTSN uint32) *chunkReconfig {
			return &chunkReconfig{paramA: newRequest(peerLastTSN), paramB: newResponse()}
		},
	} {
		t.Run(name, func(t *testing.T) {
			assoc := createTestAssociation(t, Config{})
			assoc.setState(established)
			t.Cleanup(assoc.closeAllTimers)

			assoc.lock.Lock()
			defer assoc.lock.Unlock()

			assoc.createStream(1, false)
			assoc.reconfigs[7] = &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 7}}

			packets, err := assoc.handleReconfig(build(assoc.peerLastTSN()))
			require.NoError(t, err)

			assert.NotContains(t, assoc.reconfigs, uint32(7), "response must complete our request")
			assert.NotContains(t, assoc.streams, uint16(1), "request must reset the peer's stream")

			require.Len(t, packets, 1)
			require.Len(t, packets[0].chunks, 1)
			reply, ok := packets[0].chunks[0].(*chunkReconfig)
			require.True(t, ok)
			resp, ok := reply.paramA.(*paramReconfigResponse)
			require.True(t, ok)
			assert.Equal(t, uint32(1), resp.reconfigResponseSequenceNumber)
			assert.Equal(t, reconfigResultSuccessPerformed, resp.result)
		})
	}
}

func TestAssociationHandleReconfig_TwoResponses(t *testing.T) {
	assoc := createTestAssociation(t, Config{})
	assoc.setState(established)
	t.Cleanup(assoc.closeAllTimers)

	assoc.lock.Lock()
	defer assoc.lock.Unlock()

	assoc.reconfigs[7] = &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 7}}
	assoc.reconfigs[8] = &chunkReconfig{paramA: &paramOutgoingResetRequest{reconfigRequestSequenceNumber: 8}}

	packets, err := assoc.handleReconfig(&chunkReconfig{
		paramA: &paramReconfigResponse{reconfigResponseSequenceNumber: 7, result: reconfigResultSuccessPerformed},
		paramB: &paramReconfigResponse{reconfigResponseSequenceNumber: 8, result: reconfigResultSuccessPerformed},
	})
	require.NoError(t, err)
	assert.Empty(t, packets)
	assert.Empty(t, assoc.reconfigs)
}

// sacksAfterBurst receives these packets, one DATA chunk each, before the write loop has a chance
// to run, then returns the SACKs it sends. TSNs are relative to the first one expected.
func sacksAfterBurst(t *testing.T, tsns ...uint32) (*Association, uint32, []*chunkSelectiveAck) {
	t.Helper()
	assoc := createTestAssociation(t, Config{LoggerFactory: logging.NewDefaultLoggerFactory()})
	t.Cleanup(assoc.ackTimer.stop)
	assoc.setState(established)
	first := uint32(100)
	assoc.payloadQueue.init(first - 1)

	for _, tsn := range tsns {
		assoc.handleChunksStart()
		data := &chunkPayloadData{
			tsn: first + tsn, streamIdentifier: 1, streamSequenceNumber: uint16(tsn), //nolint:gosec
			beginningFragment: true, endingFragment: true, userData: []byte{1},
		}
		require.NoError(t, assoc.handleChunk(&packet{}, data))
		assoc.handleChunksEnd()
	}

	assoc.lock.Lock()
	defer assoc.lock.Unlock()
	var sacks []*chunkSelectiveAck
	for _, raw := range assoc.gatherOutboundSackPackets(nil) {
		pkt := &packet{}
		require.NoError(t, pkt.unmarshal(false, raw))
		require.Len(t, pkt.chunks, 1)
		sack, ok := pkt.chunks[0].(*chunkSelectiveAck)
		require.True(t, ok)
		sacks = append(sacks, sack)
	}

	return assoc, first, sacks
}

func TestSackForEverySecondPacketOfABurst(t *testing.T) {
	assoc, first, sacks := sacksAfterBurst(t, 0, 1, 2, 3, 4, 5, 6, 7)
	require.Len(t, sacks, 4, "one SACK for every second packet")
	for _, sack := range sacks {
		assert.Equal(t, first+7, sack.cumulativeTSNAck, "every SACK carries the latest TSN")
		assert.Empty(t, sack.gapAckBlocks)
	}

	assoc.lock.Lock()
	defer assoc.lock.Unlock()
	assert.Empty(t, assoc.gatherOutboundSackPackets(nil), "nothing is due any more")
}

func TestSacksOfABurstNeverReportAFilledGap(t *testing.T) {
	// The first packet arrives last: when the SACKs are sent, nothing is missing.
	_, first, sacks := sacksAfterBurst(t, 1, 2, 3, 0)
	require.NotEmpty(t, sacks)
	for _, sack := range sacks {
		assert.Equal(t, first+3, sack.cumulativeTSNAck)
		assert.Empty(t, sack.gapAckBlocks)
	}
}

func TestSingleSackAfterABurstWhileAGapIsOutstanding(t *testing.T) {
	// The first packet is missing. Identical SACKs would each look like a miss indication.
	_, first, sacks := sacksAfterBurst(t, 1, 2, 3, 4, 5, 6)
	require.Len(t, sacks, 1)
	assert.Equal(t, first-1, sacks[0].cumulativeTSNAck)
	assert.Equal(t, []gapAckBlock{{start: 2, end: 7}}, sacks[0].gapAckBlocks)
}
