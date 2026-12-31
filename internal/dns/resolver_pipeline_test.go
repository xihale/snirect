package dns

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	miekgdns "github.com/miekg/dns"
)

func TestDNSUpstream_DoT_ColdBurstMultiplexAndOutOfOrder(t *testing.T) {
	srvTLS, rootPool := makeSelfSignedTLSConfig(t)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer rawLn.Close()

	const burstSize = 16
	var connCount atomic.Int32

	go func() {
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			connCount.Add(1)
			go func(raw net.Conn) {
				tc := tls.Server(raw, srvTLS)
				if err := tc.Handshake(); err != nil {
					_ = tc.Close()
					return
				}
				dc := &miekgdns.Conn{Conn: tc}
				defer dc.Close()

				// Collect all burstSize queries before replying in reverse order
				// to verify RFC 7766/7858 out-of-order demultiplexing and wire ID remapping.
				reqs := make([]*miekgdns.Msg, 0, burstSize)
				for len(reqs) < burstSize {
					req, err := dc.ReadMsg()
					if err != nil {
						return
					}
					reqs = append(reqs, req)
				}

				for i := len(reqs) - 1; i >= 0; i-- {
					req := reqs[i]
					resp := new(miekgdns.Msg)
					resp.SetReply(req)
					resp.Answer = append(resp.Answer, &miekgdns.TXT{
						Hdr: miekgdns.RR_Header{
							Name:   req.Question[0].Name,
							Rrtype: miekgdns.TypeTXT,
							Class:  miekgdns.ClassINET,
							Ttl:    60,
						},
						Txt: []string{req.Question[0].Name},
					})
					if err := dc.WriteMsg(resp); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	u := &dnsUpstream{
		addr:      rawLn.Addr().String(),
		network:   "tcp-tls",
		timeout:   3 * time.Second,
		tlsConfig: &tls.Config{RootCAs: rootPool},
	}
	defer u.Close()

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, burstSize)

	for i := range burstSize {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			qname := fmt.Sprintf("q%d.burst.example.com.", idx)
			origID := uint16(0x1000) // Intentionally identical caller ID across all goroutines!
			q := new(miekgdns.Msg)
			q.SetQuestion(qname, miekgdns.TypeTXT)
			q.Id = origID

			<-start
			reply, err := u.Exchange(q)
			if err != nil {
				errs <- fmt.Errorf("query %d failed: %w", idx, err)
				return
			}
			if q.Id != origID {
				errs <- fmt.Errorf("query %d mutated caller msg ID: got %d want %d", idx, q.Id, origID)
				return
			}
			if reply.Id != origID {
				errs <- fmt.Errorf("query %d reply ID mismatch: got %d want %d", idx, reply.Id, origID)
				return
			}
			if len(reply.Answer) != 1 {
				errs <- fmt.Errorf("query %d expected 1 answer, got %d", idx, len(reply.Answer))
				return
			}
			txt, ok := reply.Answer[0].(*miekgdns.TXT)
			if !ok || len(txt.Txt) != 1 || txt.Txt[0] != qname {
				errs <- fmt.Errorf("query %d mismatched answer: got %+v want %q", idx, reply.Answer[0], qname)
				return
			}
		}(i)
	}

	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Error(err)
	}

	if got := connCount.Load(); got != 1 {
		t.Fatalf("expected 1 TLS connection for %d concurrent DoT queries, got %d", burstSize, got)
	}
}

func TestDNSUpstream_Pipeline_CancelOneDoesNotBreakSiblings(t *testing.T) {
	srvTLS, rootPool := makeSelfSignedTLSConfig(t)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer rawLn.Close()

	var connCount atomic.Int32
	stallReceived := make(chan struct{}, 1)
	releaseStall := make(chan struct{})
	t.Cleanup(func() { close(releaseStall) })

	go func() {
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			connCount.Add(1)
			go func(raw net.Conn) {
				tc := tls.Server(raw, srvTLS)
				if err := tc.Handshake(); err != nil {
					_ = tc.Close()
					return
				}
				dc := &miekgdns.Conn{Conn: tc}
				defer dc.Close()

				var writeMu sync.Mutex
				for {
					req, err := dc.ReadMsg()
					if err != nil {
						return
					}
					go func(r *miekgdns.Msg) {
						if len(r.Question) > 0 && r.Question[0].Name == "stall.cancel.example." {
							select {
							case stallReceived <- struct{}{}:
							default:
							}
							<-releaseStall
							return
						}
						// Slight delay so sibling overlaps with the stalled query.
						time.Sleep(30 * time.Millisecond)
						resp := new(miekgdns.Msg)
						resp.SetReply(r)
						resp.Answer = append(resp.Answer, &miekgdns.A{
							Hdr: miekgdns.RR_Header{
								Name:   r.Question[0].Name,
								Rrtype: miekgdns.TypeA,
								Class:  miekgdns.ClassINET,
								Ttl:    60,
							},
							A: net.ParseIP("192.0.2.88").To4(),
						})
						writeMu.Lock()
						_ = dc.WriteMsg(resp)
						writeMu.Unlock()
					}(req)
				}
			}(c)
		}
	}()

	u := &dnsUpstream{
		addr:      rawLn.Addr().String(),
		network:   "tcp-tls",
		timeout:   3 * time.Second,
		tlsConfig: &tls.Config{RootCAs: rootPool},
	}
	defer u.Close()

	// Warm up 1 shared connection.
	warmQ := new(miekgdns.Msg)
	warmQ.SetQuestion("warm.cancel.example.", miekgdns.TypeA)
	warmQ.Id = 100
	if _, err := u.Exchange(warmQ); err != nil {
		t.Fatalf("warmup failed: %v", err)
	}

	// Start stalled query that we will cancel.
	stallCtx, cancelStall := context.WithCancel(context.Background())
	stallErrCh := make(chan error, 1)
	go func() {
		q := new(miekgdns.Msg)
		q.SetQuestion("stall.cancel.example.", miekgdns.TypeA)
		q.Id = 200
		_, err := u.ExchangeContext(stallCtx, q)
		stallErrCh <- err
	}()

	select {
	case <-stallReceived:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not receive stalled query")
	}

	// Launch sibling queries on the same shared connection.
	const siblings = 4
	var wg sync.WaitGroup
	siblingErrs := make(chan error, siblings)
	for i := range siblings {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			q := new(miekgdns.Msg)
			q.SetQuestion(fmt.Sprintf("sib%d.cancel.example.", idx), miekgdns.TypeA)
			q.Id = uint16(300 + idx)
			resp, err := u.Exchange(q)
			if err != nil {
				siblingErrs <- fmt.Errorf("sibling %d failed: %w", idx, err)
				return
			}
			if resp.Id != q.Id || len(resp.Answer) != 1 {
				siblingErrs <- fmt.Errorf("sibling %d bad reply: id=%d answers=%d", idx, resp.Id, len(resp.Answer))
			}
		}(i)
	}

	// Cancel the stalled query while siblings are in flight.
	cancelStart := time.Now()
	cancelStall()
	select {
	case err := <-stallErrCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled for stalled query, got %v", err)
		}
		if elapsed := time.Since(cancelStart); elapsed >= 500*time.Millisecond {
			t.Fatalf("stalled query cancel took %v, want < 500ms", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("stalled query did not abort promptly on cancel")
	}

	wg.Wait()
	close(siblingErrs)
	for err := range siblingErrs {
		t.Error(err)
	}

	if got := connCount.Load(); got != 1 {
		t.Fatalf("expected 1 shared TLS connection (cancellation must not close it), got %d", got)
	}
}

func TestDNSUpstream_Pipeline_MidFlightResetRetriesOnce(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer rawLn.Close()

	var connNum atomic.Int32
	go func() {
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			id := connNum.Add(1)
			go func(raw net.Conn, connID int32) {
				dc := &miekgdns.Conn{Conn: raw}
				defer dc.Close()
				for qIdx := 0; ; qIdx++ {
					req, err := dc.ReadMsg()
					if err != nil {
						return
					}
					// On conn 1, reply to the warmup query (qIdx==0), then
					// abruptly close on the second query (qIdx==1) mid-flight.
					if connID == 1 && qIdx == 1 {
						_ = dc.Close()
						return
					}
					resp := new(miekgdns.Msg)
					resp.SetReply(req)
					resp.Answer = append(resp.Answer, &miekgdns.A{
						Hdr: miekgdns.RR_Header{
							Name:   req.Question[0].Name,
							Rrtype: miekgdns.TypeA,
							Class:  miekgdns.ClassINET,
							Ttl:    60,
						},
						A: net.ParseIP("192.0.2.77").To4(),
					})
					if err := dc.WriteMsg(resp); err != nil {
						return
					}
				}
			}(c, id)
		}
	}()

	u := &dnsUpstream{
		addr:    rawLn.Addr().String(),
		network: "tcp",
		timeout: 2 * time.Second,
	}
	defer u.Close()

	// Warmup query establishes conn 1.
	q1 := new(miekgdns.Msg)
	q1.SetQuestion("warm.reset.example.", miekgdns.TypeA)
	q1.Id = 11
	if _, err := u.Exchange(q1); err != nil {
		t.Fatalf("warmup query failed: %v", err)
	}

	// Second query reuses conn 1, gets mid-flight EOF, and must retry once on conn 2.
	q2 := new(miekgdns.Msg)
	q2.SetQuestion("retry.reset.example.", miekgdns.TypeA)
	q2.Id = 22
	r2, err := u.Exchange(q2)
	if err != nil || r2 == nil || r2.Id != 22 || len(r2.Answer) != 1 {
		t.Fatalf("retry query failed: r2=%v err=%v", r2, err)
	}
	if got := connNum.Load(); got != 2 {
		t.Fatalf("expected 2 connections (1 reset + 1 retry), got %d", got)
	}
}

func TestDNSUpstream_Pipeline_ScaleBeyondConcurrencyCap(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer rawLn.Close()

	const totalQueries = maxDNSInFlightPerConn + 8
	var connCount atomic.Int32
	var received atomic.Int32
	allReceived := make(chan struct{})
	var closeOnce sync.Once

	go func() {
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			connCount.Add(1)
			go func(raw net.Conn) {
				dc := &miekgdns.Conn{Conn: raw}
				defer dc.Close()
				var writeMu sync.Mutex
				for {
					req, err := dc.ReadMsg()
					if err != nil {
						return
					}
					if received.Add(1) >= totalQueries {
						closeOnce.Do(func() { close(allReceived) })
					}
					go func(r *miekgdns.Msg) {
						<-allReceived
						resp := new(miekgdns.Msg)
						resp.SetReply(r)
						resp.Answer = append(resp.Answer, &miekgdns.A{
							Hdr: miekgdns.RR_Header{
								Name:   r.Question[0].Name,
								Rrtype: miekgdns.TypeA,
								Class:  miekgdns.ClassINET,
								Ttl:    60,
							},
							A: net.ParseIP("192.0.2.64").To4(),
						})
						writeMu.Lock()
						_ = dc.WriteMsg(resp)
						writeMu.Unlock()
					}(req)
				}
			}(c)
		}
	}()

	u := &dnsUpstream{
		addr:    rawLn.Addr().String(),
		network: "tcp",
		timeout: 5 * time.Second,
	}
	defer u.Close()

	var wg sync.WaitGroup
	errs := make(chan error, totalQueries)
	for i := range totalQueries {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			q := new(miekgdns.Msg)
			q.SetQuestion(fmt.Sprintf("cap%d.example.", idx), miekgdns.TypeA)
			q.Id = uint16(idx + 1)
			resp, err := u.Exchange(q)
			if err != nil {
				errs <- fmt.Errorf("query %d failed: %w", idx, err)
				return
			}
			if resp.Id != q.Id {
				errs <- fmt.Errorf("query %d id mismatch: got %d want %d", idx, resp.Id, q.Id)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	if got := connCount.Load(); got != 2 {
		t.Fatalf("expected 2 connections for %d concurrent queries (cap=%d), got %d", totalQueries, maxDNSInFlightPerConn, got)
	}

	u.poolMu.Lock()
	poolLen := len(u.pool)
	u.poolMu.Unlock()
	if poolLen > maxDNSConnPoolSize {
		t.Fatalf("idle pool exceeded maxDNSConnPoolSize (%d): got %d", maxDNSConnPoolSize, poolLen)
	}
}

func TestDNSUpstream_Pipeline_IdleTimerOnlyWhenZeroInFlightAndNoGoroutineLeak(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer rawLn.Close()

	queryEntered := make(chan struct{}, 1)
	releaseQuery := make(chan struct{})
	connClosed := make(chan struct{}, 2)

	go func() {
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				dc := &miekgdns.Conn{Conn: raw}
				defer func() {
					_ = dc.Close()
					connClosed <- struct{}{}
				}()
				for {
					req, err := dc.ReadMsg()
					if err != nil {
						return
					}
					select {
					case queryEntered <- struct{}{}:
					default:
					}
					<-releaseQuery
					resp := new(miekgdns.Msg)
					resp.SetReply(req)
					if err := dc.WriteMsg(resp); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	u := &dnsUpstream{
		addr:        rawLn.Addr().String(),
		network:     "tcp",
		timeout:     2 * time.Second,
		poolIdleTTL: 35 * time.Millisecond,
	}
	defer u.Close()

	baseGoroutines := runtime.NumGoroutine()

	doneCh := make(chan error, 1)
	go func() {
		q := new(miekgdns.Msg)
		q.SetQuestion("idle-arm.example.", miekgdns.TypeA)
		q.Id = 7
		_, err := u.Exchange(q)
		doneCh <- err
	}()

	select {
	case <-queryEntered:
	case <-time.After(time.Second):
		t.Fatal("query did not reach server")
	}

	// While the query is in flight, idleTimer must NOT be armed and the connection
	// must NOT be evicted even if we wait longer than poolIdleTTL.
	time.Sleep(60 * time.Millisecond)
	u.poolMu.Lock()
	timerWhileActive := u.idleTimer
	u.poolMu.Unlock()
	if timerWhileActive != nil {
		t.Fatal("expected idleTimer to be nil while query is in flight")
	}

	// CloseIdleConnections while active must keep the active connection alive.
	u.CloseIdleConnections()

	close(releaseQuery)
	if err := <-doneCh; err != nil {
		t.Fatalf("in-flight query failed after idle wait / CloseIdleConnections: %v", err)
	}

	// Now that inFlight == 0, proactive idle eviction should close the socket and stop the reader goroutine.
	select {
	case <-connClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("idle connection was not proactively closed after query completed")
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		u.poolMu.Lock()
		poolLen := len(u.pool)
		timerNil := u.idleTimer == nil
		u.poolMu.Unlock()
		if poolLen == 0 && timerNil && runtime.NumGoroutine() <= baseGoroutines+2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}

	u.poolMu.Lock()
	defer u.poolMu.Unlock()
	t.Fatalf("cleanup incomplete: poolLen=%d timerNil=%v goroutines=%d (base=%d)", len(u.pool), u.idleTimer == nil, runtime.NumGoroutine(), baseGoroutines)
}
