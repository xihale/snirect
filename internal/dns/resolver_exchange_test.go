package dns

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/xihale/snirect/internal/config"
)

func TestResolverExchangeContext_SuccessAndCancel(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				dc := &dns.Conn{Conn: raw}
				defer dc.Close()
				for {
					req, err := dc.ReadMsg()
					if err != nil {
						return
					}
					if len(req.Question) > 0 && req.Question[0].Name == "stall.example." {
						select {
						case started <- struct{}{}:
						default:
						}
						<-release
						return
					}
					resp := new(dns.Msg)
					resp.SetReply(req)
					if len(req.Question) > 0 && req.Question[0].Qtype == dns.TypeTXT {
						resp.Answer = append(resp.Answer, &dns.TXT{
							Hdr: dns.RR_Header{
								Name:   req.Question[0].Name,
								Rrtype: dns.TypeTXT,
								Class:  dns.ClassINET,
								Ttl:    60,
							},
							Txt: []string{"ok-txt"},
						})
					}
					if err := dc.WriteMsg(resp); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	cfg := &config.Config{
		DNS: config.DNSConfig{
			Nameserver: []string{"tcp://" + ln.Addr().String()},
		},
		Timeout: config.TimeoutConfig{DNS: 5},
	}
	r := NewResolver(cfg, nil)
	defer r.Close()

	// 1. Normal TXT exchange succeeds.
	q := new(dns.Msg)
	q.SetQuestion("txt.example.", dns.TypeTXT)
	reply, addr, err := r.ExchangeContext(context.Background(), q)
	if err != nil {
		t.Fatalf("ExchangeContext TXT failed: %v", err)
	}
	if addr == "" || reply == nil || len(reply.Answer) != 1 {
		t.Fatalf("unexpected TXT reply: addr=%q reply=%v", addr, reply)
	}
	if txt, ok := reply.Answer[0].(*dns.TXT); !ok || len(txt.Txt) != 1 || txt.Txt[0] != "ok-txt" {
		t.Fatalf("unexpected TXT answer: %+v", reply.Answer[0])
	}

	// 2. Pre-canceled context returns immediately.
	preCtx, preCancel := context.WithCancel(context.Background())
	preCancel()
	if _, _, err := r.ExchangeContext(preCtx, q); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled ExchangeContext err = %v, want context.Canceled", err)
	}

	// 3. In-flight exchange against a stalled upstream aborts promptly on cancellation.
	stallQ := new(dns.Msg)
	stallQ.SetQuestion("stall.example.", dns.TypeTXT)
	cancelCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	start := time.Now()
	go func() {
		_, _, err := r.ExchangeContext(cancelCtx, stallQ)
		errCh <- err
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("stalled upstream did not receive query")
	}

	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled ExchangeContext err = %v, want context.Canceled", err)
		}
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("ExchangeContext took %v to cancel, want < 1s", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("ExchangeContext did not exit promptly after context cancellation")
	}
}

func TestResolverExchangeContext_NilGuards(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeTXT)

	var nilResolver *Resolver
	if _, _, err := nilResolver.ExchangeContext(context.Background(), q); err == nil {
		t.Fatal("expected error from nil Resolver.ExchangeContext")
	}

	emptyResolver := &Resolver{}
	if _, _, err := emptyResolver.ExchangeContext(context.Background(), q); err == nil {
		t.Fatal("expected error from Resolver with nil backend")
	}
}
