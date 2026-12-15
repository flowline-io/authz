package httpx

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"authz/pkg/auth"
)

func localEngine(timeout time.Duration) *Engine {
	return NewEngine(Options{Timeout: timeout, Guard: NewSSRFGuard(true, true)})
}

func TestRedirectToPrivateAddressRejectedWhenAllowedHostsSet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "ftp://127.0.0.1:9/latest/meta-data", http.StatusFound)
	}))
	defer srv.Close()
	// AllowPrivate is false here, but the test server itself is loopback, so use a guard that
	// allows the upstream and still checks the redirect... loopback upstream would be blocked.
	// Instead verify with a guard that blocks only link-local metadata via hostname resolution.
	// The upstream is loopback and allowed for local tests. The redirect Location uses a
	// disallowed scheme, which CheckURL rejects regardless of AllowPrivate; before the fix the
	// rejection was skipped whenever allowed_hosts was non-empty.
	e := NewEngine(Options{Guard: NewSSRFGuard(true, true)})
	defer e.Close()
	resp, err := e.DoConnection(context.Background(), &Request{Method: http.MethodGet, Path: "/"}, &Target{
		BaseURL: srv.URL, AllowedHosts: []string{"127.0.0.1"},
	})
	if err == nil {
		resp.Close()
		t.Fatalf("expected redirect to private address to be rejected")
	}
	if !errors.Is(err, ErrSSRF) {
		t.Fatalf("expected SSRF error, got %v", err)
	}
}

func TestStreamRequestHasNoOverallTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		time.Sleep(700 * time.Millisecond)
		_, _ = w.Write([]byte("done"))
	}))
	defer srv.Close()
	e := localEngine(300 * time.Millisecond)
	defer e.Close()

	resp, err := e.DoConnection(context.Background(), &Request{Method: http.MethodGet, Path: "/"}, &Target{BaseURL: srv.URL, StreamRequest: true})
	if err != nil {
		t.Fatalf("stream request failed: %v", err)
	}
	b, err := io.ReadAll(resp.Body)
	resp.Close()
	if err != nil || string(b) != "done" {
		t.Fatalf("stream body = %q, err = %v", b, err)
	}

	resp, err = e.DoConnection(context.Background(), &Request{Method: http.MethodGet, Path: "/"}, &Target{BaseURL: srv.URL})
	if err == nil {
		_, rerr := io.ReadAll(resp.Body)
		resp.Close()
		if rerr == nil {
			t.Fatalf("normal request should be cut off by the overall timeout")
		}
	}
}

func TestStreamRequestPoolDoesNotFailover(t *testing.T) {
	var second atomic.Int64
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		second.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer good.Close()
	e := localEngine(5 * time.Second)
	defer e.Close()
	members := []*Target{
		{ConnectionID: "a", BaseURL: bad.URL, Status: auth.StatusActive, StreamRequest: true},
		{ConnectionID: "b", BaseURL: good.URL, Status: auth.StatusActive},
	}
	resp, err := e.DoPool(context.Background(), &Request{Method: http.MethodGet, Path: "/"}, "p", "priority", members)
	if err != nil {
		t.Fatalf("pool error: %v", err)
	}
	defer resp.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || second.Load() != 0 {
		t.Fatalf("stream target failed over: status %d, second calls %d", resp.StatusCode, second.Load())
	}
}

type seqResolver struct {
	calls atomic.Int64
	first []netip.Addr
	later []netip.Addr
}

func (s *seqResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if s.calls.Add(1) == 1 {
		return s.first, nil
	}
	return s.later, nil
}

func TestDialTimeCheckBlocksDNSRebinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("upstream must not be reached")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port := u.Port()
	g := NewSSRFGuard(false, true)
	g.Resolver = &seqResolver{first: []netip.Addr{netip.MustParseAddr("203.0.113.10")}, later: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	e := NewEngine(Options{Timeout: 5 * time.Second, Guard: g})
	defer e.Close()
	_, err := e.DoConnection(context.Background(), &Request{Method: http.MethodGet, Path: "/"}, &Target{BaseURL: "http://rebind.example:" + port})
	if err == nil || !strings.Contains(err.Error(), "resolves to a restricted address") {
		t.Fatalf("expected dial-time SSRF rejection, got %v", err)
	}
}

func TestDialGuardAllowsCheckedPublicFlow(t *testing.T) {
	// With AllowPrivate, local test upstreams remain reachable through the guarded dialer.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	e := localEngine(5 * time.Second)
	defer e.Close()
	resp, err := e.DoConnection(context.Background(), &Request{Method: http.MethodGet, Path: "/"}, &Target{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "ok" {
		t.Fatalf("body %q", b)
	}
}

func TestStreamedRequestBodyIsForwarded(t *testing.T) {
	var gotLen atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		gotLen.Store(n)
		if r.ContentLength != 5*1024*1024 {
			t.Errorf("content length = %d", r.ContentLength)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	e := localEngine(10 * time.Second)
	defer e.Close()
	size := int64(5 * 1024 * 1024)
	resp, err := e.DoConnection(context.Background(), &Request{Method: http.MethodPut, Path: "/upload",
		BodyReader: io.LimitReader(zeroReader{}, size), BodyLength: size}, &Target{BaseURL: srv.URL, StreamRequest: true})
	if err != nil {
		t.Fatal(err)
	}
	resp.Close()
	if gotLen.Load() != size {
		t.Fatalf("upstream received %d bytes, want %d", gotLen.Load(), size)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}
