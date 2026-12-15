package specs

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"authz/pkg/httpx"
)

type noCooldown struct{}

func (noCooldown) Cool(context.Context, string, time.Duration) {}
func (noCooldown) IsCooling(context.Context, string) bool      { return false }

var _ = Describe("05 Pool failover idempotency rule", func() {
	var hitsA, hitsB atomic.Int64
	var mode atomic.Value // "429" | "500" | "timeout"
	var srvA, srvB *httptest.Server
	var engine *httpx.Engine

	BeforeEach(func() {
		hitsA.Store(0)
		hitsB.Store(0)
		srvA = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hitsA.Add(1)
			switch mode.Load().(string) {
			case "429":
				w.WriteHeader(429)
			case "500":
				w.WriteHeader(500)
			case "timeout":
				time.Sleep(1500 * time.Millisecond)
			}
		}))
		srvB = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hitsB.Add(1)
			_, _ = w.Write([]byte("ok-b"))
		}))
		engine = httpx.NewEngine(httpx.Options{Guard: httpx.NewSSRFGuard(true, true), Cooldown: noCooldown{}, Timeout: 500 * time.Millisecond})
	})
	AfterEach(func() {
		srvA.Close()
		srvB.Close()
		engine.Close()
	})

	members := func() []*httpx.Target {
		return []*httpx.Target{
			{ConnectionID: "a", Slug: "a", BaseURL: srvA.URL, Status: "active"},
			{ConnectionID: "b", Slug: "b", BaseURL: srvB.URL, Status: "active"},
		}
	}
	call := func(method string, idemKey bool) (*httpx.Response, error) {
		h := http.Header{}
		if idemKey {
			h.Set("Idempotency-Key", "k1")
		}
		return engine.DoPool(context.Background(), &httpx.Request{Method: method, Path: "/", Header: h}, "pool", "failover", members())
	}

	It("On 429, switch to the next connection regardless of method", func() {
		mode.Store("429")
		for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodPatch} {
			hitsB.Store(0)
			resp, err := call(m, false)
			Expect(err).NotTo(HaveOccurred())
			Expect(resp.StatusCode).To(Equal(200))
			Expect(resp.ConnectionID).To(Equal("b"))
			resp.Close()
		}
	})

	It("On 500, switch only for idempotent methods or requests with Idempotency-Key", func() {
		mode.Store("500")
		resp, err := call(http.MethodGet, false)
		Expect(err).NotTo(HaveOccurred())
		Expect(resp.ConnectionID).To(Equal("b"))
		resp.Close()

		hitsB.Store(0)
		resp, err = call(http.MethodPost, false)
		Expect(err).NotTo(HaveOccurred())
		Expect(resp.StatusCode).To(Equal(500))
		Expect(hitsB.Load()).To(Equal(int64(0)))
		resp.Close()

		resp, err = call(http.MethodPost, true)
		Expect(err).NotTo(HaveOccurred())
		Expect(resp.ConnectionID).To(Equal("b"))
		resp.Close()
	})

	It("On timeout, POST/PATCH without an idempotency key must not be retried across accounts", func() {
		mode.Store("timeout")
		hitsB.Store(0)
		_, err := call(http.MethodPost, false)
		Expect(err).To(HaveOccurred())
		Expect(errors.Is(err, httpx.ErrUpstream)).To(BeTrue())
		Expect(hitsB.Load()).To(Equal(int64(0)))

		_, err = call(http.MethodPatch, false)
		Expect(err).To(HaveOccurred())
		Expect(hitsB.Load()).To(Equal(int64(0)))

		resp, err := call(http.MethodGet, false)
		Expect(err).NotTo(HaveOccurred())
		Expect(resp.ConnectionID).To(Equal("b"))
		resp.Close()
	})

	It("CanFailover rule table", func() {
		Expect(httpx.CanFailover("POST", 429, nil, false)).To(BeTrue())
		Expect(httpx.CanFailover("POST", 401, nil, false)).To(BeTrue())
		Expect(httpx.CanFailover("POST", 500, nil, false)).To(BeFalse())
		Expect(httpx.CanFailover("PATCH", 503, nil, false)).To(BeFalse())
		Expect(httpx.CanFailover("POST", 500, nil, true)).To(BeTrue())
		Expect(httpx.CanFailover("PUT", 500, nil, false)).To(BeTrue())
		Expect(httpx.CanFailover("POST", 0, errors.New("timeout"), false)).To(BeFalse())
		Expect(httpx.CanFailover("GET", 0, errors.New("timeout"), false)).To(BeTrue())
	})
})
