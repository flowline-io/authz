package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"authz/internal/ent"
	"authz/internal/ent/connection"
	"authz/internal/ent/connectionpool"
	"authz/internal/ent/connectionpoolmember"
	"authz/internal/ent/projectbinding"
	"authz/pkg/auth"
	"authz/pkg/connector"
	"authz/pkg/httpx"
)

type Proxy struct{ App *App }

func NewProxy(a *App) *Proxy { return &Proxy{App: a} }

// BuildTarget assembles upstream target info for a connection (decrypts static credentials).
func (h *Proxy) BuildTarget(ctx context.Context, row *ent.Connection) (*httpx.Target, error) {
	a := h.App
	prov, err := a.Store.Ent.Provider.Get(ctx, row.ProviderID)
	if err != nil {
		return nil, err
	}
	ac, err := connector.ParseAuthConfig(prov.AuthConfig)
	if err != nil {
		return nil, err
	}
	creds, err := a.Tokens.DecodeCredentials(row)
	if err != nil {
		return nil, err
	}
	return &httpx.Target{
		ConnectionID: row.ID.String(), Slug: row.Slug, ProviderID: row.ProviderID,
		BaseURL: strings.TrimRight(prov.BaseURL, "/"), StripPrefix: prov.StripPathPrefix,
		AuthType: string(prov.AuthType), AuthConfig: ac, AllowedHosts: prov.AllowedHosts,
		Status: string(row.Status), Credential: creds, ConnQPS: prov.RateLimitQPS,
		Refreshable:   prov.AuthType == "oauth2" && creds.RefreshToken != "",
		StreamRequest: prov.StreamRequest,
	}, nil
}

type resolved struct {
	kind    string
	conn    *ent.Connection
	pool    *ent.ConnectionPool
	members []*httpx.Target
	slug    string
}

func (h *Proxy) resolve(ctx context.Context, kind, slug string) (*resolved, error) {
	a := h.App
	switch httpx.NormalizeTargetType(kind) {
	case "connection", "conn":
		row, err := a.Tokens.FindConnection(ctx, slug)
		if err != nil {
			return nil, err
		}
		return &resolved{kind: "connection", conn: row, slug: row.Slug}, nil
	case "pool":
		p, err := a.Store.Ent.ConnectionPool.Query().Where(connectionpool.SlugEQ(slug), connectionpool.EnabledEQ(true)).Only(ctx)
		if err != nil {
			return nil, err
		}
		ms, err := a.Store.Ent.ConnectionPoolMember.Query().Where(connectionpoolmember.PoolIDEQ(p.ID), connectionpoolmember.EnabledEQ(true)).
			Order(ent.Asc(connectionpoolmember.FieldPriority)).All(ctx)
		if err != nil {
			return nil, err
		}
		r := &resolved{kind: "pool", pool: p, slug: p.Slug}
		for _, m := range ms {
			row, err := a.Store.Ent.Connection.Query().Where(connection.IDEQ(m.ConnectionID)).Only(ctx)
			if err != nil {
				continue
			}
			t, err := h.BuildTarget(ctx, row)
			if err != nil {
				continue
			}
			for i := 1; i < m.Weight; i++ {
				r.members = append(r.members, t)
			}
			r.members = append(r.members, t)
		}
		return r, nil
	}
	return nil, errors.New("unknown target type")
}

// Execute runs one proxy call (shared by HTTP proxy and Playground).
func (h *Proxy) Execute(ctx context.Context, projectID, kind, slug string, req *httpx.Request) (*httpx.Response, string, error) {
	r, err := h.resolve(ctx, kind, slug)
	if err != nil {
		return nil, "", err
	}
	return h.executeResolved(ctx, projectID, r, req)
}

// streamTarget reports whether the resolved target uses stream_request passthrough.
func (r *resolved) streamTarget() bool {
	if r.kind == "connection" {
		return false
	}
	for _, m := range r.members {
		if m.StreamRequest {
			return true
		}
	}
	return false
}

// StreamsRequest reports whether requests to kind/slug should stream the request body.
// Unknown targets return false so the normal buffered path produces the usual error.
func (h *Proxy) StreamsRequest(ctx context.Context, kind, slug string) bool {
	r, err := h.resolve(ctx, kind, slug)
	if err != nil {
		return false
	}
	if r.kind == "connection" {
		t, err := h.BuildTarget(ctx, r.conn)
		return err == nil && t.StreamRequest
	}
	return r.streamTarget()
}

func (h *Proxy) executeResolved(ctx context.Context, projectID string, r *resolved, req *httpx.Request) (*httpx.Response, string, error) {
	a := h.App
	binding, err := a.Store.Ent.ProjectBinding.Query().Where(
		projectbinding.ProjectIDEQ(projectID),
		projectbinding.TargetTypeEQ(projectbinding.TargetType(r.kind)),
		projectbinding.TargetIDEQ(r.slug),
	).Only(ctx)
	if err != nil {
		return nil, "", errForbidden
	}
	if len(binding.AllowedMethods) > 0 {
		ok := false
		for _, m := range binding.AllowedMethods {
			if strings.EqualFold(m, req.Method) || m == "*" {
				ok = true
			}
		}
		if !ok {
			return nil, "", errMethodNotAllowed
		}
	}
	req.ProjectID = projectID
	req.TargetID = r.slug
	req.ProjQPS = binding.RateLimitQPS
	if r.kind == "connection" {
		t, err := h.BuildTarget(ctx, r.conn)
		if err != nil {
			return nil, "", err
		}
		resp, err := a.Engine.DoConnection(ctx, req, t)
		return resp, r.conn.ID.String(), err
	}
	resp, err := a.Engine.DoPool(ctx, req, r.slug, string(r.pool.Strategy), r.members)
	connID := ""
	if resp != nil {
		connID = resp.ConnectionID
	}
	return resp, connID, err
}

var (
	errForbidden        = errors.New("project not bound to target")
	errMethodNotAllowed = errors.New("method not allowed by binding")
)

// Handle /v1/proxy/:target_type/:slug/*
func (h *Proxy) Handle(c fiber.Ctx) error {
	p, _ := c.Locals("ac.project").(*ProjectPrincipal)
	if p == nil {
		return c.Status(401).JSON(fiber.Map{"error": "unauthorized"})
	}
	kind, slug := c.Params("target_type"), c.Params("slug")
	path := c.Params("*")
	hdr := http.Header{}
	c.Request().Header.VisitAll(func(k, v []byte) {
		hdr.Add(string(k), string(v))
	})
	req := &httpx.Request{
		Method: c.Method(), Path: "/" + strings.TrimPrefix(path, "/"), RawQuery: string(c.Request().URI().QueryString()),
		Header: hdr,
	}
	if stream := c.Request().BodyStream(); stream != nil && h.StreamsRequest(c.Context(), kind, slug) {
		// stream_request: pass the request body through without buffering it in memory.
		req.BodyReader = stream
		req.BodyLength = int64(c.Request().Header.ContentLength())
		if c.Request().Header.ContentLength() < 0 {
			req.BodyLength = -1
		}
	} else {
		req.Body = append([]byte(nil), c.Body()...)
	}
	resp, _, err := h.Execute(c.Context(), p.ID, kind, slug, req)
	if err != nil {
		switch {
		case errors.Is(err, errForbidden):
			return c.Status(403).JSON(fiber.Map{"error": "forbidden", "message": "The project is not authorized to access this target"})
		case errors.Is(err, errMethodNotAllowed):
			return c.Status(405).JSON(fiber.Map{"error": "method_not_allowed"})
		case errors.Is(err, auth.ErrNotFound), ent.IsNotFound(err):
			return c.Status(404).JSON(fiber.Map{"error": "target_not_found"})
		case errors.Is(err, httpx.ErrRateLimited):
			h.App.Store.Redis.IncrStat(c.Context(), "429:"+p.ID)
			c.Set("Retry-After", "1")
			return c.Status(429).JSON(fiber.Map{"error": "rate_limited"})
		case errors.Is(err, httpx.ErrSSRF), errors.Is(err, httpx.ErrPathTraversal):
			return c.Status(400).JSON(fiber.Map{"error": "invalid_target", "message": err.Error()})
		case errors.Is(err, auth.ErrRefreshFailed), errors.Is(err, auth.ErrConnUnavailable):
			return c.Status(502).JSON(fiber.Map{"error": "connection_unavailable"})
		case errors.Is(err, httpx.ErrNoCandidate):
			return c.Status(503).JSON(fiber.Map{"error": "no_available_connection"})
		}
		return c.Status(502).JSON(fiber.Map{"error": "upstream_error"})
	}
	h.App.Store.Redis.IncrStat(c.Context(), "qps:"+p.ID)
	if resp.StatusCode == 429 {
		h.App.Store.Redis.IncrStat(c.Context(), "429:"+p.ID)
	}
	for k, vs := range resp.Header {
		for _, v := range vs {
			c.Response().Header.Add(k, v)
		}
	}
	c.Status(resp.StatusCode)
	if req.Method == http.MethodHead || resp.Body == nil {
		if resp.Body != nil {
			resp.Body.Close()
		}
		return nil
	}
	// Fiber v3 SendStream streams the response back; fasthttp closes the body after send completes.
	return c.SendStream(resp.Body)
}

type projectPrincipal struct {
	ID   string
	Name string
}

var _ = io.EOF
var _ uuid.UUID
