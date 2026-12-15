// Package access implements an Authelia-style rule evaluation engine (in-memory compiled snapshot via atomic.Pointer + CIDR/regexp/subject matching).
package access

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"

	"authz/pkg/iam/session"
)

type Policy string

const (
	PolicyBypass    Policy = "bypass"
	PolicyOneFactor Policy = "one_factor"
	PolicyTwoFactor Policy = "two_factor"
	PolicyDeny      Policy = "deny"
)

// Rule is one row from the access_rules table.
type Rule struct {
	ID                       string
	Priority                 int
	Enabled                  bool
	Description              string
	Domains                  []string
	Resources                []string
	Methods                  []string
	Networks                 []string
	Subjects                 []string
	AllowHeaderAuthorization bool
	Policy                   Policy
}

type compiledRule struct {
	Rule
	resources []*regexp.Regexp
	networks  []netip.Prefix
}

// CompiledRules is a precompiled rules snapshot.
type CompiledRules struct {
	rules []compiledRule
}

// Engine is the rules engine.
type Engine struct {
	snapshot atomic.Pointer[CompiledRules]
}

func NewEngine() *Engine {
	e := &Engine{}
	e.snapshot.Store(&CompiledRules{})
	return e
}

func compileDomain(d string) *regexp.Regexp {
	d = strings.ToLower(strings.TrimSpace(d))
	var b strings.Builder
	b.WriteString("^")
	for i, part := range strings.Split(d, "*") {
		if i > 0 {
			b.WriteString("[^.]*")
		}
		b.WriteString(regexp.QuoteMeta(part))
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

type domainRule struct {
	re *regexp.Regexp
}

func (c *compiledRule) matchDomain(host string) bool {
	if len(c.Domains) == 0 {
		return true
	}
	host = strings.ToLower(host)
	for _, d := range c.Domains {
		if compileDomainCached(d).MatchString(host) {
			return true
		}
	}
	return false
}

var domainCache syncMap

type syncMap struct {
	m atomic.Pointer[map[string]*regexp.Regexp]
}

func compileDomainCached(d string) *regexp.Regexp {
	if p := domainCache.m.Load(); p != nil {
		if re, ok := (*p)[d]; ok {
			return re
		}
	}
	return compileDomain(d)
}

// Compile precompiles rules.
func Compile(rules []Rule) (*CompiledRules, error) {
	sorted := append([]Rule(nil), rules...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Priority < sorted[j].Priority })
	out := &CompiledRules{}
	for _, r := range sorted {
		if !r.Enabled {
			continue
		}
		cr := compiledRule{Rule: r}
		for _, res := range r.Resources {
			re, err := regexp.Compile(res)
			if err != nil {
				return nil, fmt.Errorf("access: rule %s has an invalid resource regex %q: %w", r.ID, res, err)
			}
			cr.resources = append(cr.resources, re)
		}
		for _, n := range r.Networks {
			n = strings.TrimSpace(n)
			if !strings.Contains(n, "/") {
				a, err := netip.ParseAddr(n)
				if err != nil {
					return nil, fmt.Errorf("access: rule %s has an invalid network %q", r.ID, n)
				}
				cr.networks = append(cr.networks, netip.PrefixFrom(a, a.BitLen()))
				continue
			}
			p, err := netip.ParsePrefix(n)
			if err != nil {
				return nil, fmt.Errorf("access: rule %s has an invalid CIDR %q", r.ID, n)
			}
			cr.networks = append(cr.networks, p.Masked())
		}
		out.rules = append(out.rules, cr)
	}
	return out, nil
}

// Load compiles and atomically replaces the snapshot.
func (e *Engine) Load(rules []Rule) error {
	c, err := Compile(rules)
	if err != nil {
		return err
	}
	e.snapshot.Store(c)
	return nil
}

// Snapshot returns the current snapshot.
func (e *Engine) Snapshot() *CompiledRules { return e.snapshot.Load() }

// Request is one authorization request.
type Request struct {
	Domain string
	Path   string
	Method string
	IP     netip.Addr
}

// RequestFromURL parses a raw URL.
func RequestFromURL(rawURL, method, ip string) (Request, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return Request{}, err
	}
	r := Request{Domain: u.Hostname(), Path: u.EscapedPath(), Method: strings.ToUpper(method)}
	if r.Path == "" {
		r.Path = "/"
	}
	if ip != "" {
		if a, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil {
			r.IP = a.Unmap()
		}
	}
	return r, nil
}

func (c *compiledRule) matchRequest(req Request) bool {
	if !c.matchDomain(req.Domain) {
		return false
	}
	if len(c.resources) > 0 {
		ok := false
		p := req.Path
		if dec, err := url.PathUnescape(p); err == nil {
			p = dec
		}
		for _, re := range c.resources {
			if re.MatchString(p) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(c.Methods) > 0 {
		ok := false
		for _, m := range c.Methods {
			if strings.EqualFold(m, req.Method) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(c.networks) > 0 {
		ok := false
		for _, n := range c.networks {
			if req.IP.IsValid() && n.Contains(req.IP) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func (c *compiledRule) matchSubject(s *session.SessionState) bool {
	if len(c.Subjects) == 0 {
		return true
	}
	if s == nil || s.AuthenticationLevel < session.LevelOneFactor {
		return false
	}
	for _, sub := range c.Subjects {
		sub = strings.TrimSpace(sub)
		switch {
		case strings.HasPrefix(sub, "user:"):
			if strings.TrimPrefix(sub, "user:") == s.Username {
				return true
			}
		case strings.HasPrefix(sub, "group:"):
			if s.InGroup(strings.TrimPrefix(sub, "group:")) {
				return true
			}
		case strings.HasPrefix(sub, "scope:"):
			if strings.TrimPrefix(sub, "scope:") == s.UserScope {
				return true
			}
		}
	}
	return false
}

type Decision int

const (
	DecisionDeny Decision = iota
	DecisionAllow
	DecisionUnauthenticated // requires 1FA login
	DecisionStepUp          // requires 2FA step-up
)

func (d Decision) String() string {
	switch d {
	case DecisionAllow:
		return "allow"
	case DecisionUnauthenticated:
		return "unauthenticated"
	case DecisionStepUp:
		return "step_up"
	}
	return "deny"
}

// Result is the evaluation result.
type Result struct {
	Decision    Decision
	Policy      Policy
	RuleID      string
	AllowHeader bool
	MatchedRule *Rule
}

// Evaluate uses priority First-Match-Wins; default deny when nothing matches.
// subject nil means anonymous. subjectUnknown true means not yet authenticated (subject rules need an identity to decide).
func (e *Engine) Evaluate(req Request, s *session.SessionState) Result {
	snap := e.snapshot.Load()
	level := session.LevelNone
	if s != nil {
		level = s.AuthenticationLevel
	}
	for i := range snap.rules {
		c := &snap.rules[i]
		if !c.matchRequest(req) {
			continue
		}
		if len(c.Subjects) > 0 {
			if level < session.LevelOneFactor {
				// Identity is required to evaluate subject: require login first.
				return Result{Decision: DecisionUnauthenticated, Policy: c.Policy, RuleID: c.ID, AllowHeader: c.AllowHeaderAuthorization}
			}
			if !c.matchSubject(s) {
				continue
			}
		}
		res := Result{Policy: c.Policy, RuleID: c.ID, AllowHeader: c.AllowHeaderAuthorization, MatchedRule: &c.Rule}
		switch c.Policy {
		case PolicyBypass:
			res.Decision = DecisionAllow
		case PolicyOneFactor:
			switch {
			case level >= session.LevelOneFactor:
				res.Decision = DecisionAllow
			default:
				res.Decision = DecisionUnauthenticated
			}
		case PolicyTwoFactor:
			switch {
			case level >= session.LevelTwoFactor:
				res.Decision = DecisionAllow
			case level == session.LevelOneFactor:
				res.Decision = DecisionStepUp
			default:
				res.Decision = DecisionUnauthenticated
			}
		default:
			res.Decision = DecisionDeny
		}
		return res
	}
	return Result{Decision: DecisionDeny, Policy: PolicyDeny}
}

// Rules returns rules from the snapshot (for admin display).
func (c *CompiledRules) Len() int { return len(c.rules) }
