package server

import (
	"bytes"
	"context"
	"net/url"
	"strings"
	"testing"

	"authz/internal/views/admin"
	"authz/internal/views/viewmodel"
)

func TestAuditFilterPaging(t *testing.T) {
	f := viewmodel.AuditFilter{Page: 9, Total: 120}
	f.Normalize()
	if f.PageSize != viewmodel.AuditPageSize || f.Page != 3 || f.Pages() != 3 {
		t.Fatalf("clamp: %+v pages=%d", f, f.Pages())
	}
	if f.From() != 101 || f.To() != 120 || !f.HasPrev() || f.HasNext() {
		t.Fatalf("range: from=%d to=%d prev=%v next=%v", f.From(), f.To(), f.HasPrev(), f.HasNext())
	}
	if f.RangeLabel() != "101–120 of 120" || f.PageLabel() != "3 / 3" {
		t.Fatalf("labels: %q %q", f.RangeLabel(), f.PageLabel())
	}

	empty := viewmodel.AuditFilter{Page: 4, PageSize: 50}
	empty.Normalize()
	if empty.Page != 1 || empty.Pages() != 1 || empty.HasPrev() || empty.HasNext() || empty.RangeLabel() != "0 records" {
		t.Fatalf("empty: %+v %q", empty, empty.RangeLabel())
	}

	one := viewmodel.AuditFilter{Page: 0, PageSize: 50, Total: 12}
	one.Normalize()
	if one.Page != 1 || one.From() != 1 || one.To() != 12 || one.Pages() != 1 {
		t.Fatalf("single page: %+v", one)
	}
}

func TestAuditFilterPageURL(t *testing.T) {
	f := viewmodel.AuditFilter{
		Actor: "a b", Project: "proj", Level: "2FA", Action: "auth",
		Page: 2, PageSize: 50, Total: 200,
	}
	if got := f.PageURL(1); got != "/admin/audit?action=auth&actor=a+b&level=2FA&project=proj" {
		t.Fatalf("page 1: %s", got)
	}
	u, err := url.Parse(f.PageURL(3))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Path != "/admin/audit" || q.Get("page") != "3" || q.Get("actor") != "a b" || q.Get("level") != "2FA" || q.Get("action") != "auth" || q.Get("project") != "proj" {
		t.Fatalf("page 3: %s", u)
	}
	if got := f.PageURL(99); got != f.PageURL(f.Pages()) {
		t.Fatalf("past end: %s", got)
	}
	if (viewmodel.AuditFilter{}).PageURL(1) != "/admin/audit" {
		t.Fatal("bare list url")
	}
}

func TestAdminNavReturnsToSecurityCenter(t *testing.T) {
	var buf bytes.Buffer
	err := admin.Audit(viewmodel.Page{Title: "Audit Log", Username: "ada"}, viewmodel.AuditFilter{}, []string{"Time"}, nil).Render(context.Background(), &buf)
	if err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	if strings.Count(html, `href="/portal/security"`) != 2 || strings.Count(html, ">Security Center<") != 2 {
		t.Fatalf("sidebar and top bar should both link back to the security center:\n%s", html)
	}
}

func TestAuditTemplatePager(t *testing.T) {
	f := viewmodel.AuditFilter{Actor: "ada", Page: 2, PageSize: 50, Total: 120}
	f.Normalize()
	var buf bytes.Buffer
	err := admin.Audit(viewmodel.Page{Title: "Audit Log", CSRF: "tok"}, f, []string{"Time"}, []viewmodel.AdminRow{{Cells: []string{"now"}}}).Render(context.Background(), &buf)
	if err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	for _, want := range []string{
		`class="pager"`,
		"51–100 of 120",
		"2 / 3",
		`href="/admin/audit?actor=ada"`,
		`href="/admin/audit?actor=ada&amp;page=3"`,
		">Previous<",
		">Next<",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q", want)
		}
	}

	f = viewmodel.AuditFilter{Page: 1, PageSize: 50, Total: 3}
	f.Normalize()
	buf.Reset()
	if err := admin.Audit(viewmodel.Page{Title: "Audit Log"}, f, []string{"Time"}, nil).Render(context.Background(), &buf); err != nil {
		t.Fatal(err)
	}
	html = buf.String()
	if !strings.Contains(html, "1–3 of 3") || strings.Contains(html, "Previous") {
		t.Fatalf("single page should show the range and no pager controls:\n%s", html)
	}
}
