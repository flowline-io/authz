package viewmodel

import (
	"fmt"
	"net/url"
	"strconv"
)

// AuditPageSize is how many audit rows one admin page shows.
const AuditPageSize = 50

// Field is an admin form field.
type Field struct {
	Name        string
	Label       string
	Type        string // text | password | number | select | multiselect | textarea | checkbox | url
	Value       string // for multiselect: comma-separated selected option values
	Placeholder string
	Options     []string // select/multiselect choices; optional select may include "" for none
	Help        string
	Required    bool
}

// Action is a row action button (POST).
type Action struct {
	Label   string
	URL     string
	Kind    string // "" | danger | secondary
	Confirm string
}

// AdminRow is a table row with actions.
type AdminRow struct {
	Cells   []string
	Actions []Action
	Links   []LinkAction // GET links rendered before the POST actions
	ID      string       // optional row identifier (used by drag-and-drop reordering)
}

// ResourcePage is a generic resource admin page: table + create form.
type ResourcePage struct {
	Page
	Columns    []string
	Rows       []AdminRow
	CreateURL  string
	Fields     []Field
	CreateText string
	Note       string
	Extra      []Action // page-level POST actions
}

// FormBlock is an additional create form card on a multi-form admin page.
type FormBlock struct {
	Title  string
	Action string
	Fields []Field
}

// ProjectsPage is Project Authorization: table plus create / binding / subscription forms.
type ProjectsPage struct {
	Page
	Columns []string
	Rows    []AdminRow
	Note    string
	Forms   []FormBlock
}

// SecretNotice is a one-time-displayed secret (shown only once after creation).
type SecretNotice struct {
	Page
	Title string
	Items map[string]string
	Back  string
}

type SimResult struct {
	Decision string
	Policy   string
	RuleID   string
}

type RulesData struct {
	ResourcePage
	Sim       *SimResult
	SimURL    string
	SimDomain string
}

type PlaygroundData struct {
	Page
	Targets []string
	Result  string
	Status  string
}

type AuditFilter struct {
	Actor    string
	Project  string
	Level    string
	Action   string
	Page     int
	PageSize int
	Total    int
}

func (f AuditFilter) pageSize() int {
	if f.PageSize < 1 {
		return AuditPageSize
	}
	return f.PageSize
}

// Pages is the number of result pages. An empty result is one blank page.
func (f AuditFilter) Pages() int {
	if f.Total <= 0 {
		return 1
	}
	size := f.pageSize()
	return (f.Total + size - 1) / size
}

// Normalize clamps Page onto [1, Pages] and fills a missing page size.
func (f *AuditFilter) Normalize() {
	if f.PageSize < 1 {
		f.PageSize = AuditPageSize
	}
	if f.Total < 0 {
		f.Total = 0
	}
	if f.Page < 1 {
		f.Page = 1
	}
	if f.Page > f.Pages() {
		f.Page = f.Pages()
	}
}

// HasPrev reports whether a previous page exists.
func (f AuditFilter) HasPrev() bool { return f.Page > 1 }

// HasNext reports whether a next page exists.
func (f AuditFilter) HasNext() bool { return f.Page < f.Pages() }

// From is the 1-based index of the first row on this page, or 0 when empty.
func (f AuditFilter) From() int {
	if f.Total <= 0 {
		return 0
	}
	return (f.Page-1)*f.pageSize() + 1
}

// To is the 1-based index of the last row on this page.
func (f AuditFilter) To() int {
	if f.Total <= 0 {
		return 0
	}
	to := f.Page * f.pageSize()
	if to > f.Total {
		return f.Total
	}
	return to
}

// RangeLabel is the "1–50 of 230" summary. Empty results read "0 records".
func (f AuditFilter) RangeLabel() string {
	if f.Total <= 0 {
		return "0 records"
	}
	return fmt.Sprintf("%d–%d of %d", f.From(), f.To(), f.Total)
}

// PageLabel is the "2 / 5" indicator.
func (f AuditFilter) PageLabel() string {
	return fmt.Sprintf("%d / %d", f.Page, f.Pages())
}

// PageURL is the audit list URL for page, keeping the current filters.
// Page 1 omits the page query.
func (f AuditFilter) PageURL(page int) string {
	if page < 1 {
		page = 1
	}
	if page > f.Pages() {
		page = f.Pages()
	}
	v := url.Values{}
	if f.Actor != "" {
		v.Set("actor", f.Actor)
	}
	if f.Project != "" {
		v.Set("project", f.Project)
	}
	if f.Level != "" {
		v.Set("level", f.Level)
	}
	if f.Action != "" {
		v.Set("action", f.Action)
	}
	if page > 1 {
		v.Set("page", strconv.Itoa(page))
	}
	if enc := v.Encode(); enc != "" {
		return "/admin/audit?" + enc
	}
	return "/admin/audit"
}

// EditPage is a generic admin edit form.
type EditPage struct {
	Page
	Heading string
	Action  string
	Back    string
	Fields  []Field
	Note    string
}

// LinkAction is a GET link shown among row actions.
type LinkAction struct {
	Label string
	URL   string
}
