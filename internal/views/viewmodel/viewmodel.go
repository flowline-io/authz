// Package viewmodel defines pure data structures for the view layer so views do not depend on internal/ent.
package viewmodel

import "time"

type Flash struct {
	Kind    string // error | success | info
	Message string
}

type Page struct {
	Title     string
	CSRF      string
	Username  string
	Flash     *Flash
	Active    string
	AdminBase string
	// ShowAdmin is true for staff sessions that may open the admin console.
	ShowAdmin bool
	// Nav lists the admin sidebar keys visible to the current user; nil shows all.
	Nav map[string]bool
}

type Column struct {
	Key   string
	Label string
}

type Row struct {
	ID    string
	Cells []string
}

// ExternalLoginOption is an external identity provider offered on the login page.
type ExternalLoginOption struct {
	ID   string
	Name string
}

type LoginData struct {
	Page
	RD        string
	Username  string
	External  []ExternalLoginOption
	PasskeyOK bool
}

type StepUpData struct {
	Page
	RD           string
	HasWebAuthn  bool
	HasTOTP      bool
	Preferred    string
	RecoveryLeft int
}

type ConsentData struct {
	Page
	ClientName string
	Scopes     []string
	Query      string
}

type SessionItem struct {
	ID        string
	Current   bool
	IP        string
	UserAgent string
	Level     string
	LastSeen  time.Time
	CreatedAt time.Time
}

type PasskeyItem struct {
	ID         string
	Label      string
	CreatedAt  time.Time
	LastUsedAt *time.Time
	Clone      bool
}

type SecurityData struct {
	Page
	MFAEnabled    bool
	TOTPEnabled   bool
	TOTPSecret    string
	TOTPURI       string
	TOTPQR        string // data:image/png;base64,... for otpauth URI
	RecoveryCodes []string
	Passkeys      []PasskeyItem
	Sessions      []SessionItem
}

type Stat struct {
	Label string
	Value string
	Kind  string
}

type DashboardData struct {
	Page
	Stats         []Stat
	FailedConns   []Row
	RecentNotices []Row
}

type TableData struct {
	Page
	Columns []Column
	Rows    [][]string
	IDs     []string
}
