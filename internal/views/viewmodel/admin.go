package viewmodel

// Field is an admin form field.
type Field struct {
	Name        string
	Label       string
	Type        string // text | password | number | select | textarea | checkbox | url
	Value       string
	Placeholder string
	Options     []string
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
	Actor   string
	Project string
	Level   string
	Action  string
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
