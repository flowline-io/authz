package viewmodel

// Field 管理台表单字段。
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

// Action 行操作按钮（POST）。
type Action struct {
	Label   string
	URL     string
	Kind    string // "" | danger | secondary
	Confirm string
}

// AdminRow 带操作的表格行。
type AdminRow struct {
	Cells   []string
	Actions []Action
}

// ResourcePage 通用资源管理页：表格 + 新建表单。
type ResourcePage struct {
	Page
	Columns    []string
	Rows       []AdminRow
	CreateURL  string
	Fields     []Field
	CreateText string
	Note       string
	Extra      []Action // 页面级 POST 操作
}

// SecretNotice 一次性展示的密钥（仅创建后显示一次）。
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
