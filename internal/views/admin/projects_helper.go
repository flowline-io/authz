package admin

import "authz/internal/views/viewmodel"

// projectsPage adds notes for the projects page beyond the three create forms (forms submit via separate pages).
func projectsPage(p viewmodel.ResourcePage) viewmodel.ResourcePage {
	p.Note = "新建项目：POST /admin/projects（id, name）；添加绑定：POST /admin/bindings（project_id, target_type, target_id, allowed_methods, rate_limit_qps）；添加订阅：POST /admin/subscriptions（project_id, connection_slug, forward_url, event_types）。"
	return p
}
