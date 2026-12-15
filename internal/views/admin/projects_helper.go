package admin

import "authz/internal/views/viewmodel"

// projectsPage adds notes for the projects page beyond the three create forms (forms submit via separate pages).
func projectsPage(p viewmodel.ResourcePage) viewmodel.ResourcePage {
	p.Note = "Create project: POST /admin/projects (id, name); add binding: POST /admin/bindings (project_id, target_type, target_id, allowed_methods, rate_limit_qps); add subscription: POST /admin/subscriptions (project_id, connection_slug, forward_url, event_types)."
	return p
}
