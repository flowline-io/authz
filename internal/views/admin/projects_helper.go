package admin

import "appcenter/internal/views/viewmodel"

// projectsPage 为项目页补充三个新建表单之外的说明（表单通过独立页面提交）。
func projectsPage(p viewmodel.ResourcePage) viewmodel.ResourcePage {
	p.Note = "新建项目：POST /admin/projects（id, name）；添加绑定：POST /admin/bindings（project_id, target_type, target_id, allowed_methods, rate_limit_qps）；添加订阅：POST /admin/subscriptions（project_id, connection_slug, forward_url, event_types）。"
	return p
}
