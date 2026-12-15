package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// AuditLog 10. Redacted end-to-end audit log (never persist plaintext credentials).
type AuditLog struct{ ent.Schema }

func (AuditLog) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (AuditLog) Fields() []ent.Field {
	return []ent.Field{
		uuidID(),
		field.Enum("action_type").Values("proxy", "admin_op", "auth", "oidc"),
		field.String("action").Optional(),
		field.String("project_id").Optional(),
		field.String("connection_id").Optional(),
		field.String("actor_user_id").Optional(),
		field.String("actor_username").Optional(),
		field.Enum("auth_level").Values("none", "1FA", "2FA", "api_token").Default("none"),
		field.String("matched_rule_id").Optional(),
		field.String("client_ip").Optional(),
		jsonbMap("request_summary"),
		field.Int("status_code").Default(0),
		field.Int64("latency_ms").Default(0),
	}
}

func (AuditLog) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("action_type", "created_at"),
		index.Fields("actor_user_id"),
		index.Fields("project_id"),
	}
}
