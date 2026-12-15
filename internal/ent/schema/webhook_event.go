package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// WebhookEvent 9. Webhook pipeline and DLQ replay records.
type WebhookEvent struct{ ent.Schema }

func (WebhookEvent) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (WebhookEvent) Fields() []ent.Field {
	return []ent.Field{
		uuidID(),
		field.String("event_id").NotEmpty(),
		field.UUID("app_id", uuid.UUID{}),
		field.UUID("connection_id", uuid.UUID{}).Optional().Nillable(),
		field.String("project_id").Optional(),
		field.String("event_type").Optional(),
		field.String("external_account_id").Optional(),
		field.Bytes("payload").Optional(),
		field.String("forward_url").Optional(),
		field.Enum("delivery_status").Values("received", "pending", "delivered", "failed", "dead", "ignored").Default("received"),
		field.Int("retry_count").Default(0).NonNegative(),
		field.String("last_error").Optional(),
		field.Time("delivered_at").Optional().Nillable(),
	}
}

func (WebhookEvent) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("event_id"),
		index.Fields("app_id", "connection_id"),
		index.Fields("delivery_status"),
	}
}
