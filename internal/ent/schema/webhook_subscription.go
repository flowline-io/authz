package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// WebhookSubscription 8. Inbound webhook subscription (isolated per Connection).
type WebhookSubscription struct{ ent.Schema }

func (WebhookSubscription) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (WebhookSubscription) Fields() []ent.Field {
	return []ent.Field{
		uuidID(),
		field.String("project_id").NotEmpty(),
		field.UUID("connection_id", uuid.UUID{}),
		strSlice("event_types"),
		field.String("forward_url").NotEmpty(),
		field.Bool("enabled").Default(true),
	}
}

func (WebhookSubscription) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("connection_id"),
		index.Fields("project_id", "connection_id", "forward_url").Unique(),
	}
}
