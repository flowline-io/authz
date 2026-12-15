package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// ConnectionPoolMember 5. Pool member weight/priority.
type ConnectionPoolMember struct{ ent.Schema }

func (ConnectionPoolMember) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (ConnectionPoolMember) Fields() []ent.Field {
	return []ent.Field{
		uuidID(),
		field.UUID("pool_id", uuid.UUID{}),
		field.UUID("connection_id", uuid.UUID{}),
		field.Int("weight").Default(1).Positive(),
		field.Int("priority").Default(0),
		field.Bool("enabled").Default(true),
	}
}

func (ConnectionPoolMember) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("pool_id", "connection_id").Unique(),
		index.Fields("connection_id"),
	}
}
