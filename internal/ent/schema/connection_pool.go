package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
)

// ConnectionPool 4. Equivalent resource pool.
type ConnectionPool struct{ ent.Schema }

func (ConnectionPool) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (ConnectionPool) Fields() []ent.Field {
	return []ent.Field{
		uuidID(),
		field.String("slug").Unique().NotEmpty(),
		field.String("provider_id").NotEmpty(),
		field.String("display_name").Optional(),
		field.Enum("strategy").Values("round_robin", "failover").Default("round_robin"),
		field.Bool("enabled").Default(true),
	}
}
