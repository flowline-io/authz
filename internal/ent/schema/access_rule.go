package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// AccessRule 14. Authelia-style policy rules table (priority First-Match-Wins).
type AccessRule struct{ ent.Schema }

func (AccessRule) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (AccessRule) Fields() []ent.Field {
	return []ent.Field{
		uuidID(),
		field.Int("priority").Default(100),
		field.Bool("enabled").Default(true),
		field.String("description").Optional(),
		strSlice("domains"),
		strSlice("resources"),
		strSlice("methods"),
		strSlice("networks"),
		strSlice("subjects"),
		field.Bool("allow_header_authorization").Default(false),
		field.Enum("policy").Values("bypass", "one_factor", "two_factor", "deny"),
	}
}

func (AccessRule) Indexes() []ent.Index {
	return []ent.Index{index.Fields("priority")}
}
