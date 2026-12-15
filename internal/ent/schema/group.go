package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
)

// Group 12. User-group and RBAC role mapping table (many-to-many with users).
type Group struct{ ent.Schema }

func (Group) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (Group) Fields() []ent.Field {
	return []ent.Field{
		uuidID(),
		field.String("slug").Unique().NotEmpty(),
		field.String("display_name").Optional(),
		field.String("project_id").Optional().Nillable(),
	}
}

func (Group) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("users", User.Type).Ref("groups"),
	}
}
