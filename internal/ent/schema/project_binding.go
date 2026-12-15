package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// ProjectBinding 7. Project outbound proxy authorization and QPS quota.
type ProjectBinding struct{ ent.Schema }

func (ProjectBinding) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (ProjectBinding) Fields() []ent.Field {
	return []ent.Field{
		uuidID(),
		field.String("project_id").NotEmpty(),
		field.Enum("target_type").Values("connection", "pool"),
		field.String("target_id").NotEmpty().Comment("slug of the connection/pool"),
		strSlice("allowed_methods"),
		field.Int("rate_limit_qps").Default(0).NonNegative(),
	}
}

func (ProjectBinding) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("project_id", "target_type", "target_id").Unique(),
	}
}
