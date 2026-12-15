package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
)

// Project 6. Business project (Project A/B and webhook internal signing secret).
type Project struct{ ent.Schema }

func (Project) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (Project) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").MaxLen(64).NotEmpty().Immutable(), // project_a / project_b
		field.String("name").NotEmpty(),
		field.String("api_token_hash").Sensitive().Optional(),
		field.Bytes("webhook_signing_secret_encrypted").Optional().Sensitive(),
		field.Bytes("dek_encrypted").Optional().Sensitive(),
		field.Int("key_version").Default(1),
		field.Bool("enabled").Default(true),
	}
}
