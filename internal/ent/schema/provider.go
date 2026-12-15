package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
)

// Provider 1. Provider protocol template (base_url is Origin only).
type Provider struct{ ent.Schema }

func (Provider) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (Provider) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").MaxLen(64).NotEmpty().Immutable(), // github / openai
		field.String("name").NotEmpty(),
		// base_url must be Origin only (e.g. https://api.openai.com, no path).
		field.String("base_url").NotEmpty(),
		field.String("strip_path_prefix").Optional(),
		field.Enum("auth_type").Values("oauth2", "bearer", "api_key_header", "basic"),
		jsonbMap("auth_config"),
		strSlice("allowed_hosts"),
		field.Bool("stream_request").Default(false),
		field.Int("rate_limit_qps").Default(0).NonNegative().Comment("Third-party account-level total QPS; 0 means unlimited"),
	}
}
