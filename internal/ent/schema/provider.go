package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
)

// Provider 1. 服务商协议模板（base_url 仅 Origin）。
type Provider struct{ ent.Schema }

func (Provider) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (Provider) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").MaxLen(64).NotEmpty().Immutable(), // github / openai
		field.String("name").NotEmpty(),
		// base_url 严格约定仅填 Origin（如 https://api.openai.com，不带 Path）。
		field.String("base_url").NotEmpty(),
		field.String("strip_path_prefix").Optional(),
		field.Enum("auth_type").Values("oauth2", "bearer", "api_key_header", "basic"),
		jsonbMap("auth_config"),
		strSlice("allowed_hosts"),
		field.Bool("stream_request").Default(false),
		field.Int("rate_limit_qps").Default(0).NonNegative().Comment("第三方账号级总 QPS，0 表示不限制"),
	}
}
