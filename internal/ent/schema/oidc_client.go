package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
)

// OIDCClient 15. OIDC 1.0 client table.
type OIDCClient struct{ ent.Schema }

func (OIDCClient) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (OIDCClient) Fields() []ent.Field {
	return []ent.Field{
		uuidID(),
		field.String("project_id").Optional(),
		field.String("client_id").Unique().NotEmpty(),
		field.String("name").Optional(),
		field.Bytes("client_secret_encrypted").Optional().Sensitive(),
		field.Bytes("dek_encrypted").Optional().Sensitive(),
		field.Int("key_version").Default(1),
		field.Enum("client_type").Values("confidential", "public").Default("confidential"),
		strSlice("redirect_uris"),
		strSlice("post_logout_redirect_uris"),
		strSlice("scopes"),
		field.Bool("require_pkce").Default(true),
		field.Enum("authorization_policy").Values("one_factor", "two_factor").Default("one_factor"),
		field.Enum("consent_mode").Values("implicit", "explicit").Default("implicit"),
		field.Bool("enabled").Default(true),
	}
}
