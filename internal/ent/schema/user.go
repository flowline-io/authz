package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
)

// User 11. Unified user master table (Argon2id + encrypted TOTP + user_scope isolation).
type User struct{ ent.Schema }

func (User) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (User) Fields() []ent.Field {
	return []ent.Field{
		uuidID(),
		field.String("username").Unique().NotEmpty(),
		field.String("email").Unique().NotEmpty(),
		field.String("display_name").Optional(),
		field.Enum("user_scope").Values("staff", "external").Default("external"),
		field.String("password_hash").Sensitive().Optional(),
		field.Enum("status").Values("active", "locked", "disabled").Default("active"),
		field.Bytes("totp_secret_encrypted").Optional().Sensitive(),
		field.Bytes("dek_encrypted").Optional().Sensitive(),
		field.Int("key_version").Default(1),
		field.Bool("mfa_enabled").Default(false),
		strSlice("recovery_codes_hash"),
		field.Enum("preferred_2fa").Values("webauthn", "totp").Default("totp"),
		field.Bool("must_change_password").Default(false),
		field.Int64("version").Default(1),
	}
}

func (User) Edges() []ent.Edge {
	return []ent.Edge{
		edge.To("groups", Group.Type),
		edge.To("webauthn_credentials", WebauthnCredential.Type),
	}
}
