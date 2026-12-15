package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// SigningKey 16. OIDC JWT signing-key rotation table.
type SigningKey struct{ ent.Schema }

func (SigningKey) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (SigningKey) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").StorageKey("kid").MaxLen(64).NotEmpty().Immutable(),
		field.Enum("algorithm").Values("EdDSA", "RS256").Default("EdDSA"),
		field.String("public_key_pem").NotEmpty(),
		field.Bytes("private_key_encrypted").Sensitive(),
		field.Bytes("dek_encrypted").Sensitive(),
		field.Int("key_version").Default(1),
		field.Enum("status").Values("active", "verify_only", "retired").Default("active"),
		field.Time("expires_at").Optional().Nillable(),
	}
}

func (SigningKey) Indexes() []ent.Index {
	return []ent.Index{index.Fields("status")}
}
