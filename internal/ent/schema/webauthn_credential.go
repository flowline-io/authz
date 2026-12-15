package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// WebauthnCredential 13. FIDO2 / Passkeys credential.
type WebauthnCredential struct{ ent.Schema }

func (WebauthnCredential) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (WebauthnCredential) Fields() []ent.Field {
	return []ent.Field{
		uuidID(),
		field.UUID("user_id", uuid.UUID{}),
		field.String("label").Optional(),
		field.Bytes("credential_id").Unique(),
		field.Bytes("public_key").Sensitive(),
		field.String("attestation_type").Optional(),
		field.UUID("aaguid", uuid.UUID{}).Optional(),
		field.Uint32("sign_count").Default(0),
		strSlice("transports"),
		field.Bool("backup_eligible").Default(false),
		field.Bool("backup_state").Default(false),
		field.Bool("clone_warning").Default(false),
		field.Time("last_used_at").Optional().Nillable(),
	}
}

func (WebauthnCredential) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("user", User.Type).Ref("webauthn_credentials").Field("user_id").Unique().Required(),
	}
}

func (WebauthnCredential) Indexes() []ent.Index {
	return []ent.Index{index.Fields("user_id")}
}
