package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// Connection 3. Account/key instance (external_account_id index + version optimistic lock).
type Connection struct{ ent.Schema }

func (Connection) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (Connection) Fields() []ent.Field {
	return []ent.Field{
		uuidID(),
		field.String("slug").Unique().NotEmpty(),
		field.String("provider_id").NotEmpty(),
		field.UUID("app_id", uuid.UUID{}).Optional().Nillable(),
		field.String("external_account_id").Optional(),
		field.String("display_name").Optional(),
		jsonbMap("account_meta"),
		field.Bytes("encrypted_credentials").Optional().Sensitive(),
		field.Bytes("dek_encrypted").Optional().Sensitive(),
		field.Int("key_version").Default(1),
		field.Time("expires_at").Optional().Nillable(),
		field.Enum("status").Values("active", "expired", "refresh_failed", "disabled").Default("active"),
		field.String("last_error").Optional(),
		field.Int64("version").Default(1),
	}
}

func (Connection) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("app_id", "external_account_id"),
		index.Fields("status", "expires_at"),
		index.Fields("provider_id"),
	}
}
