package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// App 2. Third-party developer application instance (client_secret/webhook_secret envelope-encrypted).
type App struct{ ent.Schema }

func (App) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (App) Fields() []ent.Field {
	return []ent.Field{
		uuidID(),
		field.String("provider_id").NotEmpty(),
		field.String("slug").Unique().NotEmpty(),
		field.String("display_name").Optional(),
		field.String("client_id").Optional(),
		field.Bytes("encrypted_secrets").Optional().Sensitive(),
		field.Bytes("dek_encrypted").Optional().Sensitive(),
		field.Int("key_version").Default(1),
		strSlice("custom_scopes"),
		field.String("webhook_signature_header").Optional(),
	}
}

func (App) Indexes() []ent.Index {
	return []ent.Index{index.Fields("provider_id")}
}
