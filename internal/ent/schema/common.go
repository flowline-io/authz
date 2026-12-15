package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/dialect"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/mixin"
	"github.com/google/uuid"
)

// TimeMixin provides created_at / updated_at for all tables.
type TimeMixin struct{ mixin.Schema }

// Fields of TimeMixin.
func (TimeMixin) Fields() []ent.Field {
	return []ent.Field{
		field.Time("created_at").Default(time.Now).Immutable(),
		field.Time("updated_at").Default(time.Now).UpdateDefault(time.Now),
	}
}

func uuidID() ent.Field {
	return field.UUID("id", uuid.UUID{}).Default(uuid.New).Immutable()
}

func jsonbMap(name string) ent.Field {
	return field.JSON(name, map[string]any{}).
		SchemaType(map[string]string{dialect.Postgres: "jsonb"}).
		Optional()
}

func strSlice(name string) ent.Field {
	return field.JSON(name, []string{}).
		SchemaType(map[string]string{dialect.Postgres: "jsonb"}).
		Optional()
}
