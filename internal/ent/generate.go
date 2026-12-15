package ent

// Note: golang.org/x/tools v0.30 pulled by ent v0.14.6 cannot read Go 1.27 export data
// (error: internal error: package "context" without types was imported),
// Use an ent CLI built with a newer x/tools: ent generate --feature sql/upsert ./internal/ent/schema
//go:generate ent generate --feature sql/upsert ./schema
