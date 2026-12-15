package ent

// 注意：ent v0.14.6 依赖的 golang.org/x/tools v0.30 无法读取 Go 1.27 的导出数据
// （报错 internal error: package "context" without types was imported），
// 请使用以新版 x/tools 构建的 ent CLI：ent generate --feature sql/upsert ./internal/ent/schema
//go:generate ent generate --feature sql/upsert ./schema
