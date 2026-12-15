package specs

import (
	"context"
	"regexp"

	"appcenter/internal/store"
)

func regexpMustCompile(s string) *regexp.Regexp { return regexp.MustCompile(s) }

func iamRepo() *store.IAMRepo { return store.NewIAMRepo(env.Store.Ent, env.Cipher) }

// IAM_EnsureGroup helper via method on Env
func init() {}

var _ = context.Background
