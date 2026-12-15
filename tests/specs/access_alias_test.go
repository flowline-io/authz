package specs

import "authz/internal/ent/accessrule"

func accessPolicy(p string) accessrule.Policy { return accessrule.Policy(p) }
