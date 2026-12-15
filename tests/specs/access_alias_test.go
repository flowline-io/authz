package specs

import "appcenter/internal/ent/accessrule"

func accessPolicy(p string) accessrule.Policy { return accessrule.Policy(p) }
