package server

import "testing"

func TestProjectOfGroup(t *testing.T) {
	cases := []struct {
		slug    string
		pid     *string
		want    string
		isAdmin bool
		ok      bool
	}{
		{"super_admins", nil, "", false, false},
		{"project_a_admins", nil, "project_a", true, true},
		{"project_b_devs", nil, "project_b", false, true},
		{"custom", strp("project_c"), "project_c", true, true},
		{"custom_devs", strp("project_c"), "project_c", false, true},
		{"random", nil, "", false, false},
	}
	for _, c := range cases {
		got, admin, ok := projectOfGroup(c.slug, c.pid)
		if got != c.want || admin != c.isAdmin || ok != c.ok {
			t.Errorf("%s: got (%q,%v,%v)", c.slug, got, admin, ok)
		}
	}
}

func strp(s string) *string { return &s }

func TestParseMembers(t *testing.T) {
	ms := parseMembers("a:3, b, c:2:5, d:0")
	if len(ms) != 4 || ms[0].Weight != 3 || ms[1].Weight != 1 || ms[2].Priority != 5 || ms[3].Weight != 1 {
		t.Fatalf("unexpected: %+v", ms)
	}
}
