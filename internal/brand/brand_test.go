package brand

import "testing"

func validProfile() Profile {
	return Profile{ID: "acme-corp", Name: "Acme Corp", OfficialDomains: []string{"acme.example"}, LastVerified: "2026-01-02"}
}

func TestValidateAcceptsValidProfile(t *testing.T) {
	if err := Validate([]Profile{validProfile()}); err != nil {
		t.Fatalf("valid profile rejected: %v", err)
	}
}

func TestValidateRejectsBadInput(t *testing.T) {
	noDomains := validProfile()
	noDomains.OfficialDomains = []string{"not a domain"}
	cases := []struct {
		name string
		list []Profile
	}{
		{"bad id", []Profile{{ID: "Bad ID", Name: "X"}}},
		{"short id", []Profile{{ID: "a", Name: "X"}}},
		{"empty name", []Profile{{ID: "acme", Name: " "}}},
		{"bad date", []Profile{{ID: "acme", Name: "Acme", LastVerified: "02-01-2026"}}},
		{"ip as domain", []Profile{{ID: "acme", Name: "Acme", OfficialDomains: []string{"127.0.0.1"}}}},
		{"invalid domain", []Profile{noDomains}},
		{"duplicate id", []Profile{validProfile(), validProfile()}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := Validate(tc.list); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestIsEnabledDefaultsTrue(t *testing.T) {
	if !validProfile().IsEnabled() {
		t.Fatal("omitted enabled must default to true")
	}
	f := false
	p := validProfile()
	p.Enabled = &f
	if p.IsEnabled() {
		t.Fatal("explicit false must be honoured")
	}
}
