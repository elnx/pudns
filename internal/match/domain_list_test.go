package match

import "testing"

func TestDomainListIn(t *testing.T) {
	d := &domainList{m: map[string]struct{}{
		"baidu.com.":     {},
		"example.co.uk.": {},
	}}

	cases := []struct {
		domain string
		want   bool
	}{
		{"www.baidu.com.", true},
		{"baidu.com.", true},
		{"notbaidu.com.", false},
		{"x.example.co.uk.", true},
		{"example.co.uk.", true},
		{"co.uk.", false},
		{"com.", false},
		{".", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := d.in(tc.domain); got != tc.want {
			t.Errorf("in(%q) = %v, want %v", tc.domain, got, tc.want)
		}
	}
}
