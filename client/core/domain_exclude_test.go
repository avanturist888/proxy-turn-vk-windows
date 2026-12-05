package core

import (
	"reflect"
	"testing"
)

func TestValidateExcludeDomain(t *testing.T) {
	valid := []string{
		"example.com",
		"*.example.com",
		"vrdesktop.net",
		"*.vrdesktop.net",
		"sub.domain.co.uk",
		"localhost",
		"a-b.example-1.org",
		"xn--80ajghjj9b.xn--p1ai",
	}
	for _, d := range valid {
		if err := ValidateExcludeDomain(d); err != nil {
			t.Errorf("ValidateExcludeDomain(%q) = %v, want nil", d, err)
		}
	}

	invalid := []string{
		"",
		`c:\programdata\agunlocker\ag_dns.exe`,
		`foo\bar.com`,
		"example.com/path",
		"https://example.com",
		"example.com:443",
		"c:example.com",
		"[::1]",
		"40.89.161.236",
		"127.0.0.1",
		"*.com",
		"*.",
		"*.*.example.com",
		"foo.*.example.com",
		"exa mple.com",
		"example.com\n",
		".example.com",
		"example.com.",
		"a..example.com",
		"-bad.example.com",
		"bad-.example.com",
		"example.com?q=1",
		"user@example.com",
		"notadomain",
	}
	for _, d := range invalid {
		if err := ValidateExcludeDomain(d); err == nil {
			t.Errorf("ValidateExcludeDomain(%q) = nil, want error", d)
		}
	}
}

func TestNewDomainExcluderSkipsInvalidPatterns(t *testing.T) {
	de := newDomainExcluder(
		[]string{
			"vrdesktop.net",
			`C:\ProgramData\AgUnlocker\ag_dns.exe`,
			"*.vrdesktop.net",
			"40.89.161.236",
			"bad:8080",
		},
		"192.168.1.1", "Wi-Fi", []string{"8.8.8.8"}, "",
	)
	want := []string{"vrdesktop.net", "*.vrdesktop.net"}
	if !reflect.DeepEqual(de.patterns, want) {
		t.Fatalf("patterns = %v, want %v", de.patterns, want)
	}
}
