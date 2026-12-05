package backend

import "testing"

func TestValidateDomainRejectsWindowsPathsAndColons(t *testing.T) {
	for _, bad := range []string{
		`c:\programdata\agunlocker\ag_dns.exe`,
		`foo\bar.exe`,
		"example.com:443",
		"https://example.com",
		"40.89.161.236",
		"*.com",
	} {
		if err := validateDomain(normalizeDomain(bad)); err == nil {
			t.Errorf("validateDomain(%q) = nil, want error", bad)
		}
	}
	for _, good := range []string{
		"vrdesktop.net",
		"*.vrdesktop.net",
		"localhost",
	} {
		if err := validateDomain(normalizeDomain(good)); err != nil {
			t.Errorf("validateDomain(%q) = %v, want nil", good, err)
		}
	}
}
