package ssmsession

import "testing"

func TestNewerThan(t *testing.T) {
	for version, want := range map[string]bool{
		"3.0.196.0":  false,
		"3.0.196.1":  true,
		"3.1.0.0":    true,
		"3.0.1000.0": true,
		"2.9.999.9":  false,
		"":           false,
		"3.1":        false,
		"4.x.0.0":    false,
		"4.-1.0.0":   false,
	} {
		if got := newerThan(version, versionMux); got != want {
			t.Errorf("newerThan(%q) = %v", version, got)
		}
	}
}
