package server

import "testing"

func FuzzValidDomain(f *testing.F) {
	f.Add("example.com")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		_ = validDomain(s)
	})
}
