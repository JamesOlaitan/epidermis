package main

import "testing"

func TestListenAddressRequiresLoopbackIP(t *testing.T) {
	for _, test := range []struct {
		address string
		valid   bool
	}{{"127.0.0.1:8080", true}, {"[::1]:8080", true}, {"0.0.0.0:8080", false}, {"localhost:8080", false}, {"invalid", false}} {
		if got := validateListenAddress(test.address) == nil; got != test.valid {
			t.Fatalf("%s valid=%v", test.address, got)
		}
	}
}
