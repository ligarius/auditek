package scope

import "testing"

func TestHostOf(t *testing.T) {
	cases := []struct{ in, want string }{
		{"http://example.com:8080/path", "example.com"},
		{"https://example.com", "example.com"},
		{"example.com:443", "example.com"},
		{"example.com", "example.com"},
		{"127.0.0.1:8080", "127.0.0.1"},
		{"127.0.0.1", "127.0.0.1"},
		{"192.168.1.0/24", "192.168.1.0"},
		{"http://127.0.0.1:8080/.env", "127.0.0.1"},
		{"sub.example.com", "sub.example.com"},
	}
	for _, tc := range cases {
		if got := HostOf(tc.in); got != tc.want {
			t.Errorf("HostOf(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}