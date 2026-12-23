package core

import "testing"

func TestHasIPLiteralBootstrap(t *testing.T) {
	cases := []struct {
		name    string
		servers []string
		want    bool
	}{
		{
			name:    "nil list",
			servers: nil,
			want:    false,
		},
		{
			name:    "empty list",
			servers: []string{},
			want:    false,
		},
		{
			name:    "blank entries only",
			servers: []string{"", "   ", "\t\n"},
			want:    false,
		},
		{
			name:    "tcp hostname",
			servers: []string{"tcp://dns.google", "tcp://dns.google:53", "TCP://dns.google"},
			want:    false,
		},
		{
			name:    "udp hostname",
			servers: []string{"udp://dns.google", "udp://dns.google:53"},
			want:    false,
		},
		{
			name:    "tls hostname",
			servers: []string{"tls://dns.google", "tls://dns.google:853"},
			want:    false,
		},
		{
			name:    "https hostname",
			servers: []string{"https://dns.google/dns-query", "http://dns.google/dns-query"},
			want:    false,
		},
		{
			name:    "bare hostname",
			servers: []string{"dns.google", "dns.google:53"},
			want:    false,
		},
		{
			name:    "bare IPv4 literal",
			servers: []string{"1.1.1.1"},
			want:    true,
		},
		{
			name:    "IPv4 literal with port",
			servers: []string{"1.1.1.1:53"},
			want:    true,
		},
		{
			name:    "tcp IP literal",
			servers: []string{"tcp://8.8.8.8:53"},
			want:    true,
		},
		{
			name:    "udp IP literal",
			servers: []string{"udp://8.8.8.8:53"},
			want:    true,
		},
		{
			name:    "tls IP literal",
			servers: []string{"tls://223.5.5.5"},
			want:    true,
		},
		{
			name:    "https IPv4 literal",
			servers: []string{"https://1.1.1.1/dns-query"},
			want:    true,
		},
		{
			name:    "https bracketed IPv6 literal without port",
			servers: []string{"https://[::1]/dns-query"},
			want:    true,
		},
		{
			name:    "mixed hostnames blanks and IP literal",
			servers: []string{"", "   ", "tcp://dns.google", "udp://dns.google:53", "tls://223.5.5.5"},
			want:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := hasIPLiteralBootstrap(tc.servers)
			if got != tc.want {
				t.Errorf("hasIPLiteralBootstrap(%v) = %v, want %v", tc.servers, got, tc.want)
			}
		})
	}
}
