package rules

import (
	"fmt"
	"testing"
)

func BenchmarkRulesReload_Builtin(b *testing.B) {
	active, err := Compose(nil, nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	next, err := Compose(nil, nil, nil)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		active.Reload(next)
	}
}

func BenchmarkRulesReload_Scaled2000(b *testing.B) {
	custom := &Overlay{
		AlterHostname: make(map[string]string, 2000),
		Hosts:         make(map[string]string, 2000),
		CertVerify:    make(map[string]interface{}, 2000),
		IgnoreExpiry:  make(map[string]bool, 2000),
		Exclude:       make([]string, 0, 200),
	}
	for i := 0; i < 2000; i++ {
		pat := fmt.Sprintf("*.svc-%04d.example.test", i)
		custom.AlterHostname[pat] = fmt.Sprintf("sni-%04d.example.test", i)
		custom.Hosts[pat] = "198.51.100.10"
		custom.CertVerify[pat] = false
		custom.IgnoreExpiry[pat] = true
		if i < 200 {
			custom.Exclude = append(custom.Exclude, fmt.Sprintf("*.skip-%04d.example.test", i))
		}
	}

	active, err := Compose(nil, custom, nil)
	if err != nil {
		b.Fatal(err)
	}
	next, err := Compose(nil, custom, nil)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		active.Reload(next)
	}
}

func BenchmarkRules_PassthroughMiss(b *testing.B) {
	r, err := LoadRules()
	if err != nil {
		b.Fatal(err)
	}
	hosts := []string{
		"example.com",
		"api.unknown-service.example.org",
		"CDN.UNMATCHED.EXAMPLE.NET.",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h := hosts[i%len(hosts)]
		_, _ = r.GetAlterHostname(h)
		_, _ = r.GetCertVerify(h)
		_, _ = r.GetHost(h)
	}
}

func BenchmarkRules_WildcardHit(b *testing.B) {
	r, err := LoadRules()
	if err != nil {
		b.Fatal(err)
	}

	b.Run("wildcard_clean", func(b *testing.B) {
		hosts := []string{
			"www.youtube.com",
			"gist.github.com",
			"www.twitch.tv",
			"r1---sn-4g5e6nez.googlevideo.com",
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			h := hosts[i%len(hosts)]
			_, _ = r.GetAlterHostname(h)
			_, _ = r.GetCertVerify(h)
			_, _ = r.GetHost(h)
			_ = r.GetIgnoreExpiry(h)
		}
	})

	b.Run("wildcard_fqdn_trailing_dot", func(b *testing.B) {
		hosts := []string{
			"www.youtube.com.",
			"gist.github.com.",
			"WWW.TWITCH.TV.",
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			h := hosts[i%len(hosts)]
			_, _ = r.GetAlterHostname(h)
			_, _ = r.GetCertVerify(h)
			_, _ = r.GetHost(h)
			_ = r.GetIgnoreExpiry(h)
		}
	})

	b.Run("exact_hit", func(b *testing.B) {
		hosts := []string{
			"upload.github.com",
			"i.ytimg.com",
			"store.steampowered.com",
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			h := hosts[i%len(hosts)]
			_, _ = r.GetAlterHostname(h)
			_, _ = r.GetCertVerify(h)
			_, _ = r.GetHost(h)
			_ = r.GetIgnoreExpiry(h)
		}
	})
}
