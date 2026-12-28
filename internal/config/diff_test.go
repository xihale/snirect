package config

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestDiffNonRuleFields_BasicAndRedaction(t *testing.T) {
	base := PreparsedDefaultConfig.Clone()

	t.Run("nil inputs return empty", func(t *testing.T) {
		if got := DiffNonRuleFields(nil, &base); len(got) != 0 {
			t.Fatalf("DiffNonRuleFields(nil, base) = %v, want empty", got)
		}
		if got := DiffNonRuleFields(&base, nil); len(got) != 0 {
			t.Fatalf("DiffNonRuleFields(base, nil) = %v, want empty", got)
		}
	})

	t.Run("identical configs and rules-only edits return empty", func(t *testing.T) {
		next := base.Clone()
		next.CheckHostnameAllow = []string{} // empty slice vs nil
		next.Log.Level = "info"              // case-insensitive match with "INFO"
		next.Server.ProxyMode = ""           // defaults to ProxyModePAC
		next.Rules.CustomFile = "custom.toml"
		next.Rules.CacheFile = "cache.json"
		next.Rules.Exclude = []string{"example.com"}
		next.Rules.AutoUpdate = true
		next.Rules.UpstreamURLs = []string{"https://example.com/rules.json"}

		if got := DiffNonRuleFields(&base, &next); len(got) != 0 {
			t.Fatalf("expected no non-rule diff, got %v", got)
		}
	})

	t.Run("detects non-rule fields without leaking values", func(t *testing.T) {
		next := base.Clone()
		next.Server.Port = 8888
		next.DNS.Nameserver = []string{"tls://1.1.1.1"}
		next.Log.Level = "DEBUG"
		secretToken := strings.Repeat("z", 12)
		next.Server.Upstream.URL = "http://127.0.0.1:8080"
		next.Server.Upstream.Username = "u-" + secretToken
		next.Server.Upstream.Password = "p-" + secretToken

		got := DiffNonRuleFields(&base, &next)
		want := []string{
			"DNS.nameserver",
			"log.loglevel",
			"server.port",
			"server.upstream.url",
			"server.upstream.username",
			"server.upstream.password",
		}
		if !slices.Equal(got, want) {
			t.Fatalf("DiffNonRuleFields() = %v, want %v", got, want)
		}
		joined := strings.Join(got, ",")
		if strings.Contains(joined, secretToken) || strings.Contains(joined, "8080") {
			t.Fatalf("DiffNonRuleFields() leaked config values: %q", joined)
		}
	})
}

func TestDiffNonRuleFields_CoversAllNonRuleConfigFields(t *testing.T) {
	base := PreparsedDefaultConfig.Clone()

	var walk func(v reflect.Value, prefix string)
	walk = func(v reflect.Value, prefix string) {
		rt := v.Type()
		for i := 0; i < rt.NumField(); i++ {
			sf := rt.Field(i)
			if !sf.IsExported() {
				continue
			}
			tag := sf.Tag.Get("toml")
			if tag == "" || tag == "-" {
				continue
			}
			name := strings.Split(tag, ",")[0]
			if name == "" {
				continue
			}
			fullPath := name
			if prefix != "" {
				fullPath = prefix + "." + name
			}
			if fullPath == "rules" || strings.HasPrefix(fullPath, "rules.") {
				continue
			}

			fv := v.Field(i)
			if fv.Kind() == reflect.Struct {
				walk(fv, fullPath)
				continue
			}

			// Mutate a fresh clone on just this field and verify DiffNonRuleFields reports fullPath.
			mut := base.Clone()
			target := reflect.ValueOf(&mut).Elem()
			// Navigate to the same field in mut.
			parts := strings.Split(fullPath, ".")
			cur := target
			for _, part := range parts {
				ct := cur.Type()
				found := false
				for j := 0; j < ct.NumField(); j++ {
					if strings.Split(ct.Field(j).Tag.Get("toml"), ",")[0] == part {
						cur = cur.Field(j)
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("failed to locate field %q in Config", fullPath)
				}
			}

			switch cur.Kind() {
			case reflect.Bool:
				cur.SetBool(!cur.Bool())
			case reflect.Int:
				cur.SetInt(cur.Int() + 1)
			case reflect.String:
				cur.SetString(cur.String() + "_modified")
			case reflect.Slice:
				cur.Set(reflect.ValueOf([]string{"modified.example"}))
			default:
				t.Fatalf("unhandled kind %s for field %q", cur.Kind(), fullPath)
			}

			got := DiffNonRuleFields(&base, &mut)
			if !slices.Contains(got, fullPath) {
				t.Errorf("mutating %q was not detected by DiffNonRuleFields; got %v", fullPath, got)
			}
		}
	}

	walk(reflect.ValueOf(base), "")
}
