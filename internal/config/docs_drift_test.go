package config

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func collectTOMLPaths(t reflect.Type, prefix string, tables, keys *[]string) {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return
	}

	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		if !field.IsExported() {
			continue
		}
		tag := field.Tag.Get("toml")
		if tag == "" || tag == "-" {
			continue
		}
		name := strings.Split(tag, ",")[0]
		if name == "" {
			continue
		}

		ft := field.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if ft.Kind() == reflect.Struct {
			tableName := name
			if prefix != "" {
				tableName = prefix + "." + name
			}
			*tables = append(*tables, tableName)
			collectTOMLPaths(ft, tableName, tables, keys)
		} else {
			*keys = append(*keys, name)
		}
	}
}

func TestConfigDocsMatchConfigStruct(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to resolve test file path via runtime.Caller")
	}
	docPath := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "docs", "config.md"))
	data, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatalf("failed to read docs/config.md: %v", err)
	}
	doc := string(data)

	var tables []string
	var keys []string
	collectTOMLPaths(reflect.TypeOf(Config{}), "", &tables, &keys)

	if len(tables) == 0 || len(keys) == 0 {
		t.Fatalf("expected non-empty TOML schema from Config struct, got %d tables and %d keys", len(tables), len(keys))
	}

	for _, table := range tables {
		header := "[" + table + "]"
		if !strings.Contains(doc, header) {
			t.Errorf("docs/config.md is missing TOML table header %q", header)
		}
	}

	seen := make(map[string]bool)
	for _, key := range keys {
		if seen[key] {
			continue
		}
		seen[key] = true
		keyPattern := regexp.MustCompile(`(?m)^(?:#\s*)?` + regexp.QuoteMeta(key) + `\s*=`)
		if !keyPattern.MatchString(doc) {
			t.Errorf("docs/config.md is missing TOML field %q", key)
		}
	}
}
