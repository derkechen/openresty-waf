package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadEmbeddedLibrary(t *testing.T) {
	lib, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(lib) < 20 {
		t.Fatalf("expected >=20 embedded rules, got %d", len(lib))
	}
	seen := map[string]bool{}
	for _, r := range lib {
		if r.Name == "" || strings.TrimSpace(r.Content) == "" {
			t.Fatalf("bad rule in library: %+v", r)
		}
		if seen[r.Name] {
			t.Fatalf("duplicate rule name: %q", r.Name)
		}
		seen[r.Name] = true
		switch r.Level {
		case "low", "medium", "high":
		default:
			t.Fatalf("rule %q has non-normalized level %q", r.Name, r.Level)
		}
	}
}

func TestLoadSkipsInvalidAndAppliesDefaults(t *testing.T) {
	dir := t.TempDir()
	// 合法:仅 name+content,其它字段应补默认值。
	good := `{"name":"[test] minimal","content":"return false"}`
	// 非法:缺 content。
	bad := `{"name":"[test] broken"}`
	// 非法:坏 JSON。
	broken := `{"name": `
	if err := os.WriteFile(filepath.Join(dir, "good.json"), []byte(good), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.json"), []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "broken.json"), []byte(broken), 0o644); err != nil {
		t.Fatal(err)
	}

	lib, err := Load(dir)
	if err == nil {
		t.Fatal("expected error listing skipped files")
	}
	var found *Rule
	for i := range lib {
		if lib[i].Name == "[test] minimal" {
			found = &lib[i]
		}
	}
	if found == nil {
		t.Fatalf("valid external rule missing from load: %d rules", len(lib))
	}
	if found.Phase != "request" || found.Level != "medium" || found.Category != "general" {
		t.Fatalf("defaults not applied: %+v", *found)
	}
}

func TestLoadExternalOverridesEmbedded(t *testing.T) {
	embedded, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if len(embedded) == 0 {
		t.Fatal("no embedded rules")
	}
	target := embedded[0].Name

	dir := t.TempDir()
	override := `{"name":` + quoteJSON(target) + `,"level":"high","category":"custom","content":"-- overridden\nreturn false\n"}`
	if err := os.WriteFile(filepath.Join(dir, "override.json"), []byte(override), 0o644); err != nil {
		t.Fatal(err)
	}

	merged, err := Load(dir)
	if err != nil {
		t.Fatalf("Load with override: %v", err)
	}
	if len(merged) != len(embedded) {
		t.Fatalf("override should replace not append: embedded=%d merged=%d", len(embedded), len(merged))
	}
	for _, r := range merged {
		if r.Name == target {
			if !strings.Contains(r.Content, "overridden") {
				t.Fatalf("embedded rule not overridden by external: %+v", r)
			}
			if r.Category != "custom" {
				t.Fatalf("override category lost: %+v", r)
			}
			return
		}
	}
	t.Fatalf("target rule %q missing after merge", target)
}

func quoteJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
