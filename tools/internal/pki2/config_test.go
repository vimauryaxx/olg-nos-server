package pki2

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadPKI2Config(t *testing.T) {
	t.Run("missing file fails closed", func(t *testing.T) {
		if _, err := LoadPKI2Config(filepath.Join(t.TempDir(), "missing.json")); err == nil {
			t.Fatal("expected error for missing runtime config")
		}
	})

	t.Run("valid config with est_url and environment", func(t *testing.T) {
		p := writeTempFile(t, "config.json", []byte(`{"est_url":"https://est.example.com:443/.well-known/est","environment":"production"}`))
		cfg, err := LoadPKI2Config(p)
		if err != nil {
			t.Fatalf("LoadPKI2Config valid: %v", err)
		}
		if cfg.Environment != EnvProduction || cfg.ESTURL != "https://est.example.com:443/.well-known/est" {
			t.Fatalf("unexpected config: %+v", cfg)
		}
	})

	t.Run("valid config with est_url only", func(t *testing.T) {
		p := writeTempFile(t, "config.json", []byte(`{"est_url":"https://est.example.com/.well-known/est"}`))
		cfg, err := LoadPKI2Config(p)
		if err != nil {
			t.Fatalf("LoadPKI2Config valid est_url only: %v", err)
		}
		if cfg.ESTURL != "https://est.example.com/.well-known/est" || cfg.Environment != "" {
			t.Fatalf("unexpected config: %+v", cfg)
		}
	})

	t.Run("valid config with est_url and cds_url", func(t *testing.T) {
		p := writeTempFile(t, "config.json", []byte(`{"est_url":"https://est.example.com/.well-known/est","cds_url":"https://discovery.example.com/v1/devices/","environment":"production"}`))
		cfg, err := LoadPKI2Config(p)
		if err != nil {
			t.Fatalf("LoadPKI2Config valid with cds_url: %v", err)
		}
		if cfg.CDSURL != "https://discovery.example.com/v1/devices" {
			t.Fatalf("expected normalized cds_url, got %q", cfg.CDSURL)
		}
	})

	invalidCases := []struct {
		name string
		body string
	}{
		{name: "empty file", body: "   "},
		{name: "malformed json", body: "{bad"},
		{name: "missing est_url", body: `{"environment":"production"}`},
		{name: "empty est_url", body: `{"est_url":"  "}`},
		{name: "empty cds_url", body: `{"est_url":"https://est.example.com/.well-known/est","cds_url":"  "}`},
		{name: "non-https cds_url", body: `{"est_url":"https://est.example.com/.well-known/est","cds_url":"http://discovery.example.com/v1/devices"}`},
		{name: "cds_url with credentials", body: `{"est_url":"https://est.example.com/.well-known/est","cds_url":"https://user:pass@discovery.example.com/v1/devices"}`},
		{name: "cds_url with query", body: `{"est_url":"https://est.example.com/.well-known/est","cds_url":"https://discovery.example.com/v1/devices?foo=bar"}`},
		{name: "non-https est_url", body: `{"est_url":"http://est.example.com/.well-known/est"}`},
		{name: "origin-only est_url", body: `{"est_url":"https://est.example.com"}`},
		{name: "non-est path est_url", body: `{"est_url":"https://est.example.com/random/path"}`},
		{name: "enabled field rejected", body: `{"enabled":false,"est_url":"https://est.example.com/.well-known/est"}`},
		{name: "empty environment", body: `{"est_url":"https://est.example.com","environment":" "}`},
		{name: "null environment", body: `{"est_url":"https://est.example.com","environment":null}`},
		{name: "invalid environment", body: `{"est_url":"https://est.example.com","environment":"bogus"}`},
		{name: "duplicate key", body: `{"est_url":"https://a.example.com","est_url":"https://b.example.com"}`},
		{name: "case-conflicting duplicate key", body: `{"est_url":"https://a.example.com","Est_Url":"https://b.example.com"}`},
		{name: "unknown field", body: `{"est_url":"https://est.example.com","extra":1}`},
		{name: "trailing json", body: `{"est_url":"https://est.example.com"}{}`},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeTempFile(t, "config.json", []byte(tc.body))
			if _, err := LoadPKI2Config(p); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	t.Run("symlink rejected", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "real.json")
		link := filepath.Join(dir, "config.json")
		_ = os.WriteFile(target, []byte(`{"est_url":"https://est.example.com"}`), 0o444)
		_ = os.Symlink(target, link)
		if _, err := LoadPKI2Config(link); err == nil {
			t.Fatal("expected symlink config to be rejected")
		}
	})
}
