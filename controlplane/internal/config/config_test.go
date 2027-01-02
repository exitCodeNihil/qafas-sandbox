package config

import (
	"testing"
	"time"
)

func TestTLSCertAndKeyGoTogether(t *testing.T) {
	if _, err := Load([]string{"-tls-cert", "c.pem"}); err == nil {
		t.Fatal("a cert without a key must be refused")
	}
	if _, err := Load([]string{"-tls-key", "k.pem"}); err == nil {
		t.Fatal("a key without a cert must be refused")
	}
	cfg, err := Load([]string{"-tls-cert", "c.pem", "-tls-key", "k.pem"})
	if err != nil || cfg.TLSCert != "c.pem" || cfg.TLSKey != "k.pem" {
		t.Fatalf("both set: %v %+v", err, cfg)
	}
}

func TestJoinTTL(t *testing.T) {
	cfg, err := Load(nil)
	if err != nil || cfg.JoinTTL != time.Hour {
		t.Fatalf("default: %v %v", cfg, err)
	}
	t.Setenv("SBX_JOIN_TTL_SECS", "90")
	if cfg, err = Load(nil); err != nil || cfg.JoinTTL != 90*time.Second {
		t.Fatalf("env: %v %v", cfg, err)
	}
	t.Setenv("SBX_JOIN_TTL_SECS", "0")
	if _, err = Load(nil); err == nil {
		t.Fatal("0 must be refused")
	}
}

func TestPreviewSettings(t *testing.T) {
	cfg, err := Load(nil)
	if err != nil || cfg.PreviewListen != ":7801" || cfg.PreviewURL != "" {
		t.Fatalf("defaults: %v %+v", err, cfg)
	}
	for _, c := range [][2]string{{":7800", ":7800"}, {":7800", "127.0.0.1:7800"}, {"0.0.0.0:7800", "[::]:7800"}, {":80", ":http"}} {
		if _, err := Load([]string{"-listen", c[0], "-preview-listen", c[1]}); err == nil {
			t.Fatalf("%v: a shared port must be refused", c)
		}
	}
	t.Setenv("SBX_PREVIEW_LISTEN", ":7800")
	if _, err := Load(nil); err == nil {
		t.Fatal("env: a shared port must be refused")
	}
	t.Setenv("SBX_PREVIEW_LISTEN", ":9000")
	t.Setenv("SBX_PREVIEW_URL", "https://preview.example/")
	if cfg, err = Load(nil); err != nil || cfg.PreviewListen != ":9000" || cfg.PreviewURL != "https://preview.example" {
		t.Fatalf("env: %v %+v", err, cfg)
	}
	for _, bad := range []string{"", "7801"} {
		if _, err := Load([]string{"-preview-listen", bad}); err == nil {
			t.Fatalf("preview listen %q must be refused", bad)
		}
	}
	for _, bad := range []string{"preview.example", "ftp://x", "http://", "http://x?a=1", "http://x?", "http://x#", "http://x#f", "http://x/base", "http://x//", "https://u:p@x", "https://@x"} {
		if _, err := Load([]string{"-preview-url", bad}); err == nil {
			t.Fatalf("preview url %q must be refused", bad)
		}
	}
	for _, c := range [][2]string{
		{":7800", "http://localhost:7800"}, {":7800", "https://127.0.0.1:7800"}, {":7800", "http://[::1]:7800/"}, {"0.0.0.0:7800", "http://0.0.0.0:7800"},
		{"10.0.0.5:7800", "http://10.0.0.5:7800"}, {"cp.lan:80", "http://CP.lan"}, {"127.0.0.1:443", "https://localhost"},
	} {
		if _, err := Load([]string{"-listen", c[0], "-preview-url", c[1]}); err == nil {
			t.Fatalf("%v: the main listener's origin must be refused", c)
		}
	}
	for _, ok := range []string{"http://localhost:7801", "http://preview.example:7800", "https://preview.example"} {
		if _, err := Load([]string{"-listen", ":7800", "-preview-url", ok}); err != nil {
			t.Fatalf("%s: %v", ok, err)
		}
	}
	t.Setenv("SBX_PUBLIC_URL", "https://SBX.example/")
	if _, err := Load([]string{"-preview-url", "https://sbx.example:443"}); err == nil {
		t.Fatal("the public origin must be refused as the preview origin")
	}
	if _, err := Load([]string{"-preview-url", "HTTPS://sbx.example:7801/"}); err != nil {
		t.Fatalf("another port is another origin: %v", err)
	}
}
