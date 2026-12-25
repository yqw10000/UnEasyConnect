package client

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const atrustSPAConfig = `vpn:
  protocol: atrust
  server: https://vpn.example.com:10443
  username: test-user
  password: test-pass
  atrust:
    spa_secret: frBtest1234Xh1
network:
  mode: tun
`

func TestATrustSPASecretConfig(t *testing.T) {
	c, err := parseCommandConfig([]byte(atrustSPAConfig), "vpn.yaml", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if c.ATrustSPASecret != "frBtest1234Xh1" {
		t.Fatalf("ATrustSPASecret = %q", c.ATrustSPASecret)
	}

	bad := strings.Replace(atrustSPAConfig, "frBtest1234Xh1", "bad secret", 1)
	if _, err := parseCommandConfig([]byte(bad), "vpn.yaml", "", "", false); err == nil || !strings.Contains(err.Error(), "vpn.atrust.spa_secret") {
		t.Fatalf("unexpected validation error: %v", err)
	}

	secretPath := filepath.Join(t.TempDir(), "spa.txt")
	if err := os.WriteFile(secretPath, []byte("frBtest1234Xh1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	sourceConfig := strings.Replace(atrustSPAConfig, "spa_secret: frBtest1234Xh1", "spa_secret: {file: '"+filepath.ToSlash(secretPath)+"'}", 1)
	path := writeConfig(t, sourceConfig)
	approve := func(context.Context, string, string) bool { return true }
	c, err = loadRuntime(context.Background(), path, "", "", false, approve)
	if err != nil {
		t.Fatal(err)
	}
	if c.ATrustSPASecret != "" {
		t.Fatalf("external secret should be deferred, got %q", c.ATrustSPASecret)
	}
	if err := c.loginValues(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.ATrustSPASecret != "frBtest1234Xh1" {
		t.Fatalf("resolved ATrustSPASecret = %q", c.ATrustSPASecret)
	}

	if err := os.WriteFile(secretPath, []byte("bad secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c.ATrustSPASecret = ""
	if err := c.loginValues(context.Background()); err == nil || !strings.Contains(err.Error(), "vpn.atrust.spa_secret") {
		t.Fatalf("unexpected external validation error: %v", err)
	}

	if err := os.WriteFile(secretPath, []byte("frBtest1234Xh1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c.ATrustSPASecret = ""
	if err := c.spaValue(context.Background()); err != nil || c.ATrustSPASecret != "frBtest1234Xh1" {
		t.Fatalf("spaValue failed: err=%v got=%q", err, c.ATrustSPASecret)
	}
}
