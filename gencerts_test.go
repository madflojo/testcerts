package testcerts

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestGenerateCerts(t *testing.T) {
	for _, tc := range []struct {
		name    string
		domains []string
		wantCA  bool
	}{
		{name: "no domains returns CA", wantCA: true},
		{name: "one domain returns leaf", domains: []string{"example.com"}},
		{name: "multiple domains return leaf", domains: []string{"example.com", "example.org", "example.net"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			certPEM, keyPEM, err := GenerateCerts(tc.domains...)
			if err != nil {
				t.Fatal(err)
			}
			cert := requireKeyPair(t, certPEM, keyPEM)
			if cert.IsCA != tc.wantCA {
				t.Errorf("IsCA = %v, want %v", cert.IsCA, tc.wantCA)
			}
			if !reflect.DeepEqual(cert.DNSNames, tc.domains) {
				t.Errorf("DNSNames = %v, want %v", cert.DNSNames, tc.domains)
			}
			if len(cert.IPAddresses) != 0 {
				t.Errorf("expected no IP SANs, got %v", cert.IPAddresses)
			}
		})
	}
}

func TestGenerateCertsToFile(t *testing.T) {
	for _, tc := range []struct {
		name, cert, key string
		wantErr         bool
	}{
		{name: "valid paths", cert: "cert", key: "key"},
		{name: "missing cert directory", cert: "missing/cert", key: "key", wantErr: true},
		{name: "missing key directory", cert: "cert", key: "missing/key", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			certPath, keyPath := filepath.Join(dir, tc.cert), filepath.Join(dir, tc.key)
			err := GenerateCertsToFile(certPath, keyPath)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected file write error")
				}
				assertDirectoryEmpty(t, dir)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			cert, key := readPairFiles(t, certPath, keyPath)
			if !requireKeyPair(t, cert, key).IsCA {
				t.Error("expected a CA certificate")
			}
		})
	}
	t.Run("insufficient permissions", func(t *testing.T) {
		dir := readOnlyTempDir(t)
		if err := GenerateCertsToFile(filepath.Join(dir, "cert"), filepath.Join(dir, "key")); err == nil {
			t.Fatal("expected permission error")
		}
	})
}

func TestGenerateCertsToTempFile(t *testing.T) {
	t.Run("valid directory", func(t *testing.T) {
		certPath, keyPath, err := GenerateCertsToTempFile(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		cert, key := readPairFiles(t, certPath, keyPath)
		if !requireKeyPair(t, cert, key).IsCA {
			t.Error("expected a CA certificate")
		}
	})
	t.Run("missing directory", func(t *testing.T) {
		dir := t.TempDir()
		if _, _, err := GenerateCertsToTempFile(filepath.Join(dir, "missing")); err == nil {
			t.Fatal("expected temporary file creation error")
		}
		assertDirectoryEmpty(t, dir)
	})
	t.Run("insufficient permissions", func(t *testing.T) {
		if _, _, err := GenerateCertsToTempFile(readOnlyTempDir(t)); err == nil {
			t.Fatal("expected permission error")
		}
	})
}
