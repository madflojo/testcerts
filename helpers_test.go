package testcerts

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"runtime"
	"testing"
)

func requireKeyPair(t *testing.T, certPEM, keyPEM []byte) *x509.Certificate {
	t.Helper()
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("invalid certificate/key pair: %v", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

func readPairFiles(t *testing.T, certPath, keyPath string) ([]byte, []byte) {
	t.Helper()
	cert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read certificate: %v", err)
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	return cert, key
}

func assertDirectoryEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read directory %q: %v", dir, err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected no files in %q, found %d", dir, len(entries))
	}
}

func assertIPAddresses(t *testing.T, got []net.IP, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("IPAddresses = %v, want %v", got, want)
	}
	for i, address := range want {
		if !got[i].Equal(net.ParseIP(address)) {
			t.Errorf("IPAddresses[%d] = %v, want %s", i, got[i], address)
		}
	}
}

func readOnlyTempDir(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		// CAP_DAC_OVERRIDE can also bypass this in some rootless Linux containers.
		t.Skip("running as root bypasses directory permission checks")
	}
	dir := t.TempDir()
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Errorf("restore directory permissions: %v", err)
		}
	})
	if err := os.Chmod(dir, 0444); err != nil {
		t.Fatalf("make directory read-only: %v", err)
	}
	return dir
}
