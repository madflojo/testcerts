package testcerts

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type certificateFileWriter interface {
	PublicKey() []byte
	PrivateKey() []byte
	ToFile(string, string) error
	ToTempFile(string) (*os.File, *os.File, error)
}

func TestCertificateFiles(t *testing.T) {
	ca := NewCA()
	kp, err := ca.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		pair certificateFileWriter
	}{
		{name: "CA", pair: ca},
		{name: "KeyPair", pair: kp},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("ToFile", func(t *testing.T) {
				for _, paths := range []struct {
					name, cert, key string
					wantErr         bool
				}{
					{name: "valid paths", cert: "cert", key: "key"},
					{name: "missing cert directory", cert: "missing/cert", key: "key", wantErr: true},
					{name: "missing key directory cleans up cert", cert: "cert", key: "missing/key", wantErr: true},
				} {
					t.Run(paths.name, func(t *testing.T) {
						dir := t.TempDir()
						certPath, keyPath := filepath.Join(dir, paths.cert), filepath.Join(dir, paths.key)
						err := tc.pair.ToFile(certPath, keyPath)
						if paths.wantErr {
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
						requireKeyPair(t, cert, key)
						if !bytes.Equal(cert, tc.pair.PublicKey()) || !bytes.Equal(key, tc.pair.PrivateKey()) {
							t.Error("files do not contain the source certificate/key pair")
						}
					})
				}
			})
			t.Run("ToTempFile", func(t *testing.T) {
				dir := t.TempDir()
				certFile, keyFile, err := tc.pair.ToTempFile(dir)
				if err != nil {
					t.Fatal(err)
				}
				cert, key := readPairFiles(t, certFile.Name(), keyFile.Name())
				requireKeyPair(t, cert, key)
				if filepath.Dir(certFile.Name()) != dir || filepath.Dir(keyFile.Name()) != dir {
					t.Error("temporary files are outside the requested directory")
				}
				if !bytes.Equal(cert, tc.pair.PublicKey()) || !bytes.Equal(key, tc.pair.PrivateKey()) {
					t.Error("temporary files do not contain the source certificate/key pair")
				}
			})
			t.Run("ToTempFile missing directory", func(t *testing.T) {
				dir := t.TempDir()
				if _, _, err := tc.pair.ToTempFile(filepath.Join(dir, "missing")); err == nil {
					t.Fatal("expected temporary file creation error")
				}
				assertDirectoryEmpty(t, dir)
			})
		})
	}
}

func TestCertificateAuthorityToDefaultTempFile(t *testing.T) {
	dir := t.TempDir()
	// Keep default-directory coverage while owning partial files on failure.
	t.Setenv("TMPDIR", dir)
	t.Setenv("TMP", dir)
	t.Setenv("TEMP", dir)
	t.Setenv("SystemTemp", dir)
	ca := NewCA()
	certFile, keyFile, err := ca.ToTempFile("")
	if err != nil {
		t.Fatal(err)
	}
	cert, key := readPairFiles(t, certFile.Name(), keyFile.Name())
	requireKeyPair(t, cert, key)
	if filepath.Dir(certFile.Name()) != dir || filepath.Dir(keyFile.Name()) != dir {
		t.Error("temporary files are outside the default directory")
	}
	if !bytes.Equal(cert, ca.PublicKey()) || !bytes.Equal(key, ca.PrivateKey()) {
		t.Error("default temporary files do not contain the CA certificate/key pair")
	}
}

func TestNilCertificateFileWrites(t *testing.T) {
	var ca *CertificateAuthority
	var kp *KeyPair
	for _, tc := range []struct {
		name string
		pair certificateFileWriter
	}{
		{name: "CA", pair: ca},
		{name: "KeyPair", pair: kp},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("ToFile", func(t *testing.T) {
				dir := t.TempDir()
				err := tc.pair.ToFile(filepath.Join(dir, "cert"), filepath.Join(dir, "key"))
				if !errors.Is(err, ErrEmptyCertificateData) {
					t.Fatalf("error = %v, want %v", err, ErrEmptyCertificateData)
				}
				assertDirectoryEmpty(t, dir)
			})
			t.Run("ToTempFile", func(t *testing.T) {
				dir := t.TempDir()
				_, _, err := tc.pair.ToTempFile(dir)
				if !errors.Is(err, ErrEmptyCertificateData) {
					t.Fatalf("error = %v, want %v", err, ErrEmptyCertificateData)
				}
				assertDirectoryEmpty(t, dir)
			})
		})
	}
}

func TestWritePairInvalidData(t *testing.T) {
	ca := NewCA()
	for _, tc := range []struct {
		name      string
		cert, key []byte
		wantErr   error
	}{
		{name: "empty cert", key: ca.PrivateKey(), wantErr: ErrEmptyCertificateData},
		{name: "invalid cert", cert: []byte("not pem"), key: ca.PrivateKey(), wantErr: ErrInvalidCertificateData},
		{name: "empty key", cert: ca.PublicKey(), wantErr: ErrEmptyKeyData},
		{name: "invalid key", cert: ca.PublicKey(), key: []byte("not pem"), wantErr: ErrInvalidKeyData},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("ToFile", func(t *testing.T) {
				dir := t.TempDir()
				err := writePairToFiles(tc.cert, filepath.Join(dir, "cert"), tc.key, filepath.Join(dir, "key"))
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("error = %v, want %v", err, tc.wantErr)
				}
				assertDirectoryEmpty(t, dir)
			})
			t.Run("ToTempFile", func(t *testing.T) {
				dir := t.TempDir()
				_, _, err := writePairToTempFiles(tc.cert, tc.key, dir)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("error = %v, want %v", err, tc.wantErr)
				}
				assertDirectoryEmpty(t, dir)
			})
		})
	}
}
