package testcerts

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"testing"
	"time"
)

func TestCertificateAuthority(t *testing.T) {
	ca := NewCA()
	parsed := requireKeyPair(t, ca.PublicKey(), ca.PrivateKey())
	for _, tc := range []struct {
		name string
		cert *x509.Certificate
	}{
		{name: "Cert accessor", cert: ca.Cert()},
		{name: "PEM", cert: parsed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := tc.cert
			if cert == nil {
				t.Fatal("expected a certificate")
			}
			if !cert.IsCA {
				t.Error("expected a CA certificate")
			}
			if cert.SerialNumber == nil || cert.SerialNumber.Cmp(big.NewInt(42)) != 0 {
				t.Errorf("SerialNumber = %v, want 42", cert.SerialNumber)
			}
			if len(cert.Subject.Organization) != 1 ||
				cert.Subject.Organization[0] != "Never Use this Certificate in Production Inc." {
				t.Errorf("unexpected organization: %v", cert.Subject.Organization)
			}
		})
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.PublicKey()) || !pool.Equal(ca.CertPool()) {
		t.Error("CertPool does not contain the CA certificate")
	}
}

func TestNewKeyPair(t *testing.T) {
	ca := NewCA()
	for _, tc := range []struct {
		name    string
		domains []string
	}{
		{name: "explicit domains", domains: []string{"localhost", "127.0.0.1", "example.com"}},
		{name: "default domains"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kp, err := ca.NewKeyPair(tc.domains...)
			if err != nil {
				t.Fatalf("NewKeyPair: %v", err)
			}
			requireKeyPair(t, kp.PublicKey(), kp.PrivateKey())
			if kp.Cert() == nil {
				t.Fatal("expected a certificate")
			}
		})
	}
}

func TestNilCertificateAccessors(t *testing.T) {
	var ca *CertificateAuthority
	if ca.Cert() != nil || ca.CertPool() != nil {
		t.Error("nil CA returned a certificate or pool")
	}
	var kp *KeyPair
	if kp.Cert() != nil {
		t.Error("nil KeyPair returned a certificate")
	}
}

func TestConfigureTLSConfigNilConfig(t *testing.T) {
	ca := NewCA()
	kp, err := ca.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	t.Run("creates config", func(t *testing.T) {
		config, err := kp.ConfigureTLSConfig(nil)
		if err != nil {
			t.Fatal(err)
		}
		if config == nil || len(config.Certificates) != 1 {
			t.Fatal("expected a config with one certificate")
		}
		chain := config.Certificates[0].Certificate
		if len(chain) != 1 || !bytes.Equal(chain[0], kp.publicKey.Bytes) {
			t.Error("config contains the wrong certificate")
		}
	})
	t.Run("rejects mismatched pair", func(t *testing.T) {
		other, err := ca.NewKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		mismatched := &KeyPair{cert: kp.cert, publicKey: kp.publicKey, privateKey: other.privateKey}
		if _, err := mismatched.ConfigureTLSConfig(nil); err == nil {
			t.Fatal("expected error for mismatched key pair")
		}
	})
}

func TestKeyPairConfig(t *testing.T) {
	ca := NewCA()
	for _, tc := range []struct {
		name    string
		cfg     KeyPairConfig
		wantErr error
	}{
		{name: "simple domain", cfg: KeyPairConfig{Domains: []string{"example.com"}}},
		{name: "multiple domains", cfg: KeyPairConfig{Domains: []string{"example.com", "example.org"}}},
		{name: "wildcard", cfg: KeyPairConfig{Domains: []string{"example.com", "*.example.com"}}},
		{name: "empty config", wantErr: ErrEmptyConfig},
		{name: "IPv4", cfg: KeyPairConfig{IPAddresses: []string{"127.0.0.1"}}},
		{name: "multiple IPv4", cfg: KeyPairConfig{IPAddresses: []string{"127.0.0.1", "10.0.0.0"}}},
		{name: "IPv6", cfg: KeyPairConfig{IPAddresses: []string{"::1"}}},
		{name: "multiple IPv6", cfg: KeyPairConfig{IPAddresses: []string{"::1", "2001:0db8:85a3:0000:0000:8a2e:0370:7334"}}},
		{name: "IP and domain", cfg: KeyPairConfig{IPAddresses: []string{"127.0.0.1", "10.0.0.0"}, Domains: []string{"example.com", "localhost"}}},
		{name: "invalid IP", cfg: KeyPairConfig{IPAddresses: []string{"127.0.0.1", "not an IP"}}, wantErr: ErrInvalidIP},
		{name: "serial number", cfg: KeyPairConfig{Domains: []string{"example.com"}, SerialNumber: big.NewInt(123)}},
		{name: "common name", cfg: KeyPairConfig{Domains: []string{"example.com"}, CommonName: "Example Common Name"}},
		{name: "expired", cfg: KeyPairConfig{Domains: []string{"example.com"}, Expired: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kp, err := ca.NewKeyPairFromConfig(tc.cfg)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("NewKeyPairFromConfig error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			parsed := requireKeyPair(t, kp.PublicKey(), kp.PrivateKey())
			for _, output := range []struct {
				name string
				cert *x509.Certificate
			}{
				{name: "Cert accessor", cert: kp.Cert()},
				{name: "PEM", cert: parsed},
			} {
				t.Run(output.name, func(t *testing.T) {
					cert := output.cert
					if cert == nil {
						t.Fatal("expected a certificate")
					}
					if !reflect.DeepEqual(cert.DNSNames, tc.cfg.Domains) {
						t.Errorf("DNSNames = %v, want %v", cert.DNSNames, tc.cfg.Domains)
					}
					assertIPAddresses(t, cert.IPAddresses, tc.cfg.IPAddresses)
					serial := tc.cfg.SerialNumber
					if serial == nil {
						serial = big.NewInt(42)
					}
					if cert.SerialNumber == nil || cert.SerialNumber.Cmp(serial) != 0 {
						t.Errorf("SerialNumber = %v, want %v", cert.SerialNumber, serial)
					}
					if cert.Subject.CommonName != tc.cfg.CommonName {
						t.Errorf("CommonName = %q, want %q", cert.Subject.CommonName, tc.cfg.CommonName)
					}
					if tc.cfg.Expired {
						if !cert.NotAfter.Before(time.Now()) {
							t.Errorf("expected expired certificate, NotAfter = %v", cert.NotAfter)
						}
					} else if !cert.NotAfter.After(time.Now()) {
						t.Errorf("expected valid certificate, NotAfter = %v", cert.NotAfter)
					}
				})
			}
		})
	}
}

func TestNewKeyPairSANs(t *testing.T) {
	t.Run("No domains defaults to localhost, 127.0.0.1 and ::1", func(t *testing.T) {
		kp, err := NewCA().NewKeyPair()
		if err != nil {
			t.Fatalf("NewKeyPair() returned error: %v", err)
		}

		cert := kp.Cert()
		if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "localhost" {
			t.Errorf("Unexpected DNSNames, expected [localhost] got %v", cert.DNSNames)
		}
		if len(cert.IPAddresses) != 2 ||
			!cert.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) ||
			!cert.IPAddresses[1].Equal(net.ParseIP("::1")) {
			t.Errorf("Unexpected IPAddresses, expected [127.0.0.1 ::1] got %v", cert.IPAddresses)
		}
	})

	t.Run("Explicit domains are used without default IPs", func(t *testing.T) {
		kp, err := NewCA().NewKeyPair("example.com", "example.org")
		if err != nil {
			t.Fatalf("NewKeyPair() returned error: %v", err)
		}

		cert := kp.Cert()
		if len(cert.DNSNames) != 2 || cert.DNSNames[0] != "example.com" || cert.DNSNames[1] != "example.org" {
			t.Errorf("Unexpected DNSNames, expected [example.com example.org] got %v", cert.DNSNames)
		}
		if len(cert.IPAddresses) != 0 {
			t.Errorf("Expected no IPAddresses, got %v", cert.IPAddresses)
		}
	})
}

func TestFullFlow(t *testing.T) {
	for _, c := range []struct {
		name    string
		domains []string
		kpCfg   KeyPairConfig
	}{
		{name: "Localhost Domain", domains: []string{"localhost"}},
		{name: "Localhost IP", kpCfg: KeyPairConfig{IPAddresses: []string{"127.0.0.1"}}},
		{
			name:  "Localhost IP and Domain",
			kpCfg: KeyPairConfig{IPAddresses: []string{"127.0.0.1", "::1"}, Domains: []string{"localhost"}},
		},
		{
			name: "Localhost IP, Domain, Serial Number, and Common Name",
			kpCfg: KeyPairConfig{
				IPAddresses:  []string{"127.0.0.1", "::1"},
				Domains:      []string{"localhost"},
				SerialNumber: big.NewInt(123),
				CommonName:   "Example Common Name",
			},
		},
		{name: "Expired certificate", kpCfg: KeyPairConfig{IPAddresses: []string{"127.0.0.1"}, Expired: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ca := NewCA()
			var cert *KeyPair
			var err error
			if len(c.domains) > 0 {
				cert, err = ca.NewKeyPair(c.domains...)
			} else {
				cert, err = ca.NewKeyPairFromConfig(c.kpCfg)
			}
			if err != nil {
				t.Fatalf("generate server key pair: %v", err)
			}
			serverTLSConfig, err := cert.ConfigureTLSConfig(ca.GenerateTLSConfig())
			if err != nil {
				t.Fatalf("configure server TLS: %v", err)
			}
			serverTLSConfig.ClientAuth = tls.RequireAndVerifyClientCert

			clientCert, err := ca.NewKeyPair()
			if err != nil {
				t.Fatalf("generate client key pair: %v", err)
			}
			clientTLSConfig, err := clientCert.ConfigureTLSConfig(ca.GenerateTLSConfig())
			if err != nil {
				t.Fatalf("configure client TLS: %v", err)
			}

			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
					t.Error("expected a verified client certificate")
				}
				if _, err := w.Write([]byte("Hello, World!")); err != nil {
					t.Errorf("write response: %v", err)
				}
			}))
			t.Cleanup(server.Close)
			server.TLS = serverTLSConfig
			server.StartTLS()

			transport := &http.Transport{TLSClientConfig: clientTLSConfig}
			t.Cleanup(transport.CloseIdleConnections)
			// Dial the test listener while verifying each requested DNS or IP identity.
			transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, server.Listener.Addr().String())
			}
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}

			var addresses []string
			addresses = append(addresses, c.domains...)
			addresses = append(addresses, c.kpCfg.Domains...)
			addresses = append(addresses, c.kpCfg.IPAddresses...)
			for _, address := range addresses {
				t.Run("Client Request to "+address, func(t *testing.T) {
					rsp, err := client.Get("https://" + net.JoinHostPort(address, "443"))
					if rsp != nil {
						t.Cleanup(func() { _ = rsp.Body.Close() })
					}
					if c.kpCfg.Expired {
						var invalid x509.CertificateInvalidError
						if !errors.As(err, &invalid) || invalid.Reason != x509.Expired {
							t.Fatalf("expected certificate expiry error, got %v", err)
						}
						return
					}
					if err != nil {
						t.Fatalf("HTTPS request: %v", err)
					}
					if rsp == nil {
						t.Fatal("client returned nil response without error")
					}
					if rsp.StatusCode != http.StatusOK {
						t.Fatalf("response status = %d, want %d", rsp.StatusCode, http.StatusOK)
					}
				})
			}
		})
	}
}

func ExampleNewCA() {
	// Generate a new Certificate Authority
	ca := NewCA()

	// Create a new KeyPair with a list of domains
	certs, err := ca.NewKeyPair("localhost")
	if err != nil {
		fmt.Printf("Error generating keypair - %s", err)
		return
	}

	dir, err := os.MkdirTemp("", "testcerts-example-*")
	if err != nil {
		fmt.Printf("Error creating temporary directory - %s", err)
		return
	}
	defer func() {
		_ = os.RemoveAll(dir)
	}()

	// Write the certificates to a file
	cert, key, err := certs.ToTempFile(dir)
	if err != nil {
		fmt.Printf("Error writing certs to temp files - %s", err)
		return
	}

	// Setup Server TLS Config
	serverTLSConfig, err := certs.ConfigureTLSConfig(ca.GenerateTLSConfig())
	if err != nil {
		fmt.Printf("Error configuring server TLS - %s", err)
		return
	}

	// Require Valid Client Cert
	serverTLSConfig.ClientAuth = tls.RequireAndVerifyClientCert

	// Create an HTTP Server
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Printf("Error creating listener - %s", err)
		return
	}
	defer func() {
		_ = listener.Close()
	}()

	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if _, writeErr := w.Write([]byte("Hello, World!")); writeErr != nil {
				fmt.Printf("Error writing response - %s", writeErr)
			}
		}),
		TLSConfig: serverTLSConfig,
	}
	defer func() {
		_ = server.Close()
	}()

	serverErrCh := make(chan error, 1)
	go func() {
		// Start HTTP Listener
		serverErrCh <- server.ServeTLS(listener, cert.Name(), key.Name())
	}()

	// Client TLS Config
	clientTLSConfig, err := certs.ConfigureTLSConfig(ca.GenerateTLSConfig())
	if err != nil {
		fmt.Printf("Error configuring client TLS - %s", err)
		return
	}

	// Setup HTTP Client with Cert Pool
	transport := &http.Transport{
		TLSClientConfig: clientTLSConfig,
	}
	defer transport.CloseIdleConnections()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, listener.Addr().String())
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   5 * time.Second,
	}

	// Make an HTTPS request
	rsp, err := client.Get("https://localhost")
	if err != nil {
		fmt.Printf("Client returned error - %s", err)
		return
	}
	defer func() {
		_ = rsp.Body.Close()
	}()

	// Print the response
	fmt.Println(rsp.Status)
	_, _ = io.Copy(io.Discard, rsp.Body)

	if closeErr := server.Close(); closeErr != nil {
		fmt.Printf("Error closing server - %s", closeErr)
		return
	}
	if serveErr := <-serverErrCh; serveErr != nil && serveErr != http.ErrServerClosed {
		fmt.Printf("Listener returned error - %s", serveErr)
		return
	}

	// Output:
	// 200 OK
}

func TestConfigureTLSConfigExistingConfig(t *testing.T) {
	ca := NewCA()
	clientCA := NewCA()
	kp, err := ca.NewKeyPair()
	if err != nil {
		t.Fatalf("unexpected error generating keypair: %s", err)
	}

	t.Run("Mutates and returns the provided config preserving settings", func(t *testing.T) {
		base := ca.GenerateTLSConfig()
		base.ClientCAs = clientCA.CertPool()
		base.ServerName = "example.test"
		base.MinVersion = tls.VersionTLS13
		wantRoots, wantClients := base.RootCAs.Clone(), base.ClientCAs.Clone()

		got, err := kp.ConfigureTLSConfig(base)
		if err != nil {
			t.Fatalf("unexpected error: %s", err)
		}
		if got != base {
			t.Fatalf("expected the provided tls.Config to be returned")
		}
		if len(got.Certificates) != 1 {
			t.Fatalf("expected 1 certificate, got %d", len(got.Certificates))
		}
		if !wantRoots.Equal(got.RootCAs) || !wantClients.Equal(got.ClientCAs) {
			t.Error("expected root and client CA trust anchors to be preserved")
		}
		if got.ServerName != "example.test" || got.MinVersion != tls.VersionTLS13 {
			t.Errorf("expected existing settings to be preserved, got %q / %x", got.ServerName, got.MinVersion)
		}
	})

	t.Run("Appends to existing certificates", func(t *testing.T) {
		other, err := ca.NewKeyPair("other.test")
		if err != nil {
			t.Fatalf("unexpected error generating keypair: %s", err)
		}
		got, err := kp.ConfigureTLSConfig(nil)
		if err != nil {
			t.Fatalf("unexpected error: %s", err)
		}
		got, err = other.ConfigureTLSConfig(got)
		if err != nil {
			t.Fatalf("unexpected error: %s", err)
		}
		if len(got.Certificates) != 2 {
			t.Fatalf("expected 2 certificates, got %d", len(got.Certificates))
		}
		for i, want := range [][]byte{kp.publicKey.Bytes, other.publicKey.Bytes} {
			chain := got.Certificates[i].Certificate
			if len(chain) != 1 || !bytes.Equal(chain[0], want) {
				t.Errorf("certificate %d does not match the expected keypair", i)
			}
		}
	})

	t.Run("Error leaves the provided config unchanged", func(t *testing.T) {
		other, err := ca.NewKeyPair()
		if err != nil {
			t.Fatalf("unexpected error generating keypair: %s", err)
		}
		mismatched := &KeyPair{cert: kp.cert, publicKey: kp.publicKey, privateKey: other.privateKey}

		base, err := kp.ConfigureTLSConfig(ca.GenerateTLSConfig())
		if err != nil {
			t.Fatalf("could not populate TLS config: %s", err)
		}
		base.ClientCAs = clientCA.CertPool()
		base.ServerName = "example.test"
		base.MinVersion = tls.VersionTLS13
		wantRoots, wantClients := base.RootCAs.Clone(), base.ClientCAs.Clone()
		wantCertificate := kp.publicKey.Bytes
		wantPrivateKey, err := x509.MarshalPKCS8PrivateKey(base.Certificates[0].PrivateKey)
		if err != nil {
			t.Fatalf("could not snapshot existing private key: %v", err)
		}
		wantLeaf := base.Certificates[0].Leaf

		got, err := mismatched.ConfigureTLSConfig(base)
		if err == nil {
			t.Fatalf("expected error for mismatched key pair")
		}
		if got != nil {
			t.Errorf("expected nil config on error")
		}
		if len(base.Certificates) != 1 {
			t.Fatalf("expected the original certificate, got %d certificates", len(base.Certificates))
		}
		chain := base.Certificates[0].Certificate
		if len(chain) != 1 || !bytes.Equal(chain[0], wantCertificate) {
			t.Error("expected the original certificate to remain unchanged")
		}
		gotPrivateKey, keyErr := x509.MarshalPKCS8PrivateKey(base.Certificates[0].PrivateKey)
		if keyErr != nil || !bytes.Equal(gotPrivateKey, wantPrivateKey) {
			t.Errorf("expected the original private key to remain unchanged: %v", keyErr)
		}
		if base.Certificates[0].Leaf != wantLeaf {
			t.Error("expected the original parsed certificate to remain unchanged")
		}
		if !wantRoots.Equal(base.RootCAs) || !wantClients.Equal(base.ClientCAs) {
			t.Error("expected root and client CA trust anchors to remain unchanged")
		}
		if base.ServerName != "example.test" || base.MinVersion != tls.VersionTLS13 {
			t.Errorf("expected original TLS settings, got %q / %x", base.ServerName, base.MinVersion)
		}
	})
}
