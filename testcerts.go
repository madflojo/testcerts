/*
Package testcerts provides an easy-to-use suite of functions for generating x509 test certificates.

Stop saving test certificates in your code repos. Start generating them in your tests.

	func TestFunc(t *testing.T) {
		// Create and write self-signed Certificate and Key to temporary files
		cert, key, err := testcerts.GenerateCertsToTempFile("/tmp/")
		if err != nil {
			// do something
		}
		defer os.Remove(key)
		defer os.Remove(cert)

		// Start HTTP Listener with test certificates
		err = http.ListenAndServeTLS("127.0.0.1:443", cert, key, someHandler)
		if err != nil {
			// do something
		}
	}

For more complex tests, you can also use this package to create a Certificate Authority and a key pair signed by
that Certificate Authority for any test domain you want.

	func TestFunc(t *testing.T) {
		// Generate Certificate Authority
		ca := testcerts.NewCA()

		// Create a signed Certificate and Key for "localhost"
		certs, err := ca.NewKeyPair("localhost")
		if err != nil {
			// do something
		}

		// Write certificates to a file
		err = certs.ToFile("/tmp/cert", "/tmp/key")
		if err != nil {
			// do something
		}

		// Start HTTP Listener
		go func() {
			if err := http.ListenAndServeTLS("localhost:443", "/tmp/cert", "/tmp/key", someHandler); err != nil {
				// do something
			}
		}()

		// Create a client with the self-signed CA
		tlsConfig, cfgErr := certs.ConfigureTLSConfig(ca.GenerateTLSConfig())
		if cfgErr != nil {
			// do something
		}

		client := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: tlsConfig,
			},
		}

		// Make an HTTPS request
		_, _ = client.Get("https://localhost")
	}

Simplify your testing, and don't hassle with certificates anymore.
*/
package testcerts

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"
)

const fileMode = 0640

var (
	// ErrEmptyCertificateData is returned when certificate PEM data is empty.
	ErrEmptyCertificateData = errors.New("empty certificate data")

	// ErrEmptyKeyData is returned when private key PEM data is empty.
	ErrEmptyKeyData = errors.New("empty key data")

	// ErrInvalidCertificateData is returned when certificate data is not valid PEM.
	ErrInvalidCertificateData = errors.New("invalid certificate data")

	// ErrInvalidKeyData is returned when private key data is not valid PEM.
	ErrInvalidKeyData = errors.New("invalid key data")
)

// CertificateAuthority represents a self-signed x509 certificate authority.
type CertificateAuthority struct {
	cert            *x509.Certificate
	certPool        *x509.CertPool
	publicKey       *pem.Block
	privateKey      *pem.Block
	privateKeyEcdsa *ecdsa.PrivateKey
}

// KeyPair represents a pair of self-signed x509 certificate and private key.
type KeyPair struct {
	cert       *x509.Certificate
	publicKey  *pem.Block
	privateKey *pem.Block
}

// NewCA creates a new CertificateAuthority.
func NewCA() *CertificateAuthority {
	// Create a Certificate Authority Cert
	ca := &CertificateAuthority{cert: &x509.Certificate{
		Subject: pkix.Name{
			Organization: []string{"Never Use this Certificate in Production Inc."},
		},
		SerialNumber:          big.NewInt(42),
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(2 * time.Hour),
		IsCA:                  true,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}}

	var err error
	// Generate KeyPair
	ca.publicKey, ca.privateKeyEcdsa, err = genSelfSignedKeyPair(ca.cert)
	if err != nil {
		// Should never error, but just incase
		return ca
	}
	ca.privateKey, err = keyToPemBlock(ca.privateKeyEcdsa)
	if err != nil {
		// Should never error, but just incase
		return ca
	}

	// Create CertPool
	ca.certPool = x509.NewCertPool()
	result := ca.certPool.AppendCertsFromPEM(ca.PublicKey())
	if !result {
		// if error set an empty pool
		ca.certPool = x509.NewCertPool()
	}

	return ca
}

// NewKeyPair generates a new KeyPair signed by the CertificateAuthority for the given domains.
// The domains are used to populate the Subject Alternative Name field of the certificate.
// If no domains are provided, the certificate is issued for "localhost", 127.0.0.1, and ::1.
func (ca *CertificateAuthority) NewKeyPair(domains ...string) (*KeyPair, error) {
	config := KeyPairConfig{Domains: domains}
	if len(domains) == 0 {
		config.Domains = []string{"localhost"}
		config.IPAddresses = []string{"127.0.0.1", "::1"}
	}
	return ca.NewKeyPairFromConfig(config)
}

// NewKeyPairFromConfig generates a new KeyPair signed by the CertificateAuthority from the given configuration.
// The configuration is used to populate the Subject Alternative Name field of the certificate.
// It returns ErrEmptyConfig when config has neither Domains nor IPAddresses, and ErrInvalidIP when
// an entry in IPAddresses cannot be parsed. Unlike NewKeyPair, no default domains are applied.
func (ca *CertificateAuthority) NewKeyPairFromConfig(config KeyPairConfig) (*KeyPair, error) {
	// Validate the configuration
	err := config.Validate()
	if err != nil {
		return nil, err
	}

	// Extract the IP addresses from the configuration
	ips, err := config.IPNetAddresses()
	if err != nil {
		return nil, err
	}

	// If a serial number is provided, use it, otherwise use 42
	serialNumber := config.SerialNumber
	if serialNumber == nil {
		serialNumber = big.NewInt(42)
	}

	// Create a Certificate
	kp := &KeyPair{cert: &x509.Certificate{
		Subject: pkix.Name{
			Organization: []string{"Never Use this Certificate in Production Inc."},
			CommonName:   config.CommonName,
		},
		DNSNames:     config.Domains,
		IPAddresses:  ips,
		SerialNumber: serialNumber,
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(2 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}}

	if config.Expired {
		kp.cert.NotAfter = time.Now().Add(-30 * time.Minute)
	}

	// Generate KeyPair
	var privateKey *ecdsa.PrivateKey
	kp.publicKey, privateKey, err = genKeyPair(ca.cert, ca.privateKeyEcdsa, kp.cert)
	if err != nil {
		return kp, fmt.Errorf("could not generate keypair: %w", err)
	}

	kp.privateKey, err = keyToPemBlock(privateKey)
	if err != nil {
		return kp, fmt.Errorf("could not convert private key to pem block: %w", err)
	}

	return kp, nil
}

// Cert returns the CertificateAuthority Certificate.
func (ca *CertificateAuthority) Cert() *x509.Certificate {
	if ca == nil {
		return nil
	}
	return ca.cert
}

// CertPool returns a Certificate Pool of the CertificateAuthority Certificate.
func (ca *CertificateAuthority) CertPool() *x509.CertPool {
	if ca == nil {
		return nil
	}
	return ca.certPool
}

// PrivateKey returns the private key of the CertificateAuthority.
func (ca *CertificateAuthority) PrivateKey() []byte {
	if ca == nil || ca.privateKey == nil {
		return nil
	}
	return pem.EncodeToMemory(ca.privateKey)
}

// PublicKey returns the public key of the CertificateAuthority.
func (ca *CertificateAuthority) PublicKey() []byte {
	if ca == nil || ca.publicKey == nil {
		return nil
	}
	return pem.EncodeToMemory(ca.publicKey)
}

func writePairToFiles(certData []byte, certFile string, keyData []byte, keyFile string) error {
	if err := validateCertificateData(certData); err != nil {
		return err
	}
	if err := validateKeyData(keyData); err != nil {
		return err
	}

	if err := os.WriteFile(certFile, certData, fileMode); err != nil {
		return fmt.Errorf("unable to create certificate file - %w", err)
	}
	if err := os.WriteFile(keyFile, keyData, fileMode); err != nil {
		if removeErr := os.Remove(certFile); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return errors.Join(
				fmt.Errorf("unable to create key file - %w", err),
				fmt.Errorf("unable to remove certificate file after key write failure - %w", removeErr),
			)
		}
		return fmt.Errorf("unable to create key file - %w", err)
	}
	return nil
}

// writePairToTempFiles writes certData and keyData to newly created temporary files in dir,
// returning the closed file handles for the certificate and key respectively.
// If creation, writing, or closing fails, it removes any temporary files it created.
func writePairToTempFiles(certData, keyData []byte, dir string) (cfh *os.File, kfh *os.File, err error) {
	if err = validateCertificateData(certData); err != nil {
		return &os.File{}, &os.File{}, err
	}
	if err = validateKeyData(keyData); err != nil {
		return &os.File{}, &os.File{}, err
	}

	var paths [2]string
	defer func() {
		if err == nil {
			return
		}
		for _, path := range paths {
			if path == "" {
				continue
			}
			if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				err = errors.Join(err, fmt.Errorf("unable to remove temporary file - %w", removeErr))
			}
		}
	}()

	// Write Certificate
	cfh, err = os.CreateTemp(dir, "*.cert")
	if err != nil {
		return &os.File{}, &os.File{}, fmt.Errorf("could not create temporary file - %w", err)
	}
	paths[0] = cfh.Name()
	defer func() {
		if closeErr := cfh.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	_, err = cfh.Write(certData)
	if err != nil {
		return cfh, &os.File{}, fmt.Errorf("unable to create certificate file - %w", err)
	}

	// Write Key
	kfh, err = os.CreateTemp(dir, "*.key")
	if err != nil {
		return cfh, &os.File{}, fmt.Errorf("unable to create key file - %w", err)
	}
	paths[1] = kfh.Name()
	defer func() {
		if closeErr := kfh.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	_, err = kfh.Write(keyData)
	if err != nil {
		return cfh, kfh, fmt.Errorf("unable to create key file - %w", err)
	}

	return cfh, kfh, nil
}

func validateCertificateData(data []byte) error {
	if len(data) == 0 {
		return ErrEmptyCertificateData
	}
	if !isValidPEMData(data) {
		return ErrInvalidCertificateData
	}
	return nil
}

func validateKeyData(data []byte) error {
	if len(data) == 0 {
		return ErrEmptyKeyData
	}
	if !isValidPEMData(data) {
		return ErrInvalidKeyData
	}
	return nil
}

func isValidPEMData(data []byte) bool {
	block, _ := pem.Decode(data)
	return block != nil && len(block.Bytes) > 0
}

// ToFile saves the CertificateAuthority certificate and private key to the specified files.
// Returns an error if any file operation fails.
func (ca *CertificateAuthority) ToFile(certFile, keyFile string) error {
	return writePairToFiles(ca.PublicKey(), certFile, ca.PrivateKey(), keyFile)
}

// ToTempFile saves the CertificateAuthority certificate and private key to temporary files.
// The temporary files are created in the specified directory and have random names.
func (ca *CertificateAuthority) ToTempFile(dir string) (cfh *os.File, kfh *os.File, err error) {
	return writePairToTempFiles(ca.PublicKey(), ca.PrivateKey(), dir)
}

// GenerateTLSConfig returns a tls.Config with the CertificateAuthority as the RootCA.
func (ca *CertificateAuthority) GenerateTLSConfig() *tls.Config {
	return &tls.Config{
		RootCAs:   ca.CertPool(),
		ClientCAs: ca.CertPool(),
	}
}

// Cert returns the Certificate of the KeyPair.
func (kp *KeyPair) Cert() *x509.Certificate {
	if kp == nil {
		return nil
	}
	return kp.cert
}

// PrivateKey returns the private key of the KeyPair.
func (kp *KeyPair) PrivateKey() []byte {
	if kp == nil || kp.privateKey == nil {
		return nil
	}
	return pem.EncodeToMemory(kp.privateKey)
}

// PublicKey returns the public key of the KeyPair.
func (kp *KeyPair) PublicKey() []byte {
	if kp == nil || kp.publicKey == nil {
		return nil
	}
	return pem.EncodeToMemory(kp.publicKey)
}

// ToFile saves the KeyPair certificate and private key to the specified files.
// Returns an error if any file operation fails.
func (kp *KeyPair) ToFile(certFile, keyFile string) error {
	return writePairToFiles(kp.PublicKey(), certFile, kp.PrivateKey(), keyFile)
}

// ToTempFile saves the KeyPair certificate and private key to temporary files.
// The temporary files are created in the specified directory and have random names.
func (kp *KeyPair) ToTempFile(dir string) (cfh *os.File, kfh *os.File, err error) {
	return writePairToTempFiles(kp.PublicKey(), kp.PrivateKey(), dir)
}

// ConfigureTLSConfig configures tlsConfig with the KeyPair certificate and private key.
// If tlsConfig is nil, it creates one. Otherwise, it mutates and returns the provided config.
// The returned tls.Config can be used for a server or client.
func (kp *KeyPair) ConfigureTLSConfig(tlsConfig *tls.Config) (*tls.Config, error) {
	if tlsConfig == nil {
		tlsConfig = &tls.Config{}
	}
	cert, err := tls.X509KeyPair(kp.PublicKey(), kp.PrivateKey())
	if err != nil {
		return nil, fmt.Errorf("could not create x509 key pair - %w", err)
	}
	tlsConfig.Certificates = append(tlsConfig.Certificates, cert)
	return tlsConfig, nil
}

// genSelfSignedKeyPair will generate a key and self-signed certificate from the provided Certificate.
func genSelfSignedKeyPair(cert *x509.Certificate) (*pem.Block, *ecdsa.PrivateKey, error) {
	// Create a Private Key
	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("could not generate key - %w", err)
	}

	// Use CA Cert to sign and create a Public Cert
	signedCert, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("could not generate self-signed certificate - %w", err)
	}
	return certToPemBlock(signedCert), key, err
}

// genKeyPair will generate a key and certificate from the provided Certificate and CA.
func genKeyPair(
	ca *x509.Certificate,
	caKey *ecdsa.PrivateKey,
	cert *x509.Certificate,
) (*pem.Block, *ecdsa.PrivateKey, error) {
	// Create a Private Key
	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("could not generate key - %w", err)
	}

	signedCert, err := x509.CreateCertificate(rand.Reader, cert, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("could not generate certificate - %w", err)
	}
	return certToPemBlock(signedCert), key, nil
}

// keyToPemBlock converts the  key to a private pem.Block.
func keyToPemBlock(key *ecdsa.PrivateKey) (*pem.Block, error) {
	// Convert key into pem.Block
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("could not marshal private key - %w", err)
	}
	k := &pem.Block{Type: "PRIVATE KEY", Bytes: kb}
	return k, nil
}

// certToPemBlock converts the certificate to a public pem.Block.
func certToPemBlock(cert []byte) *pem.Block {
	return &pem.Block{Type: "CERTIFICATE", Bytes: cert}
}
