package testcerts

import (
	"errors"
	"testing"
)

func TestKPConfigs(t *testing.T) {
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); !errors.Is(err, tc.wantErr) {
				t.Errorf("Validate error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestKPIPAddresses(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cfg     KeyPairConfig
		wantErr error
	}{
		{name: "IPv4", cfg: KeyPairConfig{IPAddresses: []string{"127.0.0.1"}}},
		{name: "multiple IPv4", cfg: KeyPairConfig{IPAddresses: []string{"127.0.0.1", "10.0.0.0"}}},
		{name: "IPv6", cfg: KeyPairConfig{IPAddresses: []string{"::1"}}},
		{name: "multiple IPv6", cfg: KeyPairConfig{IPAddresses: []string{"::1", "2001:0db8:85a3:0000:0000:8a2e:0370:7334"}}},
		{name: "IP and domain", cfg: KeyPairConfig{IPAddresses: []string{"127.0.0.1", "10.0.0.0"}, Domains: []string{"example.com", "localhost"}}},
		{name: "invalid IP", cfg: KeyPairConfig{IPAddresses: []string{"127.0.0.1", "not an IP"}}, wantErr: ErrInvalidIP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ips, err := tc.cfg.IPNetAddresses()
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("IPNetAddresses error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr == nil {
				assertIPAddresses(t, ips, tc.cfg.IPAddresses)
			}
		})
	}
}
