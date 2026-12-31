package transport

import (
	"crypto/tls"
	"fmt"
	"strings"

	"github.com/musix/backhaul/config"
)

// buildServerTLSConfig constructs a TLS configuration supporting a default
// certificate/key pair, per-SNI certificates via [[server.tls_certs]] (exact
// hostname or single-label wildcard like "*.example.com"), or both.
func buildServerTLSConfig(defaultCertFile, defaultKeyFile string, sniCerts []config.TLSCertConfig) (*tls.Config, error) {
	var defaultCert *tls.Certificate
	defaultCertFile = strings.TrimSpace(defaultCertFile)
	defaultKeyFile = strings.TrimSpace(defaultKeyFile)
	if defaultCertFile != "" || defaultKeyFile != "" {
		if defaultCertFile == "" || defaultKeyFile == "" {
			return nil, fmt.Errorf("both tls_cert and tls_key must be set")
		}
		cert, err := tls.LoadX509KeyPair(defaultCertFile, defaultKeyFile)
		if err != nil {
			return nil, fmt.Errorf("failed to load default TLS certificate: %w", err)
		}
		defaultCert = &cert
	}

	certsBySNI := make(map[string]*tls.Certificate, len(sniCerts))
	wildcardCerts := make(map[string]*tls.Certificate)

	for _, entry := range sniCerts {
		sni := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(entry.SNI), "."))
		certFile := strings.TrimSpace(entry.Cert)
		keyFile := strings.TrimSpace(entry.Key)
		if sni == "" {
			return nil, fmt.Errorf("tls_certs entry requires non-empty sni")
		}
		if certFile == "" || keyFile == "" {
			return nil, fmt.Errorf("tls_certs entry for SNI %q requires both cert and key", sni)
		}

		isWildcard := strings.HasPrefix(sni, "*.")
		if isWildcard {
			suffix := sni[1:] // ".example.com"
			if len(suffix) < 2 || strings.Contains(suffix[1:], "*") {
				return nil, fmt.Errorf("invalid wildcard SNI %q", entry.SNI)
			}
			if _, exists := wildcardCerts[suffix]; exists {
				return nil, fmt.Errorf("duplicate tls_certs entry for SNI %q", sni)
			}
		} else {
			if _, exists := certsBySNI[sni]; exists {
				return nil, fmt.Errorf("duplicate tls_certs entry for SNI %q", sni)
			}
		}

		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("failed to load TLS certificate for SNI %q: %w", sni, err)
		}
		c := cert
		if isWildcard {
			wildcardCerts[sni[1:]] = &c
		} else {
			certsBySNI[sni] = &c
		}
	}

	if defaultCert == nil && len(certsBySNI) == 0 && len(wildcardCerts) == 0 {
		return nil, fmt.Errorf("no TLS certificates configured: set tls_cert/tls_key or [[server.tls_certs]]")
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello != nil {
				sni := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hello.ServerName), "."))
				if cert, ok := certsBySNI[sni]; ok {
					return cert, nil
				}
				if dot := strings.IndexByte(sni, '.'); dot > 0 {
					if cert, ok := wildcardCerts[sni[dot:]]; ok {
						return cert, nil
					}
				}
			}
			if defaultCert != nil {
				return defaultCert, nil
			}
			sni := ""
			if hello != nil {
				sni = hello.ServerName
			}
			return nil, fmt.Errorf("no TLS certificate configured for SNI %q", sni)
		},
	}

	return tlsCfg, nil
}
