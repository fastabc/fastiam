package decision

import (
	"crypto/tls"
	"time"

	"github.com/fastabc/fastkit/httpx"
)

// VerifiedURI derives the workload caller exclusively from a verified TLS 1.3 client leaf certificate.
// Forwarded headers or certificate Common Names are never trusted as identity sources.
func VerifiedURI(state *tls.ConnectionState) (string, error) {
	if state == nil || state.Version < tls.VersionTLS13 || !state.HandshakeComplete || len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return "", ErrUnauthorized
	}
	leaf := state.PeerCertificates[0]
	if leaf == nil || len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return "", ErrUnauthorized
	}
	now := time.Now()
	for _, chain := range state.VerifiedChains {
		if len(chain) == 0 || !leaf.Equal(chain[0]) {
			continue
		}
		good := true
		for _, cert := range chain {
			if cert == nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				good = false
				break
			}
		}
		if good {
			uri := leaf.URIs[0].String()
			if !ValidWorkloadURI(uri) {
				return "", ErrUnauthorized
			}
			return uri, nil
		}
	}
	return "", ErrUnauthorized
}

// Bearer extracts and validates a single Bearer credential from Authorization header/metadata values.
func Bearer(values []string) (string, error) {
	if len(values) != 1 {
		return "", ErrUnauthorized
	}
	tok := httpx.ExtractBearerHeader(values[0])
	if !ValidToken(tok) {
		return "", ErrUnauthorized
	}
	return tok, nil
}

// ValidToken checks bearer syntax and size only. It never authenticates a subject.
func ValidToken(token string) bool {
	if len(token) == 0 || len(token) > MaxTokenBytes {
		return false
	}
	for _, ch := range token {
		if ch <= 32 || ch > 126 || ch == ',' {
			return false
		}
	}
	return true
}
