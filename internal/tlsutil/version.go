package tlsutil

import (
	"crypto/tls"
	"strings"
)

// ParseMinVersion maps a declarative TLS minVersion ("1.2" or "1.3") to its crypto/tls constant,
// defaulting to TLS 1.2 when unset. Setting "1.3" enforces TLS 1.3 (which negotiates Go's default
// X25519MLKEM768 hybrid post-quantum key exchange).
func ParseMinVersion(v string) uint16 {
	if strings.TrimSpace(v) == "1.3" {
		return tls.VersionTLS13
	}
	return tls.VersionTLS12
}
