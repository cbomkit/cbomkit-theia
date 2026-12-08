package certificates

import (
	"strings"

	"github.com/bmatcuk/doublestar/v4"
)

const (
	TrustStorePropertyName  = "theia:trust-store"
	ExcludesOsTrustStoreKey = "exclude_os_trust_store"
)

// These paths are where various Linux distros put their CA trust store(s),
// excluding where an admin would put their own CAs so we don't miss scanning
// them since they're on top of the base image
var osTrustStorePatterns = []string{
	"etc/ssl/certs/**",
	"etc/ssl/cert.pem",
	"etc/ssl/ca-bundle.pem",
	"etc/ssl1.1/**", // Alpine compatibility links to /etc/ssl
	"usr/share/ca-certificates/**",
	"usr/lib/ssl/certs/**",
	"usr/lib/ssl/cert.pem",
	"lib/ssl/certs/**", // merged /usr: /lib is a link to /usr/lib
	"lib/ssl/cert.pem",
	"etc/pki/ca-trust/extracted/**",
	"etc/pki/tls/certs/**",
	"etc/pki/tls/cert.pem",
	"etc/pki/ca-trust/source/ca-bundle.legacy.crt",
	"usr/share/pki/ca-trust-source/**",
	"var/lib/ca-certificates/**",
}

func IsOsTrustStorePath(path string) bool {
	path = strings.TrimLeft(strings.TrimPrefix(path, "./"), "/")
	for _, pattern := range osTrustStorePatterns {
		if matched, _ := doublestar.Match(pattern, path); matched {
			return true
		}
	}
	return false
}
