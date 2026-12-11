package auth

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// newCookieAEAD derives an AES-256-GCM AEAD from a cookie secret. label prefixes errors (e.g.
// "oidc" or "password").
func newCookieAEAD(secret []byte, label string) (cipher.AEAD, error) {
	if len(bytes.TrimSpace(secret)) < 16 {
		return nil, fmt.Errorf("%s cookieSecretRef must be at least 16 bytes", label)
	}
	key := sha256.Sum256(secret)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("init %s cipher: %w", label, err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init %s gcm: %w", label, err)
	}
	return aead, nil
}

// sealJSON JSON-encodes v and seals it with a random nonce, returning base64url(nonce||ct).
func sealJSON(aead cipher.AEAD, v any, aad []byte) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := aead.Seal(nonce, nonce, plain, aad)
	return base64.RawURLEncoding.EncodeToString(ct), nil
}

// openJSON reverses sealJSON, authenticating with aad and decoding the plaintext into dst.
func openJSON(aead cipher.AEAD, encoded string, aad []byte, dst any) error {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return err
	}
	ns := aead.NonceSize()
	if len(raw) < ns {
		return errors.New("ciphertext too short")
	}
	plain, err := aead.Open(nil, raw[:ns], raw[ns:], aad)
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, dst)
}

// StripSessionCookies removes all reserved Alcatraz session/state cookies before forwarding
// upstream so no sibling passthrough route can leak session cookies across ports.
func StripSessionCookies(r *http.Request) {
	if len(r.Header.Values("Cookie")) == 0 {
		return
	}
	cookies := r.Cookies()
	kept := make([]string, 0, len(cookies))
	for _, c := range cookies {
		switch c.Name {
		case pwdSessionCookie, oidcSessionCookie, oidcStateCookie:
			continue
		}
		if s := c.String(); s != "" {
			kept = append(kept, s)
		}
	}
	r.Header.Del("Cookie")
	if len(kept) > 0 {
		r.Header.Set("Cookie", strings.Join(kept, "; "))
	}
}

// newHTTPSOnlyClient returns an HTTP client that follows at most 5 redirects, all of which must
// stay on https.
func newHTTPSOnlyClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stopped after 5 redirects")
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("refusing redirect to non-https URL")
			}
			return nil
		},
	}
}
