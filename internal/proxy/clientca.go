package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// ClientCAReloadEvery is how often the client CA file is read again to see whether it changed (a mounted Secret is swapped by a symlink,
// so the new bundle is picked up without a restart).
const ClientCAReloadEvery = time.Minute

// ClientCAs is the bundle of CAs the server verifies client certificates against (TLS_CLIENT_CA_PATH). It is public material: with it a
// client that presents a certificate must present one the bundle signed (VerifyClientCertIfGiven), and a client that presents none is
// served as before. What a verified certificate is worth (the address from CF-Connecting-IP) is decided by CLIENT_IP_TRUST, not here.
type ClientCAs struct {
	path string

	mu   sync.RWMutex
	raw  []byte
	pool *x509.CertPool
}

// LoadClientCAs reads the bundle at path; an unreadable file or one with no certificate is an error (a wrong file must stop the proxy at
// start, not leave it silently without the check).
func LoadClientCAs(path string) (*ClientCAs, error) {
	c := &ClientCAs{path: path}
	if _, err := c.reload(); err != nil {
		return nil, err
	}
	return c, nil
}

// reload reads the file again and swaps the pool when the content changed. On any error the previous pool stays.
func (c *ClientCAs) reload() (bool, error) {
	raw, err := os.ReadFile(c.path)
	if err != nil {
		return false, fmt.Errorf("read the client CA bundle: %w", err)
	}
	c.mu.RLock()
	same := c.pool != nil && bytes.Equal(raw, c.raw)
	c.mu.RUnlock()
	if same {
		return false, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return false, errors.New("the client CA bundle has no certificate")
	}
	c.mu.Lock()
	c.raw, c.pool = raw, pool
	c.mu.Unlock()
	return true, nil
}

// Pool is the current bundle.
func (c *ClientCAs) Pool() *x509.CertPool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.pool
}

// Run re-reads the file every interval until ctx ends. onReload is told about every change that was applied and every failure to read
// (the old bundle stays in use then); either may be nil.
func (c *ClientCAs) Run(ctx context.Context, interval time.Duration, onReload func(changed bool, err error)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			changed, err := c.reload()
			if onReload != nil && (changed || err != nil) {
				onReload(changed, err)
			}
		}
	}
}

// Apply makes base ask for a client certificate and verify it against the current bundle: VerifyClientCertIfGiven, so a client with no
// certificate (a direct visitor) still connects, and one with a certificate the bundle does not vouch for does not. The bundle is read per
// connection, so a reload takes effect for the next handshake. A nil c leaves base as it is.
func (c *ClientCAs) Apply(base *tls.Config) *tls.Config {
	if c == nil {
		return base
	}
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		cfg := base.Clone()
		cfg.GetConfigForClient = nil
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
		cfg.ClientCAs = c.Pool()
		return cfg, nil
	}
	return base
}
