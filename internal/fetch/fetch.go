// Package fetch retrieves Agent Cards and key sets over HTTPS with defensive
// limits. Card and key URLs are attacker-influenced input, so the client:
//
//   - requires https unless explicitly allowed
//   - caps response size and total time
//   - follows at most 3 redirects, same host only, never downgrading scheme
//   - optionally refuses loopback, private, link-local and other internal
//     addresses (used for signer-supplied URLs such as "jku")
package fetch

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

// WellKnownPath is where A2A agents publish their card.
const WellKnownPath = "/.well-known/agent-card.json"

// Options configures a Client.
type Options struct {
	Timeout      time.Duration
	MaxBytes     int64
	AllowHTTP    bool
	BlockPrivate bool
	UserAgent    string
	// TLSConfig overrides the TLS settings (tests use it to trust a local CA).
	TLSConfig *tls.Config
}

// Client fetches documents.
type Client struct {
	opts Options
	http *http.Client
}

// ErrBlockedAddress is returned when BlockPrivate refuses a destination.
var ErrBlockedAddress = errors.New("fetch: destination address is not publicly routable")

// New builds a Client.
func New(o Options) *Client {
	if o.Timeout == 0 {
		o.Timeout = 10 * time.Second
	}
	if o.MaxBytes == 0 {
		o.MaxBytes = 1 << 20
	}
	if o.UserAgent == "" {
		o.UserAgent = "peerward"
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyFromEnvironment
	if o.TLSConfig != nil {
		tr.TLSClientConfig = o.TLSConfig
	}
	if o.BlockPrivate && !proxyConfigured() {
		// Without a proxy we can check the address actually dialled, which
		// also defeats DNS rebinding between check and connect.
		dialer.Control = func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip, err := netip.ParseAddr(host)
			if err != nil || !IsPublic(ip) {
				return ErrBlockedAddress
			}
			return nil
		}
	}
	tr.DialContext = dialer.DialContext
	c := &Client{opts: o}
	c.http = &http.Client{
		Transport: tr,
		Timeout:   o.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("fetch: too many redirects")
			}
			first := via[0].URL
			if req.URL.Hostname() != first.Hostname() {
				return fmt.Errorf("fetch: refusing cross-host redirect to %s", req.URL.Host)
			}
			if first.Scheme == "https" && req.URL.Scheme != "https" {
				return errors.New("fetch: refusing https to http redirect")
			}
			return nil
		},
	}
	return c
}

func proxyConfigured() bool {
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if os.Getenv(k) != "" {
			return true
		}
	}
	return false
}

// IsPublic reports whether ip is a globally routable unicast address.
func IsPublic(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
	netip.MustParsePrefix("0.0.0.0/8"),     // "this network"
	netip.MustParsePrefix("240.0.0.0/4"),   // reserved
	netip.MustParsePrefix("64:ff9b::/96"),  // NAT64 can reach internal v4
	netip.MustParsePrefix("2001:db8::/32"), // documentation
	netip.MustParsePrefix("fc00::/7"),      // ULA (also IsPrivate)
}

// Get fetches rawURL and returns the body and the final URL.
func (c *Client) Get(ctx context.Context, rawURL string) ([]byte, string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, "", fmt.Errorf("fetch: %w", err)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !c.opts.AllowHTTP {
			return nil, "", fmt.Errorf("fetch: refusing plain http URL %s (use --allow-http)", rawURL)
		}
	default:
		return nil, "", fmt.Errorf("fetch: unsupported URL scheme %q", u.Scheme)
	}
	if u.User != nil {
		return nil, "", errors.New("fetch: URLs with embedded credentials are not allowed")
	}
	if c.opts.BlockPrivate {
		if err := checkHost(ctx, u.Hostname()); err != nil {
			return nil, "", err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.opts.UserAgent)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("fetch %s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("fetch %s: HTTP %d", rawURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.opts.MaxBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("fetch %s: %w", rawURL, err)
	}
	if int64(len(body)) > c.opts.MaxBytes {
		return nil, "", fmt.Errorf("fetch %s: response larger than %d bytes", rawURL, c.opts.MaxBytes)
	}
	return body, resp.Request.URL.String(), nil
}

func checkHost(ctx context.Context, host string) error {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".internal") ||
		strings.HasSuffix(h, ".local") {
		return ErrBlockedAddress
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		if !IsPublic(ip) {
			return ErrBlockedAddress
		}
		return nil
	}
	if proxyConfigured() {
		// The proxy resolves the name; local DNS may not even work.
		return nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
	if err != nil {
		return fmt.Errorf("fetch: resolve %s: %w", h, err)
	}
	for _, a := range addrs {
		if !IsPublic(a) {
			return ErrBlockedAddress
		}
	}
	return nil
}

// CardURL turns a target (URL or bare host) into the card URL. A URL with an
// empty path gets the well-known path appended.
func CardURL(target string) (string, error) {
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil {
		return "", err
	}
	if u.Host == "" {
		return "", fmt.Errorf("not a URL or host: %q", target)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = WellKnownPath
	}
	return u.String(), nil
}

// IsURL reports whether s looks like an http(s) URL.
func IsURL(s string) bool {
	return strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://")
}
