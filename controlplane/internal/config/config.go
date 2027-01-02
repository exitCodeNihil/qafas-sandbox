// Package config reads flags with environment-variable fallback (docs/deployment.md).
package config

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/exitCodeNihil/qafas-sandbox/controlplane/internal/events"
)

type Config struct {
	Listen      string
	DB          string
	AdminToken  string
	HostToken   string
	TokenSecret string

	RetentionDays int               // v2: SBX_RETENTION_DAYS, 0 disables the sweeper
	OTLPURL       string            // v2: SBX_OTLP_URL, push disabled when empty
	OTLPHeaders   map[string]string // v2: SBX_OTLP_HEADERS, "K1=V1,K2=V2"

	CAFile      string // v2: SBX_CA_FILE, CA bundle qafas certificates are verified against
	TLSInsecure bool   // v2: SBX_TLS_INSECURE=1, skip verification entirely (dev only)

	// SBX_TLS_CERT / SBX_TLS_KEY: serve HTTPS with this PEM pair; both or neither.
	TLSCert string
	TLSKey  string

	PreviewListen string // SBX_PREVIEW_LISTEN
	PreviewURL    string // SBX_PREVIEW_URL, derived from each request when empty

	// v5 (docs/protocol.md §3a "v5 sizes and limits").
	Sizes         map[string]events.SandboxLimits // SBX_SIZES: JSON table, replaces events.DefaultSizes() wholesale
	OvercommitCPU float64                         // SBX_OVERCOMMIT_CPU, default 1.0
	OvercommitMem float64                         // SBX_OVERCOMMIT_MEM, default 1.0

	JoinTTL time.Duration // SBX_JOIN_TTL_SECS, default 3600
}

// env returns the environment value for key, or def if unset/empty.
func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// Load parses flags (with env fallback for defaults) from args (excluding argv[0]).
func Load(args []string) (*Config, error) {
	fs := flag.NewFlagSet("controlplane", flag.ContinueOnError)
	cfg := &Config{}
	fs.StringVar(&cfg.Listen, "listen", env("SBX_LISTEN", ":7800"), "listen address")
	fs.StringVar(&cfg.DB, "db", env("SBX_DB", "sandbox.db"), "sqlite database path")
	fs.StringVar(&cfg.AdminToken, "admin-token", env("SBX_ADMIN_TOKEN", ""), "admin bearer token")
	fs.StringVar(&cfg.HostToken, "host-token", env("SBX_HOST_TOKEN", ""), "host bearer token")
	fs.StringVar(&cfg.TokenSecret, "token-secret", env("SBX_TOKEN_SECRET", ""), "HMAC secret for scoped sandbox tokens")
	retentionStr := fs.String("retention-days", env("SBX_RETENTION_DAYS", "30"), "days of events to retain (0 disables the sweeper)")
	fs.StringVar(&cfg.OTLPURL, "otlp-url", env("SBX_OTLP_URL", ""), "OTLP/HTTP collector URL to push session traces to (empty disables push)")
	headersStr := fs.String("otlp-headers", env("SBX_OTLP_HEADERS", ""), `OTLP push headers, "K1=V1,K2=V2"`)
	fs.StringVar(&cfg.CAFile, "ca-file", env("SBX_CA_FILE", ""), "CA bundle to verify qafas TLS certificates against (empty: pin the fingerprint each host registered with)")
	fs.BoolVar(&cfg.TLSInsecure, "tls-insecure", env("SBX_TLS_INSECURE", "") == "1", "do not verify qafas TLS certificates (dev only)")
	fs.StringVar(&cfg.TLSCert, "tls-cert", env("SBX_TLS_CERT", ""), "PEM certificate (chain) to serve HTTPS with; needs -tls-key")
	fs.StringVar(&cfg.TLSKey, "tls-key", env("SBX_TLS_KEY", ""), "PEM private key for -tls-cert")
	fs.StringVar(&cfg.PreviewListen, "preview-listen", env("SBX_PREVIEW_LISTEN", ":7801"), "listen address of the sandbox preview origin")
	fs.StringVar(&cfg.PreviewURL, "preview-url", env("SBX_PREVIEW_URL", ""), "base URL clients reach the preview listener at (empty: request host with the preview port)")
	sizesStr := fs.String("sizes", env("SBX_SIZES", ""), "JSON size table {name:{cpus,mem_mib,disk_mib,pids}}, replaces the compiled default wholesale")
	overcommitCPUStr := fs.String("overcommit-cpu", env("SBX_OVERCOMMIT_CPU", "1.0"), "cpu overcommit factor for placement")
	overcommitMemStr := fs.String("overcommit-mem", env("SBX_OVERCOMMIT_MEM", "1.0"), "memory overcommit factor for placement")
	joinTTLStr := fs.String("join-ttl-secs", env("SBX_JOIN_TTL_SECS", "3600"), "lifetime of a cluster join token in seconds")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	days, err := strconv.Atoi(*retentionStr)
	if err != nil {
		return nil, err
	}
	cfg.RetentionDays = days
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		return nil, fmt.Errorf("SBX_TLS_CERT and SBX_TLS_KEY go together: set both or neither")
	}
	if err := cfg.checkPreview(os.Getenv("SBX_PUBLIC_URL")); err != nil {
		return nil, err
	}
	cfg.OTLPHeaders = parseHeaders(*headersStr)
	secs, err := strconv.ParseUint(*joinTTLStr, 10, 32)
	if err != nil || secs == 0 {
		return nil, fmt.Errorf("SBX_JOIN_TTL_SECS: want a positive number of seconds, got %q", *joinTTLStr)
	}
	cfg.JoinTTL = time.Duration(secs) * time.Second

	cfg.Sizes = events.DefaultSizes()
	if *sizesStr != "" {
		var custom map[string]events.SandboxLimits
		if err := json.Unmarshal([]byte(*sizesStr), &custom); err != nil {
			return nil, fmt.Errorf("SBX_SIZES: %w", err)
		}
		cfg.Sizes = custom
	}
	if cfg.OvercommitCPU, err = strconv.ParseFloat(*overcommitCPUStr, 64); err != nil {
		return nil, fmt.Errorf("SBX_OVERCOMMIT_CPU: %w", err)
	}
	if cfg.OvercommitMem, err = strconv.ParseFloat(*overcommitMemStr, 64); err != nil {
		return nil, fmt.Errorf("SBX_OVERCOMMIT_MEM: %w", err)
	}
	return cfg, nil
}

// checkPreview refuses a preview origin that is also the dashboard's origin.
func (c *Config) checkPreview(publicURL string) error {
	_, port, err := net.SplitHostPort(c.PreviewListen)
	if err != nil {
		return fmt.Errorf("SBX_PREVIEW_LISTEN: %w", err)
	}
	// One port is one browser origin, whatever the bind address.
	if _, mainPort, err := net.SplitHostPort(c.Listen); err == nil {
		a, errA := net.LookupPort("tcp", mainPort)
		b, errB := net.LookupPort("tcp", port)
		if errA == nil && errB == nil && a == b && a != 0 {
			return fmt.Errorf("SBX_PREVIEW_LISTEN %q must not share a port with SBX_LISTEN %q: previews would run on the dashboard's origin", c.PreviewListen, c.Listen)
		}
	}
	if c.PreviewURL == "" {
		return nil
	}
	u, err := url.Parse(c.PreviewURL)
	// Scheme and host must be all of it: no path, query, fragment or userinfo.
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		!strings.EqualFold(u.Scheme+"://"+u.Host, strings.TrimSuffix(c.PreviewURL, "/")) {
		return fmt.Errorf("SBX_PREVIEW_URL: want http(s)://host[:port], got %q", c.PreviewURL)
	}
	c.PreviewURL = u.Scheme + "://" + u.Host
	dashboard := fmt.Errorf("SBX_PREVIEW_URL %q is the dashboard's origin: previews must not run there", c.PreviewURL)
	if p, err := url.Parse(publicURL); err == nil && origin(p) == origin(u) {
		return dashboard
	}
	// Other names for this machine cannot be told apart from another machine here.
	if mainHost, mainPort, err := net.SplitHostPort(c.Listen); err == nil {
		a, errA := net.LookupPort("tcp", mainPort)
		b, errB := net.LookupPort("tcp", urlPort(u))
		host, ip := u.Hostname(), net.ParseIP(u.Hostname())
		local := strings.EqualFold(host, "localhost") || strings.EqualFold(host, mainHost) || ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
		if errA == nil && errB == nil && a == b && local {
			return dashboard
		}
	}
	return nil
}

func urlPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	return map[string]string{"http": "80", "https": "443"}[u.Scheme]
}

func origin(u *url.URL) string {
	return strings.ToLower(u.Scheme + "://" + net.JoinHostPort(u.Hostname(), urlPort(u)))
}

func parseHeaders(s string) map[string]string {
	out := map[string]string{}
	for _, pair := range strings.Split(s, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		if k, v, ok := strings.Cut(pair, "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}
