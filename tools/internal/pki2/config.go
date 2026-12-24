package pki2

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
)

// DefaultRuntimeConfigPath is the immutable PKI 2.0 runtime configuration installed in RootFS.
const DefaultRuntimeConfigPath = "/usr/share/olg/pki2/config.json"

// DefaultOperationalRootsPath is the optional pinned operational root CA bundle installed in RootFS.
// When present, operational certificates must chain to this bundle rather than birth.ca.
const DefaultOperationalRootsPath = "/usr/share/olg/pki2/operational_roots.ca"

// PKI2Config represents the immutable PKI 2.0 operational configuration.
// Legacy/disabled runtime modes are not supported; PKI 2.0 is always enforced.
type PKI2Config struct {
	ESTURL      string      `json:"est_url"`
	CDSURL      string      `json:"cds_url,omitempty"`
	Environment Environment `json:"environment,omitempty"`
}

type rawPKI2Config struct {
	ESTURL      *string `json:"est_url"`
	CDSURL      *string `json:"cds_url"`
	Environment *string `json:"environment"`
}

// ValidateCDSBaseURL validates and normalizes a build-configured CDS base URL.
// Contract: cds_url must be https://<host[:port]>[/<path>] with no embedded credentials,
// query string, or fragment (normalized without trailing slash).
func ValidateCDSBaseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("cds_url cannot be empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || strings.TrimSpace(u.Hostname()) == "" {
		return "", fmt.Errorf("invalid cds_url %q (must be https://<host[:port]>/<path>)", trimmed)
	}
	if u.User != nil {
		return "", fmt.Errorf("invalid cds_url %q (embedded credentials not permitted)", trimmed)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("invalid cds_url %q (query/fragment not permitted)", trimmed)
	}
	u.Scheme = "https"
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String(), nil
}

// ValidateESTBaseURL validates and normalizes an RFC 7030 EST base URL.
// Contract: est_url must be https://<host[:port]>/.well-known/est (with optional trailing slash,
// normalized without trailing slash, and no query or fragment).
func ValidateESTBaseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("est_url cannot be empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || strings.TrimSpace(u.Host) == "" {
		return "", fmt.Errorf("invalid est_url %q (must be https://<host>/.well-known/est)", trimmed)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("invalid est_url %q (query/fragment not permitted)", trimmed)
	}
	normPath := strings.TrimRight(u.Path, "/")
	if normPath != "/.well-known/est" {
		return "", fmt.Errorf("invalid est_url %q (path must be /.well-known/est)", trimmed)
	}
	u.Scheme = "https"
	u.Path = normPath
	return u.String(), nil
}

// LoadPKI2Config strictly loads and validates the immutable PKI 2.0 JSON configuration.
// Missing, malformed, symlinked, or incomplete configs always return an error (fail closed).
func LoadPKI2Config(path string) (*PKI2Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("pki2: runtime config path is required")
	}

	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("pki2: stat runtime config %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("pki2: runtime config %q must be a regular file", path)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pki2: read runtime config %q: %w", path, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("pki2: runtime config %q is empty", path)
	}
	if err := checkJSONNoDuplicateKeys(data); err != nil {
		return nil, fmt.Errorf("pki2: runtime config %q JSON error: %w", path, err)
	}

	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return nil, fmt.Errorf("pki2: parse runtime config %q: %w", path, err)
	}
	for k, v := range rawMap {
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return nil, fmt.Errorf("pki2: runtime config %q field %q cannot be null", path, k)
		}
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var raw rawPKI2Config
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("pki2: parse runtime config %q: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("pki2: runtime config %q contains trailing JSON data", path)
	}

	if raw.ESTURL == nil {
		return nil, fmt.Errorf("pki2: runtime config %q missing required \"est_url\" field", path)
	}
	normURL, err := ValidateESTBaseURL(*raw.ESTURL)
	if err != nil {
		return nil, fmt.Errorf("pki2: runtime config %q: %w", path, err)
	}

	cfg := &PKI2Config{
		ESTURL: normURL,
	}

	if raw.CDSURL != nil {
		normCDS, err := ValidateCDSBaseURL(*raw.CDSURL)
		if err != nil {
			return nil, fmt.Errorf("pki2: runtime config %q: %w", path, err)
		}
		cfg.CDSURL = normCDS
	}

	if raw.Environment != nil {
		trimmedEnv := strings.TrimSpace(*raw.Environment)
		if trimmedEnv == "" {
			return nil, fmt.Errorf("pki2: runtime config %q has empty \"environment\"", path)
		}
		parsedEnv, err := ParseEnvironment(trimmedEnv)
		if err != nil {
			return nil, fmt.Errorf("pki2: runtime config %q: %w", path, err)
		}
		cfg.Environment = parsedEnv
	}

	return cfg, nil
}

func loadPinnedOperationalTrust(operationalCAPath string, env Environment) (*TrustBundle, error) {
	if p := strings.TrimSpace(operationalCAPath); p != "" {
		trust, err := LoadCABundle(p, env)
		if err != nil {
			return nil, fmt.Errorf("load operational CA bundle %q: %w", p, err)
		}
		return trust, nil
	}
	if _, err := os.Stat(DefaultOperationalRootsPath); err == nil {
		trust, err := LoadCABundle(DefaultOperationalRootsPath, env)
		if err != nil {
			return nil, fmt.Errorf("load operational CA bundle %q: %w", DefaultOperationalRootsPath, err)
		}
		return trust, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("stat operational CA bundle %q: %w", DefaultOperationalRootsPath, err)
	}
	return nil, nil
}

func buildTrustBundleFromCerts(env Environment, groups ...[]*x509.Certificate) (*TrustBundle, error) {
	if env != "" {
		parsedEnv, err := ParseEnvironment(string(env))
		if err != nil {
			return nil, err
		}
		env = parsedEnv
	}
	pool := x509.NewCertPool()
	var certs []*x509.Certificate
	var fps []string
	for _, group := range groups {
		for _, c := range group {
			if c == nil || !isTrustedCACert(c) {
				continue
			}
			pool.AddCert(c)
			certs = append(certs, c)
			sum := sha256.Sum256(c.Raw)
			fps = append(fps, hex.EncodeToString(sum[:]))
		}
	}
	if len(certs) == 0 {
		return nil, errors.New("no valid CA certificates available for operational trust")
	}
	return &TrustBundle{
		Environment:  env,
		Certificates: certs,
		Pool:         pool,
		Fingerprints: fps,
	}, nil
}
