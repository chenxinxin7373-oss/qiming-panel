// Package certdist distributes the panel domain's ACME certificate
// to the Xray nodes that terminate TLS (v0.2 P1, ADR-014).
//
// The problem it solves: the ACME certificate lives in autocert's
// cache (internal/cert), but a TLS inbound (Trojan + TLS,
// Hysteria2) needs certificateFile / keyFile paths Xray can read.
// The distribution chain is:
//
//  1. The Master exports the current certificate from the cache
//     (cert.Manager.ExportPEM) and writes it to
//     <config-dir>/certs/<domain>.crt + .key (WriteFiles, 0600,
//     atomic rename) — the same directory that holds config.json,
//     so the files travel with the node's Xray state and survive a
//     Master restart.
//  2. The desired config references the files by path: absolute on
//     the local server (the Master knows its config dir), relative
//     ("certs/<domain>.crt") on a remote server, where the Agent
//     resolves them against its own config dir at apply time
//     (ResolveCertPaths). A relative path must never reach `xray
//     -test` unrewritten: Xray resolves relative cert paths against
//     the binary's directory, not the config file.
//  3. Remote Agents receive the certificate over the already
//     authenticated Master-Agent channel (agentproto.Command.Certs /
//     PullState.Certs — the same channel already carries REALITY
//     private keys in the desired config, so the trust model does
//     not change) and write it with WriteFiles before applying.
//  4. Renewal: cert.Manager calls its OnChange hook when a new leaf
//     is served; the Master re-exports and marks every TLS inbound
//     pending, so the new certificate is re-applied (locally) or
//     re-pushed (remote) without an operator touching anything.
//
// Scope (ADR-014 §4): exactly one domain — the panel domain. A
// custom domain per inbound is rejected at validation; multi-domain
// support would need a per-inbound certificate source and a mapping
// from inbound to domain, which does not exist yet.
package certdist

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CertDirName is the directory under a node's Xray config dir that
// holds exported certificates.
const CertDirName = "certs"

// CertFileName returns the relative distribution paths for a
// domain's certificate and key, as they appear in a desired config
// for a remote server: "certs/<domain>.crt" and "certs/<domain>.key".
// Forward slashes are used deliberately — the paths travel inside
// JSON to machines that may (in principle) run a different OS, and
// filepath.Join would use the Master's separator.
func CertFileName(domain string) (crt, key string) {
	return CertDirName + "/" + domain + ".crt", CertDirName + "/" + domain + ".key"
}

// CertFilePaths returns the absolute paths for a domain's certificate
// and key under one node's config dir.
func CertFilePaths(configDir, domain string) (crt, key string) {
	crtRel, keyRel := CertFileName(domain)
	return filepath.Join(configDir, filepath.FromSlash(crtRel)),
		filepath.Join(configDir, filepath.FromSlash(keyRel))
}

// Fingerprint is the hex SHA-256 of a PEM blob. It is the change
// detector: the Master re-writes exported files only when the
// fingerprint changed, and the Agent re-writes only when the pushed
// bundle's fingerprint differs from what is on disk.
func Fingerprint(pem []byte) string {
	sum := sha256.Sum256(pem)
	return hex.EncodeToString(sum[:])
}

// WriteFiles writes a domain's certificate + key under
// <configDir>/certs/, atomically (temp file + rename) and with 0600
// permissions — the key is as sensitive as the ACME account key in
// the cache. The directory is created 0700. A write that would not
// change either file is a no-op, so a renewal that re-delivers the
// same certificate does not churn the files (and does not bump
// mtimes an operator might watch).
func WriteFiles(configDir, domain string, certPEM, keyPEM []byte) error {
	if domain == "" {
		return fmt.Errorf("certdist: domain is required")
	}
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return fmt.Errorf("certdist: certificate and key are required for %q", domain)
	}
	dir := filepath.Join(configDir, CertDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	crtPath, keyPath := CertFilePaths(configDir, domain)
	if err := writeFileIfChanged(crtPath, certPEM); err != nil {
		return err
	}
	if err := writeFileIfChanged(keyPath, keyPEM); err != nil {
		return err
	}
	return nil
}

// ReadFiles reads a domain's exported certificate + key back from a
// config dir. It is the change detector's other half (and the test
// helper that proves a round-trip).
func ReadFiles(configDir, domain string) (certPEM, keyPEM []byte, err error) {
	crtPath, keyPath := CertFilePaths(configDir, domain)
	certPEM, err = os.ReadFile(crtPath)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err = os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}
	return certPEM, keyPEM, nil
}

func writeFileIfChanged(path string, data []byte) error {
	if cur, err := os.ReadFile(path); err == nil && string(cur) == string(data) {
		return nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// ResolveCertPaths rewrites the certificateFile / keyFile values in a
// desired config that are relative distribution paths
// ("certs/<domain>.crt") to absolute paths under configDir. Values
// that are already absolute pass through unchanged. The rewrite is
// what makes `xray -test` see real files: it runs at apply time, on
// the merged config, on the node that will run Xray — never on the
// Master for a remote server (the Master does not know the Agent's
// config dir). The input bytes are otherwise untouched in meaning:
// the JSON is re-marshalled, so formatting may change, but the live
// file is written from the rewritten bytes, so a later byte-compare
// against the same rewrite still matches.
func ResolveCertPaths(cfg []byte, configDir string) ([]byte, error) {
	var root map[string]any
	if err := json.Unmarshal(cfg, &root); err != nil {
		return nil, fmt.Errorf("certdist: %w", err)
	}
	inbounds, _ := root["inbounds"].([]any)
	for _, inRaw := range inbounds {
		in, ok := inRaw.(map[string]any)
		if !ok {
			continue
		}
		stream, ok := in["streamSettings"].(map[string]any)
		if !ok {
			continue
		}
		tlsSettings, ok := stream["tlsSettings"].(map[string]any)
		if !ok {
			continue
		}
		certs, ok := tlsSettings["certificates"].([]any)
		if !ok {
			continue
		}
		for _, cRaw := range certs {
			c, ok := cRaw.(map[string]any)
			if !ok {
				continue
			}
			for _, field := range []string{"certificateFile", "keyFile"} {
				if v, ok := c[field].(string); ok && IsRelativeCertPath(v) {
					c[field] = filepath.Join(configDir, filepath.FromSlash(v))
				}
			}
		}
	}
	out, err := json.Marshal(root)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// IsRelativeCertPath reports whether a certificate path is a relative
// distribution path ("certs/...") that still needs resolving against
// a node's config dir.
func IsRelativeCertPath(p string) bool {
	return strings.HasPrefix(p, CertDirName+"/")
}
