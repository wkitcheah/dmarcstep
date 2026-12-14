package records

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"strings"
)

// DKIM is a parsed DKIM selector record.
type DKIM struct {
	Raw      string
	KeyType  string // k=, default "rsa"
	Revoked  bool   // p= present but empty: the key was withdrawn
	TestMode bool   // t=y
	Bits     int    // RSA modulus size; 0 when unknown or not RSA
	Errors   []string
}

// IsDKIM reports whether raw looks like a DKIM key record.
func IsDKIM(raw string) bool {
	t := strings.ToLower(raw)
	return strings.Contains(t, "v=dkim1") || strings.Contains(strings.ReplaceAll(t, " ", ""), ";p=") || strings.HasPrefix(strings.TrimSpace(t), "p=")
}

// ParseDKIM parses a key record and measures the RSA key size.
func ParseDKIM(raw string) DKIM {
	d := DKIM{Raw: raw, KeyType: "rsa"}
	tags := map[string]string{}
	for _, part := range strings.Split(raw, ";") {
		if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
			tags[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	if k := strings.ToLower(tags["k"]); k != "" {
		d.KeyType = k
	}
	for _, f := range strings.Split(tags["t"], ":") {
		if strings.EqualFold(strings.TrimSpace(f), "y") {
			d.TestMode = true
		}
	}
	p, hasP := tags["p"]
	p = strings.Join(strings.Fields(p), "")
	switch {
	case !hasP:
		d.Errors = append(d.Errors, "missing p= tag")
	case p == "":
		d.Revoked = true
	case d.KeyType == "rsa":
		der, err := base64.StdEncoding.DecodeString(p)
		if err != nil {
			d.Errors = append(d.Errors, "p= is not valid base64")
			break
		}
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			d.Errors = append(d.Errors, "p= is not a valid public key")
			break
		}
		if rk, ok := pub.(*rsa.PublicKey); ok {
			d.Bits = rk.N.BitLen()
		}
	}
	return d
}
