package pki2

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
)

var oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
var oidData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type signedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	EncapContentInfo encapsulatedContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
}

type encapsulatedContentInfo struct {
	ContentType asn1.ObjectIdentifier
}

// DecodeBase64Body decodes a Base64-encoded RFC 7030/8951 payload, ignoring
// RFC 4648 whitespace (CR, LF, spaces, tabs).
func DecodeBase64Body(body []byte) ([]byte, error) {
	cleaned := bytes.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		default:
			return r
		}
	}, body)
	if len(cleaned) == 0 {
		return nil, errors.New("pki2: empty base64 payload")
	}
	der, err := base64.StdEncoding.DecodeString(string(cleaned))
	if err != nil {
		return nil, fmt.Errorf("pki2: invalid base64 payload: %w", err)
	}
	if len(der) == 0 {
		return nil, errors.New("pki2: decoded DER payload is empty")
	}
	return der, nil
}

// ParsePKCS7CertsOnly parses a DER-encoded CMS/PKCS#7 SignedData certs-only bundle
// and returns the embedded X.509 certificates.
func ParsePKCS7CertsOnly(der []byte) ([]*x509.Certificate, error) {
	if len(der) == 0 {
		return nil, errors.New("pki2: empty PKCS#7 payload")
	}

	var ci contentInfo
	rest, err := asn1.Unmarshal(der, &ci)
	if err != nil {
		return nil, fmt.Errorf("pki2: parse PKCS#7 ContentInfo: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("pki2: trailing data after PKCS#7 ContentInfo")
	}
	if !ci.ContentType.Equal(oidSignedData) {
		return nil, fmt.Errorf("pki2: unexpected PKCS#7 ContentType %v (expected SignedData)", ci.ContentType)
	}

	var sd signedData
	sdRest, err := asn1.Unmarshal(ci.Content.Bytes, &sd)
	if err != nil {
		return nil, fmt.Errorf("pki2: parse PKCS#7 SignedData: %w", err)
	}
	if len(sdRest) != 0 {
		return nil, errors.New("pki2: trailing data after PKCS#7 SignedData")
	}
	if len(sd.Certificates.Bytes) == 0 {
		return nil, errors.New("pki2: PKCS#7 SignedData contains no certificates")
	}

	certs, err := x509.ParseCertificates(sd.Certificates.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pki2: parse certificates from PKCS#7: %w", err)
	}
	if len(certs) == 0 {
		return nil, errors.New("pki2: no X.509 certificates found in PKCS#7 bundle")
	}
	return certs, nil
}

// EncodePKCS7CertsOnly encodes X.509 certificates into a DER CMS SignedData certs-only bundle.
func EncodePKCS7CertsOnly(certs []*x509.Certificate) ([]byte, error) {
	if len(certs) == 0 {
		return nil, errors.New("pki2: at least one certificate is required")
	}
	var rawCerts []byte
	for _, c := range certs {
		if c == nil {
			return nil, errors.New("pki2: certificate cannot be nil")
		}
		rawCerts = append(rawCerts, c.Raw...)
	}

	emptySet, _ := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSet,
		IsCompound: true,
	})
	sd := signedData{
		Version:          1,
		DigestAlgorithms: asn1.RawValue{FullBytes: emptySet},
		EncapContentInfo: encapsulatedContentInfo{ContentType: oidData},
		Certificates: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      rawCerts,
		},
	}
	sdBytes, err := asn1.Marshal(sd)
	if err != nil {
		return nil, fmt.Errorf("pki2: marshal SignedData: %w", err)
	}
	ci := contentInfo{
		ContentType: oidSignedData,
		Content: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      sdBytes,
		},
	}
	return asn1.Marshal(ci)
}
