// Copyright 2024 PQCA
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package x509

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	goerrors "errors"
	"fmt"
	"slices"

	"github.com/cbomkit/cbomkit-theia/scanner/cryptography"
	"github.com/cbomkit/cbomkit-theia/scanner/errors"
	"github.com/cbomkit/cbomkit-theia/scanner/key"
)

// ParseCertificates decodes a DER sequence and describes each certificate it contains.
// Rejected findings are returned separately from failures to decode the sequence.
func ParseCertificates(der []byte, path string) (certificates []cryptography.Certificate, rejected []error, err error) {
	parsed, err := x509.ParseCertificates(der)
	if err != nil {
		return nil, nil, err
	}

	certificates, rejected = DescribeCertificates(parsed, path)
	return certificates, rejected, nil
}

// DescribeCertificates extracts findings and reports errors for individual certificates.
func DescribeCertificates(parsed []*x509.Certificate, path string) (certificates []cryptography.Certificate, rejected []error) {
	certificates = make([]cryptography.Certificate, 0, len(parsed))
	for _, cert := range parsed {
		finding, err := describeCertificate(cert, path)
		if err != nil {
			rejected = append(rejected, err)
			continue
		}
		certificates = append(certificates, finding)
	}
	return certificates, rejected
}

func describeCertificate(cert *x509.Certificate, path string) (cryptography.Certificate, error) {
	if cert == nil {
		return cryptography.Certificate{}, fmt.Errorf("certificate is nil")
	}

	// Inspect the signature and key independently, including support for unknown OIDs.
	signature, err := certificateSignature(cert)
	if err != nil {
		return cryptography.Certificate{}, err
	}
	keyAlgorithm, err := publicKeyAlgorithm(cert)
	if err != nil {
		return cryptography.Certificate{}, err
	}

	// Fall back to SubjectPublicKeyInfo when the standard library cannot identify the key.
	publicKey, err := key.DescribeKey(cert.PublicKey)
	if goerrors.Is(err, errors.ErrUnknownKeyAlgorithm) {
		publicKey, err = publicKeyFromDER(cert)
	}
	if err != nil {
		return cryptography.Certificate{}, err
	}

	// Attach the subject key's observed parameters to its own algorithm.
	keyAlgorithm.KeyLengthBits = publicKey.Algorithm.KeyLengthBits
	if publicKey.Algorithm.Curve != "" {
		keyAlgorithm.Curve = publicKey.Algorithm.Curve
	}

	// Record the signing key's parameters where the certificate itself shows them.
	signature = withSigningKey(signature, cert, keyAlgorithm)

	// Resolve names for certificates that put the subject or issuer in other DN attributes.
	return cryptography.Certificate{
		Path:         path,
		Format:       "X.509",
		Subject:      commonNameOrDistinguishedName(cert.Subject),
		Issuer:       commonNameOrDistinguishedName(cert.Issuer),
		NotBefore:    cert.NotBefore,
		NotAfter:     cert.NotAfter,
		Signature:    signature,
		KeyAlgorithm: keyAlgorithm,
		PublicKey:    *publicKey,
	}, nil
}

// withSigningKey adds the size, and for ECDSA the curve, of the key that signed the certificate
// when they can be observed without the issuer's certificate. A certificate whose signature
// verifies with its own key was signed by that key. An RSA signature is as long as the signing
// key's modulus. Anything else leaves the signature as it was.
func withSigningKey(signature cryptography.Algorithm, cert *x509.Certificate, subjectKey cryptography.Algorithm) cryptography.Algorithm {
	rsaSignature := isRSASignature(cert.SignatureAlgorithm)
	if !rsaSignature && !isECDSASignature(cert.SignatureAlgorithm) {
		return signature
	}

	// Subject equal to issuer is not enough: a CA can issue a certificate under its own name.
	// CheckSignatureFrom is not used because it refuses a self-signed certificate without CA:TRUE.
	if cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil {
		signature.KeyLengthBits = subjectKey.KeyLengthBits
		signature.Curve = subjectKey.Curve
		return signature
	}

	if rsaSignature && len(cert.Signature) > 0 {
		signature.KeyLengthBits = len(cert.Signature) * 8
	}
	return signature
}

func isRSASignature(algorithm x509.SignatureAlgorithm) bool {
	switch algorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA,
		x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
		return true
	}
	return false
}

func isECDSASignature(algorithm x509.SignatureAlgorithm) bool {
	switch algorithm {
	case x509.ECDSAWithSHA1, x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		return true
	}
	return false
}

func commonNameOrDistinguishedName(name pkix.Name) string {
	if name.CommonName != "" {
		return name.CommonName
	}
	return name.String()
}

func certificateSignature(cert *x509.Certificate) (cryptography.Algorithm, error) {
	// Use the scheme identified by crypto/x509, including the distinct RSA-PSS parameter sets.
	if cert.SignatureAlgorithm == x509.PureEd25519 {
		return ed25519Algorithm(), nil
	}
	name := cert.SignatureAlgorithm.String()
	lookupName := name
	if cert.SignatureAlgorithm == x509.MD2WithRSA {
		lookupName = "MD2-RSA"
	}
	if algorithm, ok := cryptography.LookupSignatureByName(lookupName); ok {
		algorithm.Name = name
		return algorithm, nil
	}

	// Read the signature identifier and value for algorithms decoded without a known scheme.
	identifier, signatureValue, err := readCertificateSignature(cert)
	if err != nil {
		return cryptography.Algorithm{}, fmt.Errorf("%w: %v", errors.ErrX509UnknownAlgorithm, err)
	}

	// Use the registered definition when available and preserve the OID otherwise.
	oid := identifier.Algorithm.String()
	if algorithm, found := lookupSignatureAlgorithm(oid); found {
		if err := validateSignature(algorithm, identifier, signatureValue.BitLength); err != nil {
			return cryptography.Algorithm{}, fmt.Errorf("%w: %v", errors.ErrX509UnknownAlgorithm, err)
		}
		return algorithm, nil
	}
	return cryptography.Algorithm{
		Name:      oid,
		OID:       oid,
		Primitive: cryptography.Signature,
		Functions: []cryptography.Function{cryptography.Sign},
	}, nil
}

// publicKeyAlgorithm describes the algorithm corresponding to the certificate key.
func publicKeyAlgorithm(cert *x509.Certificate) (cryptography.Algorithm, error) {
	switch cert.PublicKeyAlgorithm {
	case x509.RSA:
		keyUsage := cert.KeyUsage
		// If the Key Usage extension is present, includes a signature usage,
		// and does not include "KeyEncipherment", we conclude it is a signature-only RSA key.
		if keyUsage != 0 &&
			(keyUsage&x509.KeyUsageDigitalSignature+
				keyUsage&x509.KeyUsageCRLSign+
				keyUsage&x509.KeyUsageCertSign > 0) &&
			(keyUsage&x509.KeyUsageKeyEncipherment == 0) {
			return signingPrimitive("RSA"), nil

		}
		return rsaEncryptionAlgorithm(), nil
	case x509.DSA:
		return signingPrimitive("DSA"), nil
	case x509.ECDSA:
		return signingPrimitive("ECDSA"), nil
	case x509.Ed25519:
		return ed25519Algorithm(), nil
	default:
		// Resolve algorithms outside the cases above from the certificate's public key info.
		algorithm, err := resolvePublicKeyAlgorithm(cert)
		if err != nil {
			return cryptography.Algorithm{}, fmt.Errorf("%w: %v", errors.ErrX509UnknownAlgorithm, err)
		}

		return algorithm, nil
	}
}

// The outer structure of an X.509 certificate, see: https://datatracker.ietf.org/doc/html/rfc5280#section-4.1
type certificate struct {
	TBSCertificate     asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	SignatureValue     asn1.BitString
}

// The structure of the public key in an X.509 certificate, see: https://datatracker.ietf.org/doc/html/rfc5280#section-4.1
type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

func readCertificateSignature(cert *x509.Certificate) (pkix.AlgorithmIdentifier, asn1.BitString, error) {
	var envelope certificate
	if _, err := asn1.Unmarshal(cert.Raw, &envelope); err != nil {
		return pkix.AlgorithmIdentifier{}, asn1.BitString{}, err
	}
	return envelope.SignatureAlgorithm, envelope.SignatureValue, nil
}

func readSubjectPublicKeyInfo(cert *x509.Certificate) (subjectPublicKeyInfo, error) {
	var publicKeyInfo subjectPublicKeyInfo
	if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &publicKeyInfo); err != nil {
		return subjectPublicKeyInfo{}, err
	}
	return publicKeyInfo, nil
}

func lookupSignatureAlgorithm(oid string) (cryptography.Algorithm, bool) {
	algorithm, ok := cryptography.LookupAlgorithm(oid)
	return algorithm, ok && algorithm.Primitive == cryptography.Signature
}

func validateParameters(algorithm cryptography.Algorithm, identifier pkix.AlgorithmIdentifier) error {
	if algorithm.ParametersMustBeAbsent && len(identifier.Parameters.FullBytes) != 0 {
		return fmt.Errorf("%s algorithm identifier has parameters, expected none", algorithm.Name)
	}
	return nil
}

func validateSignature(algorithm cryptography.Algorithm, identifier pkix.AlgorithmIdentifier, bitLength int) error {
	// Check the encoding of the signature algorithm identifier first.
	if err := validateParameters(algorithm, identifier); err != nil {
		return err
	}

	// Check the exact bit length when the definition specifies a size.
	if expectedBits := algorithm.SignatureBytes * 8; expectedBits != 0 && bitLength != expectedBits {
		return fmt.Errorf("%s signature is %d bits, expected %d bits", algorithm.Name, bitLength, expectedBits)
	}
	return nil
}

// Resolve the public-key OID and apply any validation rules from its definition.
func resolvePublicKeyAlgorithm(cert *x509.Certificate) (cryptography.Algorithm, error) {
	// Read the public-key identifier and bit string from the certificate.
	publicKeyInfo, err := readSubjectPublicKeyInfo(cert)
	if err != nil {
		return cryptography.Algorithm{}, err
	}

	// Resolve known key encodings, including key encapsulation algorithms.
	oid := publicKeyInfo.Algorithm.Algorithm.String()
	algorithm, found := cryptography.LookupPublicKeyAlgorithm(oid)
	if !found {
		return publicKeyAlgorithmFromOID(oid), nil
	}

	// Check the parameters and any fixed key size specified by the definition.
	if err := validateParameters(algorithm, publicKeyInfo.Algorithm); err != nil {
		return cryptography.Algorithm{}, err
	}
	if publicKeyInfo.PublicKey.BitLength != algorithm.PublicKeyBytes*8 {
		size := (publicKeyInfo.PublicKey.BitLength + 7) / 8
		return cryptography.Algorithm{}, fmt.Errorf("%s public key is %d bytes, expected %d", algorithm.Name, size, algorithm.PublicKeyBytes)
	}
	return algorithm, nil
}

// publicKeyFromDER describes the key from the certificate's SubjectPublicKeyInfo.
func publicKeyFromDER(cert *x509.Certificate) (*cryptography.Key, error) {
	// Resolve the OID before describing the key.
	algorithm, err := resolvePublicKeyAlgorithm(cert)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errors.ErrUnknownKeyAlgorithm, err)
	}

	// Describe the key using its OID, encoded bytes, and any registered size.
	material := &cryptography.Key{
		Algorithm: algorithm,
		PublicDER: slices.Clone(cert.RawSubjectPublicKeyInfo),
	}
	if algorithm.PublicKeyBytes > 0 {
		material.SizeBits = new(algorithm.PublicKeyBytes * 8)
	}
	return material, nil
}

func signingPrimitive(name string) cryptography.Algorithm {
	algorithm, _ := cryptography.LookupSignatureByName(name)
	return algorithm
}

func rsaEncryptionAlgorithm() cryptography.Algorithm {
	algorithm := signingPrimitive("RSA")
	algorithm.Primitive = cryptography.PublicKeyEncryption
	algorithm.Functions = []cryptography.Function{cryptography.Encapsulate, cryptography.Decapsulate, cryptography.Sign}
	return algorithm
}

func ed25519Algorithm() cryptography.Algorithm {
	algorithm, _ := lookupSignatureAlgorithm("1.3.101.112")
	algorithm.Functions = []cryptography.Function{cryptography.Sign}
	return algorithm
}

// An unrecognized key algorithm can be identified by OID even when its function is unknown.
func publicKeyAlgorithmFromOID(oid string) cryptography.Algorithm {
	return cryptography.Algorithm{Name: oid, OID: oid}
}
