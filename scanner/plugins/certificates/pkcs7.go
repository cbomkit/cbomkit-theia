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

package certificates

import (
	"encoding/asn1"
	"encoding/pem"

	"github.com/cbomkit/cbomkit-theia/scanner/x509"
	log "github.com/sirupsen/logrus"
	"github.com/smallstep/pkcs7"
	"golang.org/x/crypto/cryptobyte"
	cryptobyteasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// parsePKCS7FromPath reads certificates from a binary or PEM-encoded PKCS#7 file.
func parsePKCS7FromPath(raw []byte, path string) ([]*x509.CertificateWithMetadata, error) {
	// Unwrap PEM if present so both parsers receive the binary container.
	der := raw
	if block, _ := pem.Decode(raw); block != nil {
		der = block.Bytes
	}

	// The standard parser handles the whole set at once, including BER containers.
	pkcs7Object, err := pkcs7.Parse(der)
	if err != nil {
		return parsePKCS7CertificateEntries(der, path, err)
	}
	if pkcs7Object == nil {
		return nil, nil
	}

	// Attach the file location to each certificate from the standard parser.
	certsWithMetadata := make([]*x509.CertificateWithMetadata, 0, len(pkcs7Object.Certificates))
	for _, cert := range pkcs7Object.Certificates {
		certWithMetadata, err := x509.NewX509CertificateWithMetadata(cert, path)
		if err != nil {
			return make([]*x509.CertificateWithMetadata, 0), err
		}
		certsWithMetadata = append(certsWithMetadata, certWithMetadata)
	}

	return certsWithMetadata, nil
}

func parsePKCS7CertificateEntries(der []byte, path string, parseErr error) ([]*x509.CertificateWithMetadata, error) {
	// Read the certificate set from the DER SignedData container.
	entries, ok := readPKCS7CertificateSet(der)
	if !ok {
		return nil, parseErr
	}

	// Use each entry's DER length to advance even when X.509 rejects its contents.
	var certs []*x509.CertificateWithMetadata
	for !entries.Empty() {
		var entry cryptobyte.String
		if !entries.ReadAnyASN1Element(&entry, nil) {
			return nil, parseErr
		}

		parsed, err := x509.ParseCertificatesToX509CertificateWithMetadata(entry, path)
		if err != nil {
			log.WithField("path", path).WithError(err).Warn("Skipping PKCS#7 certificate")
			continue
		}
		certs = append(certs, parsed...)
	}
	return certs, nil
}

// readPKCS7CertificateSet locates the certificate set in a DER SignedData container (RFC 5652, section 5.1).
func readPKCS7CertificateSet(der []byte) (cryptobyte.String, bool) {
	// Read ContentInfo and unwrap its explicitly tagged SignedData value.
	input := cryptobyte.String(der)
	var contentInfo, content, signedData cryptobyte.String
	var contentType asn1.ObjectIdentifier
	tagZero := cryptobyteasn1.Tag(0).ContextSpecific().Constructed()
	if !input.ReadASN1(&contentInfo, cryptobyteasn1.SEQUENCE) || !input.Empty() ||
		!contentInfo.ReadASN1ObjectIdentifier(&contentType) || !contentType.Equal(pkcs7.OIDSignedData) ||
		!contentInfo.ReadASN1(&content, tagZero) || !contentInfo.Empty() ||
		!content.ReadASN1(&signedData, cryptobyteasn1.SEQUENCE) || !content.Empty() {
		return nil, false
	}

	// Read the implicitly tagged certificate set and check the remainder of SignedData.
	var version int
	var certificates cryptobyte.String
	crlsTag := cryptobyteasn1.Tag(1).ContextSpecific().Constructed()
	if !signedData.ReadASN1Integer(&version) || !signedData.SkipASN1(cryptobyteasn1.SET) ||
		!signedData.SkipASN1(cryptobyteasn1.SEQUENCE) || !signedData.ReadASN1(&certificates, tagZero) ||
		certificates.Empty() || !signedData.SkipOptionalASN1(crlsTag) ||
		!signedData.SkipASN1(cryptobyteasn1.SET) || !signedData.Empty() {
		return nil, false
	}
	return certificates, true
}
