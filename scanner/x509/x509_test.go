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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

func selfSigned(t *testing.T, serial *big.Int) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "test.example"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(0, 0).Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestCertificateComponentStatesSerialNumber(t *testing.T) {
	serial, _ := new(big.Int).SetString("0a1b2c3d4e5f", 16)
	certs, err := ParseCertificatesToX509CertificateWithMetadata(selfSigned(t, serial), "/etc/ssl/test.pem")
	if err != nil || len(certs) != 1 {
		t.Fatalf("parse: %v (%d certificates)", err, len(certs))
	}
	components, _, err := GenerateCdxComponents(certs[0])
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, c := range *components {
		if c.CryptoProperties == nil || c.CryptoProperties.AssetType != cdx.CryptoAssetTypeCertificate {
			continue
		}
		found = true
		if got := c.CryptoProperties.CertificateProperties.SerialNumber; got != "A1B2C3D4E5F" {
			t.Errorf("serialNumber = %q, want %q", got, "A1B2C3D4E5F")
		}
	}
	if !found {
		t.Fatal("no certificate component")
	}
}

func TestSerialNumberHexWithoutSerial(t *testing.T) {
	if got := serialNumberHex(nil); got != "" {
		t.Errorf("nil certificate: %q", got)
	}
	if got := serialNumberHex(&x509.Certificate{}); got != "" {
		t.Errorf("no serial: %q", got)
	}
}
