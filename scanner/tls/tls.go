// Copyright 2025 PQCA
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

package tls

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/cbomkit/cbomkit-theia/scanner/cryptography"
)

// DescribeCipherSuites looks up recognized suites in name order.
func DescribeCipherSuites(suiteNames []string) []cryptography.CipherSuite {
	if err := loadCipherSuitesDB(); err != nil {
		return nil
	}

	// Use the same ordering regardless of how the caller found the suite names.
	sortedNames := append([]string(nil), suiteNames...)
	sort.Strings(sortedNames)
	suites := make([]cryptography.CipherSuite, 0, len(sortedNames))

	for _, name := range sortedNames {
		entry, ok := cipherSuiteDB.byName[name]
		if !ok {
			continue
		}

		// Describe the suite's identifier bytes and the algorithms they select.
		identifiers := make([]string, 0, 2)
		if entry.HexByte1 != "" && entry.HexByte2 != "" {
			identifiers = append(identifiers, entry.HexByte1, entry.HexByte2)
		}
		suites = append(suites, cryptography.CipherSuite{
			Name:        name,
			Identifiers: identifiers,
			Algorithms:  describeSuiteAlgorithms(entry),
		})
	}
	return suites
}

// --- Embedded cipher suites DB and helpers ---

//go:embed ciphersuites.json
var embeddedCipherSuites []byte

var (
	cipherSuiteOnce sync.Once
	cipherSuiteDB   *cipherDB
	cipherSuiteErr  error
)

type cipherDB struct {
	Ciphersuites  []map[string]cipherSuite `json:"ciphersuites"`
	byName        map[string]*cipherSuite
	byOpenSSLName map[string]string
}

type cipherSuite struct {
	GnuTLSName      string   `json:"gnutls_name"`
	OpenSSLName     string   `json:"openssl_name"`
	HexByte1        string   `json:"hex_byte_1"`
	HexByte2        string   `json:"hex_byte_2"`
	ProtocolVersion string   `json:"protocol_version"`
	KexAlgorithm    string   `json:"kex_algorithm"`
	AuthAlgorithm   string   `json:"auth_algorithm"`
	EncAlgorithm    string   `json:"enc_algorithm"`
	HashAlgorithm   string   `json:"hash_algorithm"`
	Security        string   `json:"security"`
	TLSVersion      []string `json:"tls_version"`
}

func loadCipherSuitesDB() error {
	cipherSuiteOnce.Do(func() {
		if len(embeddedCipherSuites) == 0 {
			cipherSuiteErr = fmt.Errorf("embedded ciphersuites.json is empty")
			return
		}
		db := &cipherDB{}
		if err := json.Unmarshal(embeddedCipherSuites, db); err != nil {
			cipherSuiteErr = err
			return
		}
		db.byName = make(map[string]*cipherSuite)
		db.byOpenSSLName = make(map[string]string)
		for i := range db.Ciphersuites {
			csMap := db.Ciphersuites[i]
			for name, cs := range csMap {
				// Store a copy of the cipher suite with the name as key
				csCopy := cs
				db.byName[name] = &csCopy
				if cs.OpenSSLName != "" {
					upper := strings.ToUpper(strings.TrimSpace(cs.OpenSSLName))
					if upper != "" {
						db.byOpenSSLName[upper] = name
					}
				}
			}
		}
		cipherSuiteDB = db
	})
	return cipherSuiteErr
}

func describeSuiteAlgorithms(suite *cipherSuite) []cryptography.CipherSuiteAlgorithm {
	// Keep the existing emission order and retain every role when a name is shared.
	sources := []struct {
		name string
		role cryptography.CipherSuiteRole
	}{
		{suite.KexAlgorithm, cryptography.CipherSuiteKeyExchange},
		{suite.EncAlgorithm, cryptography.CipherSuiteEncryption},
		{suite.HashAlgorithm, cryptography.CipherSuiteDigest},
		{suite.AuthAlgorithm, cryptography.CipherSuiteAuthentication},
	}
	algorithms := make([]cryptography.CipherSuiteAlgorithm, 0, len(sources))
	byName := make(map[string]int, len(sources))
	for _, source := range sources {
		if source.name == "" || source.name == "-" ||
			(source.role == cryptography.CipherSuiteAuthentication && source.name == "anon") {
			continue
		}
		name := strings.TrimSpace(source.name)
		if index, found := byName[name]; found {
			algorithms[index].Roles = append(algorithms[index].Roles, source.role)
			continue
		}
		byName[name] = len(algorithms)
		algorithms = append(algorithms, cryptography.CipherSuiteAlgorithm{
			Algorithm:  describeAlgorithm(name),
			SourceName: name,
			Roles:      []cryptography.CipherSuiteRole{source.role},
		})
	}
	return algorithms
}

// The cipher-suite database uses these aliases for algorithms and their variants.
var tlsAlgorithmsByName = map[string]cryptography.Algorithm{
	// Key exchange and authentication.
	"DH":    {Family: "FFDH", Variant: "DH"},
	"DHE":   {Family: "FFDH", Variant: "DHE"},
	"ECDH":  {Family: cryptography.FamilyECDH, Variant: "ECDH"},
	"ECDHE": {Family: cryptography.FamilyECDH, Variant: "ECDHE"},
	"SRP":   {Family: "SRP"},

	// Symmetric encryption and authenticated encryption.
	"3DES EDE CBC":      cryptography.NewBlockCipher("DES-EDE3-CBC", cryptography.FamilyTripleDES, 0, cryptography.CBC),
	"AES 128 CBC":       cryptography.NewAES(128, cryptography.CBC),
	"AES 128 CCM":       cryptography.NewAES(128, cryptography.CCM),
	"AES 128 CCM 8":     aesCCM8(128),
	"AES 128 GCM":       cryptography.NewAES(128, cryptography.GCM),
	"AES 256 CBC":       cryptography.NewAES(256, cryptography.CBC),
	"AES 256 CCM":       cryptography.NewAES(256, cryptography.CCM),
	"AES 256 CCM 8":     aesCCM8(256),
	"AES 256 GCM":       cryptography.NewAES(256, cryptography.GCM),
	"ARIA 128 CBC":      {Family: "ARIA", KeyLengthBits: 128, Mode: cryptography.CBC},
	"ARIA 128 GCM":      {Family: "ARIA", KeyLengthBits: 128, Mode: cryptography.GCM},
	"ARIA 256 CBC":      {Family: "ARIA", KeyLengthBits: 256, Mode: cryptography.CBC},
	"ARIA 256 GCM":      {Family: "ARIA", KeyLengthBits: 256, Mode: cryptography.GCM},
	"CAMELLIA 128 CBC":  {Family: "CAMELLIA", KeyLengthBits: 128, Mode: cryptography.CBC},
	"CAMELLIA 128 GCM":  {Family: "CAMELLIA", KeyLengthBits: 128, Mode: cryptography.GCM},
	"CAMELLIA 256 CBC":  {Family: "CAMELLIA", KeyLengthBits: 256, Mode: cryptography.CBC},
	"CAMELLIA 256 GCM":  {Family: "CAMELLIA", KeyLengthBits: 256, Mode: cryptography.GCM},
	"CHACHA20 POLY1305": {Family: cryptography.FamilyChaCha20, Variant: "Poly1305", KeyLengthBits: 256, TagLengthBits: 128},
	"DES CBC":           cryptography.NewBlockCipher("DES-CBC", cryptography.FamilyDES, 56, cryptography.CBC),
	"DES CBC 40":        {Family: cryptography.FamilyDES, KeyLengthBits: 40, Mode: cryptography.CBC},
	"DES40 CBC":         {Family: cryptography.FamilyDES, KeyLengthBits: 40, Mode: cryptography.CBC},
	"IDEA CBC":          {Family: "IDEA", KeyLengthBits: 128, Mode: cryptography.CBC},
	"RC2 CBC 40":        {Family: cryptography.FamilyRC2, KeyLengthBits: 40, Mode: cryptography.CBC},
	"RC4 128":           {Family: cryptography.FamilyRC4, KeyLengthBits: 128},
	"RC4 40":            {Family: cryptography.FamilyRC4, KeyLengthBits: 40},
	"SEED CBC":          {Family: "SEED", KeyLengthBits: 128, Mode: cryptography.CBC},
	"SM4 CCM":           {Family: "SM4", KeyLengthBits: 128, Mode: cryptography.CCM},
	"SM4 GCM":           {Family: "SM4", KeyLengthBits: 128, Mode: cryptography.GCM},
}

var tlsSignatureAliases = map[string]string{
	"RSA":     "RSA",
	"DSS":     "DSA",
	"ECDSA":   "ECDSA",
	"SHA RSA": "SHA1-RSA",
	"SHA DSS": "DSA-SHA1",
}

func lookupTLSAlgorithm(name string) cryptography.Algorithm {
	// Resolve the database's signature and digest labels against shared definitions.
	if signature, found := tlsSignatureAliases[name]; found {
		algorithm, _ := cryptography.LookupSignatureByName(signature)
		return algorithm
	}
	if name == "SHA" {
		name = "SHA1"
	}
	if digest, found := cryptography.LookupDigestByName(name); found {
		return digest
	}

	return tlsAlgorithmsByName[name].Clone()
}

func aesCCM8(keyLengthBits int) cryptography.Algorithm {
	cipher := cryptography.NewAES(keyLengthBits, cryptography.CCM)
	cipher.TagLengthBits = 64
	return cipher
}

func describeAlgorithm(name string) cryptography.Algorithm {
	upper := strings.ToUpper(name)
	algorithm := lookupTLSAlgorithm(upper)

	// Derive the display name and fill in properties from the cipher-suite label.
	algorithm.Name = normalizedAlgoName(upper)
	algorithm.ParameterSet = ""
	algorithm.OID = ""
	switch {
	case strings.HasPrefix(upper, "AES"):
		algorithm.Primitive = cryptography.BlockCipher
		if strings.Contains(upper, "GCM") {
			algorithm.Mode = cryptography.GCM
		} else if strings.Contains(upper, "CBC") {
			algorithm.Mode = cryptography.CBC
		}
	case strings.HasPrefix(upper, "SHA") && (algorithm.Primitive == "" || algorithm.Primitive == cryptography.Hash):
		algorithm.Primitive = cryptography.Hash
		if i := strings.IndexAny(upper, "0123456789"); i != -1 {
			algorithm.ParameterSet = upper[i:]
		}
	case strings.HasSuffix(upper, "WITHRSA") || strings.HasSuffix(upper, "WITHDSA") || strings.HasSuffix(upper, "WITHECDSA"):
		algorithm.Primitive = cryptography.Signature
	case upper == "DH" || upper == "ECDH":
		algorithm.Primitive = cryptography.KeyAgreement
	}
	// Supply the OID for algorithms with a known identifier.
	switch upper {
	case "DH":
		algorithm.OID = "1.2.840.113549.1.3.1"
	case "SHA256WITHDSA":
		algorithm.OID = "2.16.840.1.101.3.4.3.2"
	}
	return algorithm
}

// MapOpenSSLNamesToTLS maps OpenSSL cipher names (e.g., "ECDHE-ECDSA-AES256-GCM-SHA384")
// to standard TLS_* names used by our DB (e.g., "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384").
// Unknown names are ignored. The result is deduplicated and sorted.
func MapOpenSSLNamesToTLS(opensslNames []string) []string {
	if err := loadCipherSuitesDB(); err != nil {
		return nil
	}
	set := make(map[string]struct{})
	out := make([]string, 0)
	for _, n := range opensslNames {
		upper := strings.ToUpper(strings.TrimSpace(n))
		if upper == "" {
			continue
		}
		if tlsName, ok := cipherSuiteDB.byOpenSSLName[upper]; ok {
			if _, exists := set[tlsName]; !exists {
				set[tlsName] = struct{}{}
				out = append(out, tlsName)
			}
		}
	}
	sort.Strings(out)
	return out
}

func normalizedAlgoName(upper string) string {
	// e.g., AES256-CBC, SHA256, SHA256withDSA
	if strings.HasPrefix(upper, "AES") {
		size := ""
		if i := strings.IndexAny(upper, "0123456789"); i != -1 {
			size = upper[i:]
		}
		return fmt.Sprintf("AES%s", size)
	}
	if strings.HasPrefix(upper, "SHA") {
		// plain hash or signature naming
		if strings.Contains(upper, "WITH") {
			parts := strings.Split(upper, "WITH")
			return parts[0] + "with" + strings.Title(strings.ToLower(parts[1]))
		}
		return upper
	}
	return upper
}
