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
		names := extractAlgorithmsFromSuite(entry)
		algorithms := make([]cryptography.Algorithm, 0, len(names))
		for _, algorithm := range names {
			algorithms = append(algorithms, describeAlgorithm(algorithm))
		}
		suites = append(suites, cryptography.CipherSuite{Name: name, Identifiers: identifiers, Algorithms: algorithms})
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

func extractAlgorithmsFromSuite(cs *cipherSuite) []string {
	algs := make([]string, 0)
	seen := make(map[string]struct{})
	if cs.KexAlgorithm != "" && cs.KexAlgorithm != "-" {
		kex := strings.TrimSpace(cs.KexAlgorithm)
		if _, ok := seen[kex]; !ok {
			algs = append(algs, kex)
			seen[kex] = struct{}{}
		}
	}
	if cs.EncAlgorithm != "" && cs.EncAlgorithm != "-" {
		enc := strings.TrimSpace(cs.EncAlgorithm)
		if _, ok := seen[enc]; !ok {
			algs = append(algs, enc)
			seen[enc] = struct{}{}
		}
	}
	if cs.HashAlgorithm != "" && cs.HashAlgorithm != "-" {
		hash := strings.TrimSpace(cs.HashAlgorithm)
		if _, ok := seen[hash]; !ok {
			algs = append(algs, hash)
			seen[hash] = struct{}{}
		}
	}
	if cs.AuthAlgorithm != "" && cs.AuthAlgorithm != "-" && cs.AuthAlgorithm != "anon" {
		auth := strings.TrimSpace(cs.AuthAlgorithm)
		if _, ok := seen[auth]; !ok {
			algs = append(algs, auth)
			seen[auth] = struct{}{}
		}
	}
	return algs
}

func describeAlgorithm(name string) cryptography.Algorithm {
	upper := strings.ToUpper(name)
	algorithm := cryptography.Algorithm{Name: normalizedAlgoName(upper)}

	// Infer the primitive and details associated with the registered algorithm name.
	switch {
	case strings.HasPrefix(upper, "AES"):
		algorithm.Primitive = cryptography.BlockCipher
		if strings.Contains(upper, "GCM") {
			algorithm.Mode = cryptography.GCM
		} else if strings.Contains(upper, "CBC") {
			algorithm.Mode = cryptography.CBC
		}
	case strings.HasPrefix(upper, "SHA"):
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
