// Copyright 2026 PQCA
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
// SPDX-License-Identifier: Apache-2.0

package cryptography

// CipherSuite describes a recognized TLS cipher suite and the algorithms it uses.
type CipherSuite struct {
	Name        string
	Identifiers []string
	Algorithms  []CipherSuiteAlgorithm
}

// CipherSuiteAlgorithm identifies an algorithm and each role it fills in a suite.
type CipherSuiteAlgorithm struct {
	Algorithm  Algorithm
	SourceName string
	Roles      []CipherSuiteRole
}

type CipherSuiteRole string

const (
	CipherSuiteKeyExchange    CipherSuiteRole = "key-exchange"
	CipherSuiteEncryption     CipherSuiteRole = "encryption"
	CipherSuiteDigest         CipherSuiteRole = "digest"
	CipherSuiteAuthentication CipherSuiteRole = "authentication"
)
