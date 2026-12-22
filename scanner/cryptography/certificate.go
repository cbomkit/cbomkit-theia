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
//
// SPDX-License-Identifier: Apache-2.0

package cryptography

import "time"

// Certificate describes a certificate, its signature, and its subject public key.
type Certificate struct {
	Path         string
	Format       string
	Subject      string // The common name, or the distinguished name when there is none.
	SubjectDN    string // RFC 4514 string of the full subject name.
	IssuerDN     string // RFC 4514 string of the full issuer name.
	SerialNumber string // Uppercase hex, two digits per byte, as `openssl x509 -serial` prints it.
	NotBefore    time.Time
	NotAfter     time.Time
	Signature    Algorithm
	KeyAlgorithm Algorithm
	PublicKey    Key
}
