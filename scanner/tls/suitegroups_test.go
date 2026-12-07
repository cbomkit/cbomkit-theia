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

package tls

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestGroupsForCipherSuite(t *testing.T) {
	mixed := ParseOpenSSLGroups("X25519MLKEM768:x25519:secp384r1:ffdhe3072:MLKEM1024:unknown_group")

	for _, tc := range []struct {
		name   string
		suite  string
		groups GroupList
		want   []string
	}{
		{"TLS 1.3 suite takes every known group", "TLS_AES_128_GCM_SHA256", mixed,
			[]string{"X25519MLKEM768", "x25519", "secp384r1", "ffdhe3072", "MLKEM1024"}},
		{"TLS 1.3 ChaCha20 suite", "TLS_CHACHA20_POLY1305_SHA256", ParseOpenSSLGroups("X25519MLKEM768"),
			[]string{"X25519MLKEM768"}},
		{"TLS 1.2 ECDHE suite takes only elliptic curves", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", mixed,
			[]string{"x25519", "secp384r1"}},
		{"TLS 1.2 ECDHE-PSK suite takes only elliptic curves", "TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256", mixed,
			[]string{"x25519", "secp384r1"}},
		{"TLS 1.2 DHE suite takes only ffdhe groups", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", mixed,
			[]string{"ffdhe3072"}},
		{"RSA key transport negotiates no group", "TLS_RSA_WITH_AES_128_GCM_SHA256", mixed, nil},
		{"static ECDH negotiates no group", "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256", mixed, nil},
		{"PSK negotiates no group", "TLS_PSK_WITH_AES_128_GCM_SHA256", mixed, nil},
		{"ECDHE suite with only post-quantum groups", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
			ParseOpenSSLGroups("X25519MLKEM768:MLKEM768"), nil},
		{"DEFAULT is not guessed", "TLS_AES_128_GCM_SHA256", ParseOpenSSLGroups("X25519MLKEM768:DEFAULT"), nil},
		{"empty list", "TLS_AES_128_GCM_SHA256", ParseOpenSSLGroups(""), nil},
		{"unknown suite", "TLS_NOT_A_SUITE", mixed, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, GroupsForCipherSuite(tc.suite, tc.groups))
		})
	}
}
