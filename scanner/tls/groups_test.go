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

func names(groups []ConfiguredGroup) []string {
	out := make([]string, 0, len(groups))
	for _, g := range groups {
		out = append(out, g.Name)
	}
	return out
}

func TestParseOpenSSLGroups(t *testing.T) {
	t.Run("hybrid first, classical fallback", func(t *testing.T) {
		l := ParseOpenSSLGroups("X25519MLKEM768:X25519:prime256v1")
		assert.Equal(t, []string{"X25519MLKEM768", "x25519", "secp256r1"}, names(l.Groups))
		assert.Equal(t, GroupKindHybrid, l.Groups[0].Kind)
		assert.Equal(t, uint16(0x11EC), l.Groups[0].Codepoint)
		assert.Equal(t, 3, l.Groups[0].NISTLevel)
		assert.Equal(t, GroupKindClassical, l.Groups[1].Kind)
		assert.True(t, l.HasPostQuantum())
		assert.False(t, l.IncludesDefault)
	})

	t.Run("classical only", func(t *testing.T) {
		l := ParseOpenSSLGroups("X25519:P-256")
		assert.Equal(t, []string{"x25519", "secp256r1"}, names(l.Groups))
		assert.False(t, l.HasPostQuantum())
	})

	t.Run("pure ML-KEM", func(t *testing.T) {
		l := ParseOpenSSLGroups("MLKEM768")
		assert.Equal(t, []string{"MLKEM768"}, names(l.Groups))
		assert.Equal(t, GroupKindPostQuantum, l.Groups[0].Kind)
		assert.True(t, l.HasPostQuantum())
	})

	t.Run("names are case-insensitive and aliases map to IANA names", func(t *testing.T) {
		l := ParseOpenSSLGroups("x25519mlkem768:SECP384R1:p-521:Prime256v1")
		assert.Equal(t, []string{"X25519MLKEM768", "secp384r1", "secp521r1", "secp256r1"}, names(l.Groups))
		assert.Equal(t, "x25519mlkem768", l.Groups[0].Configured)
	})

	t.Run("OpenSSL 3.5 tuples, key shares and optional groups", func(t *testing.T) {
		l := ParseOpenSSLGroups("*X25519MLKEM768 / *x25519:?secp256r1 / ?ffdhe2048")
		assert.Equal(t, []string{"X25519MLKEM768", "x25519", "secp256r1", "ffdhe2048"}, names(l.Groups))
		assert.Equal(t, []int{0, 1, 1, 2}, []int{l.Groups[0].Tuple, l.Groups[1].Tuple, l.Groups[2].Tuple, l.Groups[3].Tuple})
		assert.True(t, l.Groups[0].KeyShare)
		assert.True(t, l.Groups[1].KeyShare)
		assert.False(t, l.Groups[2].KeyShare)
		assert.True(t, l.Groups[2].Optional)
		assert.True(t, l.Groups[3].Optional)
	})

	t.Run("combined prefixes in either order", func(t *testing.T) {
		l := ParseOpenSSLGroups("?*X25519MLKEM768:*?x25519")
		for _, g := range l.Groups {
			assert.True(t, g.KeyShare, g.Name)
			assert.True(t, g.Optional, g.Name)
		}
	})

	t.Run("DEFAULT keyword is flagged, not expanded", func(t *testing.T) {
		l := ParseOpenSSLGroups("DEFAULT")
		assert.True(t, l.IncludesDefault)
		assert.Empty(t, l.Groups)
		assert.False(t, l.HasPostQuantum())
	})

	t.Run("removing the hybrid group from DEFAULT", func(t *testing.T) {
		l := ParseOpenSSLGroups("DEFAULT:-X25519MLKEM768")
		assert.True(t, l.IncludesDefault)
		assert.Empty(t, l.Groups)
		assert.Equal(t, []string{"X25519MLKEM768"}, names(l.Removed))
	})

	t.Run("removal drops an earlier explicit group", func(t *testing.T) {
		l := ParseOpenSSLGroups("X25519MLKEM768:x25519:-X25519MLKEM768")
		assert.Equal(t, []string{"x25519"}, names(l.Groups))
		assert.False(t, l.HasPostQuantum())
	})

	t.Run("duplicates keep the first position", func(t *testing.T) {
		l := ParseOpenSSLGroups("x25519:X25519MLKEM768:X25519")
		assert.Equal(t, []string{"x25519", "X25519MLKEM768"}, names(l.Groups))
	})

	t.Run("unknown names are kept as configured", func(t *testing.T) {
		l := ParseOpenSSLGroups("x25519_kyber768:x25519")
		assert.Equal(t, []string{"x25519_kyber768", "x25519"}, names(l.Groups))
		assert.False(t, l.Groups[0].Known)
		assert.Equal(t, GroupKindUnknown, l.Groups[0].Kind)
		assert.True(t, l.Groups[1].Known)
	})

	t.Run("empty and whitespace-only values", func(t *testing.T) {
		for _, v := range []string{"", "   ", "::", " / "} {
			l := ParseOpenSSLGroups(v)
			assert.Empty(t, l.Groups, v)
			assert.False(t, l.IncludesDefault, v)
		}
	})
}

func TestLookupGroup(t *testing.T) {
	for _, tc := range []struct {
		name      string
		iana      string
		codepoint uint16
		kind      GroupKind
		level     int
	}{
		{"SecP256r1MLKEM768", "SecP256r1MLKEM768", 0x11EB, GroupKindHybrid, 3},
		{"SecP384r1MLKEM1024", "SecP384r1MLKEM1024", 0x11ED, GroupKindHybrid, 5},
		{"MLKEM512", "MLKEM512", 0x0200, GroupKindPostQuantum, 1},
		{"MLKEM1024", "MLKEM1024", 0x0202, GroupKindPostQuantum, 5},
		{"X448", "x448", 0x001E, GroupKindClassical, 0},
		{"ffdhe3072", "ffdhe3072", 0x0101, GroupKindClassical, 0},
		{"brainpoolP256r1tls13", "brainpoolP256r1tls13", 0x001F, GroupKindClassical, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, ok := LookupGroup(tc.name)
			assert.True(t, ok)
			assert.Equal(t, tc.iana, g.Name)
			assert.Equal(t, tc.codepoint, g.Codepoint)
			assert.Equal(t, tc.kind, g.Kind)
			assert.Equal(t, tc.level, g.NISTLevel)
		})
	}

	_, ok := LookupGroup("not-a-group")
	assert.False(t, ok)
}
