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
	"strings"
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
		assert.True(t, l.Accurate())
	})

	t.Run("classical only", func(t *testing.T) {
		l := ParseOpenSSLGroups("X25519:P-256")
		assert.Equal(t, []string{"x25519", "secp256r1"}, names(l.Groups))
		assert.False(t, l.HasPostQuantum())
		assert.True(t, l.Accurate())
	})

	t.Run("pure ML-KEM", func(t *testing.T) {
		l := ParseOpenSSLGroups("MLKEM768")
		assert.Equal(t, []string{"MLKEM768"}, names(l.Groups))
		assert.Equal(t, GroupKindPostQuantum, l.Groups[0].Kind)
		assert.True(t, l.HasPostQuantum())
	})

	t.Run("names are case-insensitive and aliases map to IANA names", func(t *testing.T) {
		l := ParseOpenSSLGroups("x25519mlkem768:SECP384R1:p-521:Prime256v1:K-163:prime192v1")
		assert.Equal(t, []string{"X25519MLKEM768", "secp384r1", "secp521r1", "secp256r1", "sect163k1", "secp192r1"}, names(l.Groups))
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
		assert.True(t, l.Accurate())
	})

	t.Run("one of each prefix, in either order", func(t *testing.T) {
		l := ParseOpenSSLGroups("?*X25519MLKEM768:*?x25519")
		for _, g := range l.Groups {
			assert.True(t, g.KeyShare, g.Name)
			assert.True(t, g.Optional, g.Name)
		}
		assert.True(t, l.Accurate())
	})

	t.Run("DEFAULT and DEFAULT_SUITE_B are flagged, not expanded", func(t *testing.T) {
		for _, v := range []string{"DEFAULT", "*default", "DEFAULT_SUITE_B"} {
			l := ParseOpenSSLGroups(v)
			assert.True(t, l.IncludesDefault, v)
			assert.Empty(t, l.Groups, v)
			assert.Empty(t, l.SyntaxError, v)
			assert.False(t, l.Accurate(), v)
		}
	})

	t.Run("removing the hybrid group from DEFAULT", func(t *testing.T) {
		l := ParseOpenSSLGroups("DEFAULT:-X25519MLKEM768")
		assert.True(t, l.IncludesDefault)
		assert.Empty(t, l.Groups)
		assert.Equal(t, []string{"X25519MLKEM768"}, names(l.Removed))
	})

	t.Run("removal drops an earlier group, and a group can come back", func(t *testing.T) {
		l := ParseOpenSSLGroups("X25519MLKEM768:x25519:-X25519MLKEM768")
		assert.Equal(t, []string{"x25519"}, names(l.Groups))
		assert.False(t, l.HasPostQuantum())

		l = ParseOpenSSLGroups("x25519:-x25519:x25519")
		assert.Equal(t, []string{"x25519"}, names(l.Groups))
	})

	t.Run("duplicates keep the first position", func(t *testing.T) {
		l := ParseOpenSSLGroups("x25519:X25519MLKEM768:X25519")
		assert.Equal(t, []string{"x25519", "X25519MLKEM768"}, names(l.Groups))
	})

	t.Run("unknown group without ? makes the list inaccurate", func(t *testing.T) {
		l := ParseOpenSSLGroups("x25519_kyber768:x25519")
		assert.Equal(t, []string{"x25519_kyber768", "x25519"}, names(l.Groups))
		assert.False(t, l.Groups[0].Known)
		assert.Equal(t, GroupKindUnknown, l.Groups[0].Kind)
		assert.Equal(t, []string{"x25519_kyber768"}, l.UnknownRequired)
		assert.Empty(t, l.SyntaxError)
		assert.False(t, l.Accurate())
	})

	t.Run("unknown group with ? is skipped by OpenSSL", func(t *testing.T) {
		l := ParseOpenSSLGroups("?x25519_kyber768:x25519")
		assert.Empty(t, l.UnknownRequired)
		assert.Equal(t, []string{"x25519_kyber768"}, l.UnknownOptional)
		assert.True(t, l.Accurate())
	})

	t.Run("removing an unknown group needs ?", func(t *testing.T) {
		l := ParseOpenSSLGroups("x25519:-x25519_kyber768")
		assert.Equal(t, []string{"x25519_kyber768"}, l.UnknownRequired)
		assert.False(t, l.Accurate())

		l = ParseOpenSSLGroups("x25519:?-x25519_kyber768")
		assert.Empty(t, l.UnknownRequired)
		assert.True(t, l.Accurate())
	})

	t.Run("a space after a prefix makes the name unknown", func(t *testing.T) {
		l := ParseOpenSSLGroups("* x25519")
		assert.Empty(t, l.SyntaxError)
		assert.Equal(t, []string{" x25519"}, l.UnknownRequired)
		assert.False(t, l.Accurate())

		l = ParseOpenSSLGroups("? x25519:secp256r1")
		assert.Equal(t, []string{" x25519"}, l.UnknownOptional)
		assert.True(t, l.Accurate())
	})

	t.Run("four key shares are allowed", func(t *testing.T) {
		l := ParseOpenSSLGroups("*x25519:*secp256r1:*secp384r1:*X25519MLKEM768:x448")
		assert.Empty(t, l.SyntaxError)
		assert.True(t, l.Accurate())

		// A removed group no longer counts towards the limit.
		l = ParseOpenSSLGroups("*x25519:*secp256r1:*secp384r1:*x448:-x448:*X25519MLKEM768")
		assert.Empty(t, l.SyntaxError)
	})

	t.Run("an alias duplicate keeps the first entry's flags", func(t *testing.T) {
		l := ParseOpenSSLGroups("?secp256r1:*P-256")
		assert.Equal(t, []string{"secp256r1"}, names(l.Groups))
		assert.True(t, l.Groups[0].Optional)
		assert.False(t, l.Groups[0].KeyShare)
	})

	t.Run("syntax OpenSSL rejects", func(t *testing.T) {
		for _, v := range []string{
			"**x25519", "??x25519", "--x25519",
			"?DEFAULT", "-DEFAULT",
			"x25519::P-256", "x25519:", ":x25519", "x25519/", "/x25519", "x25519 / / P-256",
			"*", "?-",
			"*x25519:*secp256r1:*secp384r1:*x448:*X25519MLKEM768",
			strings.Repeat("a", 64),
		} {
			l := ParseOpenSSLGroups(v)
			assert.NotEmpty(t, l.SyntaxError, v)
			assert.False(t, l.Accurate(), v)
		}
	})

	t.Run("empty and whitespace-only values are an empty list", func(t *testing.T) {
		for _, v := range []string{"", "   "} {
			l := ParseOpenSSLGroups(v)
			assert.Empty(t, l.Groups, v)
			assert.Empty(t, l.SyntaxError, v)
			assert.True(t, l.Accurate(), v)
		}
	})
}

func TestLookupGroup(t *testing.T) {
	for _, tc := range []struct {
		name         string
		iana         string
		codepoint    uint16
		kind         GroupKind
		level        int
		tls12, tls13 bool
	}{
		{"SecP256r1MLKEM768", "SecP256r1MLKEM768", 0x11EB, GroupKindHybrid, 3, false, true},
		{"SecP384r1MLKEM1024", "SecP384r1MLKEM1024", 0x11ED, GroupKindHybrid, 5, false, true},
		{"MLKEM512", "MLKEM512", 0x0200, GroupKindPostQuantum, 1, false, true},
		{"MLKEM1024", "MLKEM1024", 0x0202, GroupKindPostQuantum, 5, false, true},
		{"X448", "x448", 0x001E, GroupKindClassical, 0, true, true},
		{"secp256k1", "secp256k1", 0x0016, GroupKindClassical, 0, true, false},
		{"B-571", "sect571r1", 0x000E, GroupKindClassical, 0, true, false},
		{"ffdhe3072", "ffdhe3072", 0x0101, GroupKindClassical, 0, false, true},
		{"brainpoolP256r1", "brainpoolP256r1", 0x001A, GroupKindClassical, 0, true, false},
		{"brainpoolP256r1tls13", "brainpoolP256r1tls13", 0x001F, GroupKindClassical, 0, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, ok := LookupGroup(tc.name)
			assert.True(t, ok)
			assert.Equal(t, tc.iana, g.Name)
			assert.Equal(t, tc.codepoint, g.Codepoint)
			assert.Equal(t, tc.kind, g.Kind)
			assert.Equal(t, tc.level, g.NISTLevel)
			assert.Equal(t, tc.tls12, g.TLS12)
			assert.Equal(t, tc.tls13, g.TLS13)
		})
	}

	_, ok := LookupGroup("not-a-group")
	assert.False(t, ok)
}

func TestGroupTableConsistency(t *testing.T) {
	names := map[string]bool{}
	codepoints := map[uint16]bool{}
	for _, g := range knownGroups {
		assert.False(t, names[strings.ToLower(g.Name)], "duplicate name "+g.Name)
		assert.False(t, codepoints[g.Codepoint], "duplicate code point of "+g.Name)
		assert.True(t, g.TLS12 || g.TLS13, g.Name+" is usable in no TLS version")
		names[strings.ToLower(g.Name)] = true
		codepoints[g.Codepoint] = true
	}
	for alias, name := range groupAliases {
		g, ok := LookupGroup(alias)
		assert.True(t, ok, alias)
		assert.Equal(t, name, g.Name, alias)
	}
}
