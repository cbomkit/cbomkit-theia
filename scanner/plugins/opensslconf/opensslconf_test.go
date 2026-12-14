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

package opensslconf

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	testing "testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/cbomkit/cbomkit-theia/provider/cyclonedx"
	"github.com/cbomkit/cbomkit-theia/provider/filesystem"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_parseOpenSSLConf_and_extractRelevantProperties(t *testing.T) {
	content := `
# Comment line
[system_default_sect]
MinProtocol = TLSv1.2
MaxProtocol = TLSv1.3
CipherString = DEFAULT@SECLEVEL=2
Groups = X25519MLKEM768:X25519:P-256
Options = ServerPreference,PrioritizeChaCha

[ca_default]
CAfile=/etc/ssl/certs/ca-bundle.crt
CApath=/etc/ssl/certs

[req]
 default_md = sha256
`
	cfg, err := parseOpenSSLConf(strings.NewReader(content))
	assert.NoError(t, err)
	props := extractRelevantProperties(cfg)

	m := map[string]string{}
	for _, p := range props {
		m[p.Name] = p.Value
	}
	assert.Equal(t, "TLSv1.2", m["theia:openssl:MinProtocol"])
	assert.Equal(t, "TLSv1.3", m["theia:openssl:MaxProtocol"])
	assert.Equal(t, "DEFAULT@SECLEVEL=2", m["theia:openssl:CipherString"])
	assert.Equal(t, "X25519MLKEM768:X25519:P-256", m["theia:openssl:Groups"])
	assert.Equal(t, "ServerPreference,PrioritizeChaCha", m["theia:openssl:Options"])
	assert.Equal(t, "/etc/ssl/certs/ca-bundle.crt", m["theia:openssl:CAfile"])
	assert.Equal(t, "/etc/ssl/certs", m["theia:openssl:CApath"])
	assert.Equal(t, "sha256", m["theia:openssl:default_md"])
}

// Test_parseOpenSSLConf_CurvesAliasCaseInsensitive covers cbomkit-theia#212:
// "Curves" is the legacy alias for "Groups", and OpenSSL matches directive
// names case-insensitively, so a config using either spelling/casing must
// still surface the post-quantum/hybrid group on the CBOM.
func Test_parseOpenSSLConf_CurvesAliasCaseInsensitive(t *testing.T) {
	content := `
[system_default_sect]
curves = X25519MLKEM768
`
	cfg, err := parseOpenSSLConf(strings.NewReader(content))
	assert.NoError(t, err)
	props := extractRelevantProperties(cfg)

	m := map[string]string{}
	for _, p := range props {
		m[p.Name] = p.Value
	}
	assert.Equal(t, "X25519MLKEM768", m["theia:openssl:Groups"])
}

// Test_parseOpenSSLConf_GroupsPreferredOverCurves: when both directives are
// present (e.g. a config written for both OpenSSL 1.1 and 3.x readers),
// "Groups" wins deterministically.
func Test_parseOpenSSLConf_GroupsPreferredOverCurves(t *testing.T) {
	content := `
[system_default_sect]
Groups = X25519MLKEM768
Curves = P-256
`
	cfg, err := parseOpenSSLConf(strings.NewReader(content))
	assert.NoError(t, err)
	props := extractRelevantProperties(cfg)

	m := map[string]string{}
	for _, p := range props {
		m[p.Name] = p.Value
	}
	assert.Equal(t, "X25519MLKEM768", m["theia:openssl:Groups"])
}

// Test_parseOpenSSLConf_SectionPriorityOverNamePriority: section order wins
// over name order across sections -- "Curves" in the earlier preferred
// section ("system_default_sect") is used even though "Groups" (the
// otherwise-preferred name) appears only in a later preferred section
// ("req").
func Test_parseOpenSSLConf_SectionPriorityOverNamePriority(t *testing.T) {
	content := `
[system_default_sect]
Curves = X25519MLKEM768

[req]
Groups = P-256
`
	cfg, err := parseOpenSSLConf(strings.NewReader(content))
	assert.NoError(t, err)
	props := extractRelevantProperties(cfg)

	m := map[string]string{}
	for _, p := range props {
		m[p.Name] = p.Value
	}
	assert.Equal(t, "X25519MLKEM768", m["theia:openssl:Groups"])
}

func Test_UpdateBOM_adds_component(t *testing.T) {
	fs := filesystem.NewPlainFilesystem("../../../testdata/openssl/dir")
	bom := cdx.NewBOM()
	components := make([]cdx.Component, 0)
	bom.Components = &components

	plugin, err := NewOpenSSLConfPlugin()
	assert.NoError(t, err)
	assert.NoError(t, plugin.UpdateBOM17(fs, bom))

	assert.NotNil(t, bom.Components)
	assert.GreaterOrEqual(t, len(*bom.Components), 1)

	err = cdx.NewBOMEncoder(os.Stdout, cdx.BOMFileFormatJSON).SetPretty(true).Encode(bom)
	if err != nil {
		t.Fail()
		return
	}

	found := false
	for _, c := range *bom.Components {
		if c.Name == "openssl.cnf" {
			found = true
			assert.NotNil(t, c.Properties)
			props := map[string]string{}
			for _, p := range *c.Properties {
				props[p.Name] = p.Value
			}
			assert.Equal(t, "TLSv1.2", props["theia:openssl:MinProtocol"])
			assert.Equal(t, "TLSv1.3", props["theia:openssl:MaxProtocol"])
			assert.Equal(t, "ECDHE-ECDSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384", props["theia:openssl:CipherString"])
			assert.Equal(t, "X25519MLKEM768:X25519:P-256", props["theia:openssl:Groups"])
			assert.Equal(t, "ServerPreference,PrioritizeChaCha", props["theia:openssl:Options"])
			assert.Equal(t, "/etc/ssl/certs/ca-bundle.crt", props["theia:openssl:CAfile"])
			assert.Equal(t, "/etc/ssl/certs", props["theia:openssl:CApath"])
			assert.Equal(t, "sha256", props["theia:openssl:default_md"])
		}
	}
	assert.True(t, found, "openssl.cnf component should be present")
}

func TestUpdateBOMEmitsTLSAlgorithmProperties(t *testing.T) {
	// Select suites that exercise CCM mode, a hash, and an RSA signature.
	dir := t.TempDir()
	config := `[system_default_sect]
MinProtocol = TLSv1.2
MaxProtocol = TLSv1.3
CipherString = TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA
Ciphersuites = TLS_AES_128_CCM_8_SHA256
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "openssl.cnf"), []byte(config), 0o600))
	plugin := &Plugin{}
	fs := filesystem.NewPlainFilesystem(dir)

	// Exercise both versioned plugin entry points and validate each resulting BOM.
	for _, test := range []struct {
		version cyclonedx.BOMVersion
		update  func(filesystem.Filesystem, *cdx.BOM) error
	}{
		{cyclonedx.BOMVersion16, plugin.UpdateBOM16},
		{cyclonedx.BOMVersion17, plugin.UpdateBOM17},
	} {
		t.Run(string(test.version), func(t *testing.T) {
			bom, err := cyclonedx.NewBOMWithMetadata(test.version)
			require.NoError(t, err)
			require.NoError(t, test.update(fs, bom))
			require.NoError(t, cyclonedx.WriteBOM(bom, io.Discard))

			// Match the emitted algorithm properties to their source suites.
			require.NotNil(t, bom.Components)
			algorithms := make(map[string]*cdx.CryptoAlgorithmProperties)
			for _, component := range *bom.Components {
				if properties := component.CryptoProperties; properties != nil && properties.AlgorithmProperties != nil {
					algorithms[component.Name] = properties.AlgorithmProperties
				}
			}
			require.Contains(t, algorithms, "AES-128-CCM-8")
			cipher := algorithms["AES-128-CCM-8"]
			require.Equal(t, cdx.CryptoAlgorithmModeCCM, cipher.Mode)
			require.Equal(t, cdx.CryptoPrimitiveAE, cipher.Primitive)
			if test.version == cyclonedx.BOMVersion17 {
				require.Equal(t, "AES", cipher.AlgorithmFamily)
			} else {
				require.Empty(t, cipher.AlgorithmFamily)
			}
			require.Contains(t, algorithms, "SHA-256")
			require.Equal(t, &[]cdx.CryptoFunction{cdx.CryptoFunctionDigest}, algorithms["SHA-256"].CryptoFunctions)
			require.Contains(t, algorithms, "RSA-PKCS1-1.5-SHA-1")
			signature := algorithms["RSA-PKCS1-1.5-SHA-1"]
			require.Equal(t, cdx.CryptoPrimitiveSignature, signature.Primitive)
			require.Equal(t, cdx.CryptoPaddingPKCS1v15, signature.Padding)
			require.Equal(t, &[]cdx.CryptoFunction{cdx.CryptoFunctionSign}, signature.CryptoFunctions)
		})
	}
}

func Test_parseOpenSSLConfWithDefaultCipherSuites(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl executable not found in PATH, skipping test")
	}

	content := `
# Comment line
[system_default_sect]
MinProtocol = TLSv1.2
MaxProtocol = TLSv1.3
CipherString = DEFAULT@SECLEVEL=2
Options = ServerPreference,PrioritizeChaCha
`
	cfg, err := parseOpenSSLConf(strings.NewReader(content))
	assert.NoError(t, err)
	props := extractRelevantProperties(cfg)

	m := map[string]string{}
	for _, p := range props {
		m[p.Name] = p.Value
	}
	// Parsing preserves the raw DEFAULT value
	assert.Equal(t, "TLSv1.2", m["theia:openssl:MinProtocol"])
	assert.Equal(t, "TLSv1.3", m["theia:openssl:MaxProtocol"])
	assert.Equal(t, "DEFAULT@SECLEVEL=2", m["theia:openssl:CipherString"])

	// During UpdateBOM the DEFAULT cipher string should be expanded and reflected in properties
	expandedList, expanded := expandDefaultCipherString(cfg)
	assert.True(t, expanded, "CipherString DEFAULT should be detected for expansion")
	expected := strings.Join(expandedList, ":")

	// Create a temporary directory with an openssl.cnf using DEFAULT and run the plugin
	dir, err := os.MkdirTemp("", "openssl-default-*")
	assert.NoError(t, err)
	defer os.RemoveAll(dir)

	filePath := dir + "/" + "openssl.cnf"
	err = os.WriteFile(filePath, []byte(content), 0644)
	assert.NoError(t, err)

	bom := cdx.NewBOM()
	components := make([]cdx.Component, 0)
	bom.Components = &components

	fs := filesystem.NewPlainFilesystem(dir)
	plugin, err := NewOpenSSLConfPlugin()
	assert.NoError(t, err)
	assert.NoError(t, plugin.UpdateBOM17(fs, bom))

	err = cdx.NewBOMEncoder(os.Stdout, cdx.BOMFileFormatJSON).SetPretty(true).Encode(bom)
	if err != nil {
		t.Fail()
		return
	}

	// Find the openssl.cnf component and assert the expanded property value
	found := false
	for _, c := range *bom.Components {
		if c.Name == "openssl.cnf" {
			found = true
			assert.NotNil(t, c.Properties)
			props := map[string]string{}
			for _, p := range *c.Properties {
				props[p.Name] = p.Value
			}
			val := props["theia:openssl:CipherString"]
			assert.NotEmpty(t, val)
			assert.NotEqual(t, "DEFAULT@SECLEVEL=2", val)
			assert.Equal(t, expected, val)
		}
	}
	assert.True(t, found, "openssl.cnf component should be present after UpdateBOM")
}

// scanOpenSSLConf runs the plugin on a directory holding one openssl.cnf with
// the given content and returns the BOM.
func scanOpenSSLConf(t *testing.T, content string) *cdx.BOM {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(dir+"/openssl.cnf", []byte(content), 0o644))

	bom := cdx.NewBOM()
	components := make([]cdx.Component, 0)
	bom.Components = &components
	plugin, err := NewOpenSSLConfPlugin()
	require.NoError(t, err)
	require.NoError(t, plugin.UpdateBOM17(filesystem.NewPlainFilesystem(dir), bom))
	return bom
}

// tlsGroupsBySuite collects cipherSuites[].tlsGroups from every TLS protocol
// component, keyed by protocol version and suite name.
func tlsGroupsBySuite(bom *cdx.BOM) map[string][]string {
	out := map[string][]string{}
	for _, c := range *bom.Components {
		if c.CryptoProperties == nil || c.CryptoProperties.ProtocolProperties == nil ||
			c.CryptoProperties.ProtocolProperties.CipherSuites == nil {
			continue
		}
		pp := c.CryptoProperties.ProtocolProperties
		for _, cs := range *pp.CipherSuites {
			if cs.TLSGroups != nil {
				out[pp.Version+" "+cs.Name] = *cs.TLSGroups
			}
		}
	}
	return out
}

func Test_UpdateBOM_records_tlsGroups(t *testing.T) {
	fs := filesystem.NewPlainFilesystem("../../../testdata/openssl/dir")
	bom := cdx.NewBOM()
	components := make([]cdx.Component, 0)
	bom.Components = &components
	plugin, err := NewOpenSSLConfPlugin()
	require.NoError(t, err)
	require.NoError(t, plugin.UpdateBOM17(fs, bom))

	// The fixture sets Groups = X25519MLKEM768:X25519:P-256 and two TLS 1.3
	// suites. The plugin builds one protocol component per configured TLS
	// version, each with both suites; only the TLS 1.3 component may carry
	// groups on them.
	assert.Equal(t, map[string][]string{
		"1.3 TLS_AES_128_GCM_SHA256":       {"X25519MLKEM768", "x25519", "secp256r1"},
		"1.3 TLS_CHACHA20_POLY1305_SHA256": {"X25519MLKEM768", "x25519", "secp256r1"},
	}, tlsGroupsBySuite(bom))

	var buf bytes.Buffer
	require.NoError(t, cdx.NewBOMEncoder(&buf, cdx.BOMFileFormatJSON).Encode(bom))
	assert.Contains(t, buf.String(), `"tlsGroups"`)
	assert.Contains(t, buf.String(), `"X25519MLKEM768"`)
}

// Test_UpdateBOM_tlsGroups_follow_Groups is the reproduction from #212: two
// configurations that differ only in Groups must give different CBOMs.
func Test_UpdateBOM_tlsGroups_follow_Groups(t *testing.T) {
	conf := func(groups string) string {
		return `
[system_default_sect]
MinProtocol = TLSv1.3
Ciphersuites = TLS_AES_256_GCM_SHA384
` + groups + "\n"
	}
	suite := "1.3 TLS_AES_256_GCM_SHA384"

	hybrid := tlsGroupsBySuite(scanOpenSSLConf(t, conf("Groups = X25519MLKEM768:X25519:prime256v1")))
	classical := tlsGroupsBySuite(scanOpenSSLConf(t, conf("Groups = X25519:prime256v1")))
	assert.Equal(t, []string{"X25519MLKEM768", "x25519", "secp256r1"}, hybrid[suite])
	assert.Equal(t, []string{"x25519", "secp256r1"}, classical[suite])

	// The Curves alias works in any letter case.
	assert.Equal(t, []string{"x25519", "secp384r1"},
		tlsGroupsBySuite(scanOpenSSLConf(t, conf("curves = X25519:P-384")))[suite])

	// Lists that can't be mapped accurately leave tlsGroups out.
	for _, groups := range []string{
		"",                                   // no Groups line
		"Groups = DEFAULT:-X25519MLKEM768",   // depends on the OpenSSL version
		"Groups = X25519MLKEM768:p256_kyber", // unknown group, OpenSSL rejects the list
		"Groups = X25519MLKEM768::X25519",    // syntax error
	} {
		assert.Empty(t, tlsGroupsBySuite(scanOpenSSLConf(t, conf(groups))), groups)
	}
}

// A TLS 1.2-only configuration must not show TLS 1.3 groups, even though the
// plugin lists the configured TLS 1.3 suites under the TLS 1.2 component.
func Test_UpdateBOM_tlsGroups_not_on_wrong_TLS_version(t *testing.T) {
	bom := scanOpenSSLConf(t, `
[system_default_sect]
MinProtocol = TLSv1.2
MaxProtocol = TLSv1.2
Ciphersuites = TLS_AES_128_GCM_SHA256
Groups = X25519MLKEM768:X25519
`)
	assert.Empty(t, tlsGroupsBySuite(bom))
}

// Only the system default sections count for tlsGroups; a Groups line in an
// unrelated section is kept as a property but not mapped.
func Test_UpdateBOM_tlsGroups_ignore_other_sections(t *testing.T) {
	bom := scanOpenSSLConf(t, `
[system_default_sect]
MinProtocol = TLSv1.3
Ciphersuites = TLS_AES_128_GCM_SHA256

[aclient]
Groups = X25519
`)
	assert.Empty(t, tlsGroupsBySuite(bom))
}

// propertyValues collects the values of the named property on TLS protocol
// components.
func propertyValues(bom *cdx.BOM, name string) []string {
	var out []string
	for _, c := range *bom.Components {
		if c.CryptoProperties == nil || c.CryptoProperties.ProtocolProperties == nil || c.Properties == nil {
			continue
		}
		for _, p := range *c.Properties {
			if p.Name == name {
				out = append(out, p.Value)
			}
		}
	}
	return out
}

// A config that sets only Groups (common for system-wide hardening, and the
// way a distribution would switch hybrid key exchange on or off) still decides
// what OpenSSL negotiates in TLS 1.3, so it must reach tlsGroups. The protocol
// version and TLS 1.3 suites are OpenSSL's defaults, recorded as assumptions.
func Test_UpdateBOM_tlsGroups_groups_only(t *testing.T) {
	conf := func(groups string) string {
		return `
openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_sect

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
` + groups + "\n"
	}
	hybrid := scanOpenSSLConf(t, conf("Groups = X25519MLKEM768:X25519"))
	assert.Equal(t, map[string][]string{
		"1.3 TLS_AES_128_GCM_SHA256":       {"X25519MLKEM768", "x25519"},
		"1.3 TLS_AES_256_GCM_SHA384":       {"X25519MLKEM768", "x25519"},
		"1.3 TLS_CHACHA20_POLY1305_SHA256": {"X25519MLKEM768", "x25519"},
	}, tlsGroupsBySuite(hybrid))
	assert.Len(t, propertyValues(hybrid, "theia:openssl:assumedDefault"), 2)

	classical := tlsGroupsBySuite(scanOpenSSLConf(t, conf("Groups = X25519:secp256r1")))
	assert.Equal(t, []string{"x25519", "secp256r1"}, classical["1.3 TLS_AES_256_GCM_SHA384"])

	// No Groups line, or a list that can't be mapped: nothing is assumed.
	for _, g := range []string{"", "Groups = DEFAULT:-X25519MLKEM768"} {
		bom := scanOpenSSLConf(t, conf(g))
		assert.Empty(t, tlsGroupsBySuite(bom), g)
		assert.Empty(t, propertyValues(bom, "theia:openssl:assumedDefault"), g)
	}
}

// MinProtocol = TLSv1.2 with MaxProtocol unset still allows TLS 1.3, so the
// groups reach a TLS 1.3 component; a configured TLS 1.3 suite is used as is.
func Test_UpdateBOM_tlsGroups_min12_max_unset(t *testing.T) {
	bom := scanOpenSSLConf(t, `
[system_default_sect]
MinProtocol = TLSv1.2
Ciphersuites = TLS_AES_128_GCM_SHA256
Groups = X25519MLKEM768:X25519
`)
	assert.Equal(t, map[string][]string{
		"1.3 TLS_AES_128_GCM_SHA256": {"X25519MLKEM768", "x25519"},
	}, tlsGroupsBySuite(bom))
	assert.Equal(t, []string{"MaxProtocol=TLSv1.3 (OpenSSL default; not set in this file)"},
		propertyValues(bom, "theia:openssl:assumedDefault"))
}

// CycloneDX 1.6 has no tlsGroups field, so a 1.6 BOM gets neither groups nor
// the assumed TLS 1.3 component that exists only to carry them.
func Test_UpdateBOM16_groups_only_adds_nothing(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(dir+"/openssl.cnf", []byte("[system_default_sect]\nGroups = X25519MLKEM768:X25519\n"), 0o644))
	bom := cdx.NewBOM()
	components := make([]cdx.Component, 0)
	bom.Components = &components
	plugin, err := NewOpenSSLConfPlugin()
	require.NoError(t, err)
	require.NoError(t, plugin.UpdateBOM16(filesystem.NewPlainFilesystem(dir), bom))
	assert.Empty(t, tlsGroupsBySuite(bom))
	assert.Empty(t, propertyValues(bom, "theia:openssl:assumedDefault"))
	for _, c := range *bom.Components {
		assert.Nil(t, c.CryptoProperties, "no protocol component expected, got %s", c.Name)
	}
}

func TestTLSGroupsAvoidFalseDefaults(t *testing.T) {
	for name, conf := range map[string]string{
		"empty":   "[system_default_sect]\nGroups=X25519\nCiphersuites=\n",
		"unknown": "[system_default_sect]\nGroups=X25519\nciphersuites=UNKNOWN\n",
		"req":     "[req]\nGroups=X25519\n",
		"ca":      "[ca_default]\nCurves=P-256\n",
	} {
		t.Run(name, func(t *testing.T) {
			bom := scanOpenSSLConf(t, conf)
			assert.Empty(t, tlsGroupsBySuite(bom))
			assert.Empty(t, propertyValues(bom, "theia:openssl:assumedDefault"))
		})
	}
}
