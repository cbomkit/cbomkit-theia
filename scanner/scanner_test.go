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

package scanner

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/cbomkit/cbomkit-theia/provider/cyclonedx"
	"github.com/cbomkit/cbomkit-theia/provider/filesystem"
	"github.com/cbomkit/cbomkit-theia/scanner/plugins"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingPlugin struct {
	versions []cyclonedx.BOMVersion
	bom      *cdx.BOM
}

func (*recordingPlugin) GetName() string        { return "recording plugin" }
func (*recordingPlugin) GetExplanation() string { return "records the selected version" }
func (*recordingPlugin) GetType() plugins.PluginType {
	return plugins.PluginTypeAppend
}

func (plugin *recordingPlugin) UpdateBOM16(_ filesystem.Filesystem, bom *cdx.BOM) error {
	plugin.versions = append(plugin.versions, cyclonedx.BOMVersion16)
	plugin.bom = bom
	return nil
}

func (plugin *recordingPlugin) UpdateBOM17(_ filesystem.Filesystem, bom *cdx.BOM) error {
	plugin.versions = append(plugin.versions, cyclonedx.BOMVersion17)
	plugin.bom = bom
	return nil
}

func TestScanDispatchesByBOMVersion(t *testing.T) {
	for _, version := range []cyclonedx.BOMVersion{cyclonedx.BOMVersion16, cyclonedx.BOMVersion17} {
		t.Run(string(version), func(t *testing.T) {
			// Select the version from a decoded input BOM as the CLI does.
			input := `{"bomFormat":"CycloneDX","specVersion":"` + string(version) + `"}`
			bom, err := cyclonedx.ParseBOM(strings.NewReader(input))
			require.NoError(t, err)
			plugin := new(recordingPlugin)
			scan := newScanner([]plugins.Plugin{plugin})

			// Verify that only the matching method receives the input BOM.
			_, err = scan.scan(bom, nil, cyclonedx.BOMVersion(bom.SpecVersion.String()))
			require.NoError(t, err)
			require.Equal(t, []cyclonedx.BOMVersion{version}, plugin.versions)
			require.Same(t, bom, plugin.bom)
		})
	}
}

func TestScanWritesVersionSpecificCryptoFields(t *testing.T) {
	// Run the certificate and TLS detectors against the same files for both versions.
	previousPlugins := viper.Get("plugins")
	viper.Set("plugins", []string{"certificates", "opensslconf"})
	t.Cleanup(func() { viper.Set("plugins", previousPlugins) })
	root := t.TempDir()
	require.NoError(t, os.CopyFS(root, os.DirFS("../testdata/certificate/dir")))
	require.NoError(t, os.CopyFS(root, os.DirFS("../testdata/openssl/dir")))
	fs := filesystem.NewPlainFilesystem(root)

	for _, version := range []cyclonedx.BOMVersion{cyclonedx.BOMVersion16, cyclonedx.BOMVersion17} {
		t.Run(string(version), func(t *testing.T) {
			// The normal writer validates the selected schema before returning the BOM.
			var output bytes.Buffer
			require.NoError(t, runScan("", version, fs, &output))
			bom, err := cyclonedx.ParseBOM(&output)
			require.NoError(t, err)
			require.Equal(t, string(version), bom.SpecVersion.String())
			require.NotNil(t, bom.Components)

			// Locate the detected assets and index every emitted component reference.
			refs := make(map[string]bool)
			var certificate *cdx.CertificateProperties
			var key *cdx.RelatedCryptoMaterialProperties
			var protocol *cdx.CryptoProtocolProperties
			for _, component := range *bom.Components {
				refs[component.BOMRef] = true
				if crypto := component.CryptoProperties; crypto != nil {
					if crypto.CertificateProperties != nil {
						certificate = crypto.CertificateProperties
					}
					if crypto.RelatedCryptoMaterialProperties != nil {
						key = crypto.RelatedCryptoMaterialProperties
					}
					if crypto.ProtocolProperties != nil {
						protocol = crypto.ProtocolProperties
					}
				}
			}
			require.NotNil(t, certificate)
			require.NotNil(t, key)
			require.NotNil(t, protocol)

			// Verify exact wire fields since 1.7 still permits the deprecated form.
			if version == cyclonedx.BOMVersion16 {
				require.Equal(t, "pem", certificate.CertificateExtension)
				require.True(t, refs[string(certificate.SignatureAlgorithmRef)])
				require.True(t, refs[string(certificate.SubjectPublicKeyRef)])
				require.True(t, refs[string(key.AlgorithmRef)])
				require.NotNil(t, protocol.CryptoRefArray)
				require.NotEmpty(t, *protocol.CryptoRefArray)
				for _, ref := range *protocol.CryptoRefArray {
					require.True(t, refs[string(ref)])
				}
			} else {
				require.Equal(t, "pem", certificate.CertificateFileExtension)
				require.Empty(t, certificate.CertificateExtension)
				require.Empty(t, certificate.SignatureAlgorithmRef)
				require.Empty(t, certificate.SubjectPublicKeyRef)
				require.Empty(t, key.AlgorithmRef)
				require.Nil(t, protocol.CryptoRefArray)
				for _, group := range []*[]cdx.RelatedCryptographicAsset{
					certificate.RelatedCryptographicAssets, key.RelatedCryptographicAssets, protocol.RelatedCryptographicAssets,
				} {
					require.NotNil(t, group)
					require.NotEmpty(t, *group)
					for _, asset := range *group {
						require.True(t, refs[asset.Ref], "unresolved crypto reference %q", asset.Ref)
					}
				}
			}

			// Dependencies must resolve independently of the schema's structural checks.
			require.NotNil(t, bom.Dependencies)
			for _, dependency := range *bom.Dependencies {
				require.True(t, refs[dependency.Ref])
				for _, ref := range *dependency.Dependencies {
					require.True(t, refs[ref], "unresolved dependency %q", ref)
				}
			}
		})
	}
}

func TestScanWritesPBES2KeysAndRSAPSSCertificate(t *testing.T) {
	// Scan a test PBES2 key and a synthetic RSA-PSS certificate with its public key.
	previousPlugins := viper.Get("plugins")
	viper.Set("plugins", []string{"certificates", "secrets"})
	t.Cleanup(func() { viper.Set("plugins", previousPlugins) })
	const certPath, publicKeyPath, encryptedPath = "rsa-pss.der", "rsa-public.pem", "pbes2.pem"
	const subjectName = "RSA-PSS test certificate"
	root := t.TempDir()
	require.NoError(t, os.CopyFS(root, os.DirFS("../testdata/encrypted_key/dir")))
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	certificate := &x509.Certificate{
		SerialNumber:       big.NewInt(1),
		Subject:            pkix.Name{CommonName: subjectName},
		NotBefore:          time.Unix(0, 0),
		NotAfter:           time.Unix(86400, 0),
		SignatureAlgorithm: x509.SHA256WithRSAPSS,
	}
	derCertificate, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(root, certPath), derCertificate, 0o600))
	derPublicKey, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	publicKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: derPublicKey})
	require.NoError(t, os.WriteFile(filepath.Join(root, publicKeyPath), publicKeyPEM, 0o600))
	fs := filesystem.NewPlainFilesystem(root)

	for _, version := range []cyclonedx.BOMVersion{cyclonedx.BOMVersion16, cyclonedx.BOMVersion17} {
		t.Run(string(version), func(t *testing.T) {
			// Run the normal scan and schema writer for the selected version.
			var output bytes.Buffer
			require.NoError(t, runScan("", version, fs, &output))
			bom, err := cyclonedx.ParseBOM(&output)
			require.NoError(t, err)
			require.Equal(t, string(version), bom.SpecVersion.String())
			require.NotNil(t, bom.Components)
			byName := make(map[string]cdx.Component)
			byRef := make(map[string]cdx.Component)
			for _, component := range *bom.Components {
				byName[component.Name] = component
				byRef[component.BOMRef] = component
			}

			// Verify the encrypted key's cipher link, KDF, and source evidence.
			const kdfName = "PBKDF2-SHA-256-2048"
			for _, name := range []string{"encrypted-private-key", "AES-256-CBC", kdfName} {
				require.Contains(t, byName, name)
				evidence := byName[name].Evidence
				require.NotNil(t, evidence)
				require.NotNil(t, evidence.Occurrences)
				require.Len(t, *evidence.Occurrences, 1)
				require.Equal(t, encryptedPath, (*evidence.Occurrences)[0].Location)
			}
			encrypted := byName["encrypted-private-key"].CryptoProperties.RelatedCryptoMaterialProperties
			require.Equal(t, cdx.RelatedCryptoMaterialTypePrivateKey, encrypted.Type)
			require.Empty(t, encrypted.Value)
			require.NotNil(t, encrypted.SecuredBy)
			cipher := byRef[string(encrypted.SecuredBy.AlgorithmRef)]
			require.Equal(t, "AES-256-CBC", cipher.Name)
			require.Equal(t, cdx.CryptoAlgorithmModeCBC, cipher.CryptoProperties.AlgorithmProperties.Mode)
			kdf := byName[kdfName].CryptoProperties.AlgorithmProperties
			require.Equal(t, cdx.CryptoPrimitiveKDF, kdf.Primitive)

			// Both public key values should identify and contain DER, regardless of their source format.
			var publicKeyPaths []string
			for _, component := range *bom.Components {
				if component.CryptoProperties == nil {
					continue
				}
				material := component.CryptoProperties.RelatedCryptoMaterialProperties
				if material == nil || material.Type != cdx.RelatedCryptoMaterialTypePublicKey {
					continue
				}
				require.Equal(t, "DER", material.Format)
				value, err := base64.StdEncoding.DecodeString(material.Value)
				require.NoError(t, err)
				require.Equal(t, derPublicKey, value)
				publicKeyPaths = append(publicKeyPaths, (*component.Evidence.Occurrences)[0].Location)
			}
			require.ElementsMatch(t, []string{certPath, publicKeyPath}, publicKeyPaths)

			// Check the RSA-PSS padding and dependencies in both emitted BOMs.
			const signatureName = "RSA-PSS-SHA-256-MGF1-32"
			require.Contains(t, byName, signatureName)
			signature := byName[signatureName]
			signatureAlgorithm := signature.CryptoProperties.AlgorithmProperties
			require.Equal(t, cdx.CryptoPaddingOther, signatureAlgorithm.Padding)
			require.Empty(t, signatureAlgorithm.ParameterSetIdentifier)
			require.Contains(t, byName, subjectName)
			properties := byName[subjectName].CryptoProperties.CertificateProperties
			if version == cyclonedx.BOMVersion16 {
				require.Empty(t, signatureAlgorithm.AlgorithmFamily)
				require.Empty(t, kdf.AlgorithmFamily)
				require.Equal(t, cdx.BOMReference(signature.BOMRef), properties.SignatureAlgorithmRef)
			} else {
				require.Equal(t, "RSASSA-PSS", signatureAlgorithm.AlgorithmFamily)
				require.Equal(t, "PBKDF2", kdf.AlgorithmFamily)
				require.NotNil(t, properties.RelatedCryptographicAssets)
				require.Contains(t, *properties.RelatedCryptographicAssets, cdx.RelatedCryptographicAsset{Type: "algorithm", Ref: signature.BOMRef})
			}
			require.NotNil(t, bom.Dependencies)
			var parts []string
			for _, dependency := range *bom.Dependencies {
				if dependency.Ref == signature.BOMRef {
					require.NotNil(t, dependency.Dependencies)
					for _, ref := range *dependency.Dependencies {
						require.Contains(t, byRef, ref)
						parts = append(parts, byRef[ref].Name)
					}
				}
			}
			require.ElementsMatch(t, []string{"RSA", "SHA-256"}, parts)
		})
	}
}

func TestEnrichmentPreservesLegacyToolsAndOriginalJSON(t *testing.T) {
	// Use a valid 1.6 input with old-style tools and an explicitly empty description.
	root := t.TempDir()
	input := filepath.Join(t.TempDir(), "input.json")
	require.NoError(t, os.WriteFile(input, []byte(`{
		"bomFormat":"CycloneDX", "specVersion":"1.6",
		"metadata":{"tools":[{"name":"source tool","version":"3"}]},
		"components":[{"type":"application","name":"source component","description":""}]
	}`), 0o600))

	// Verify that enrichment updates the revision and appends a legacy tool entry.
	var output bytes.Buffer
	require.NoError(t, runScan(input, "", filesystem.NewPlainFilesystem(root), &output))
	var result struct {
		SpecVersion string            `json:"specVersion"`
		Version     int               `json:"version"`
		Components  []json.RawMessage `json:"components"`
		Metadata    struct {
			Tools []cdx.Tool `json:"tools"`
		} `json:"metadata"`
	}
	require.NoError(t, json.Unmarshal(output.Bytes(), &result))
	require.Equal(t, "1.6", result.SpecVersion)
	require.Equal(t, 2, result.Version)
	require.Len(t, result.Metadata.Tools, 2)
	require.Equal(t, cdx.Tool{Name: "source tool", Version: "3"}, result.Metadata.Tools[0])
	require.Equal(t, "cbomkit-theia", result.Metadata.Tools[1].Name)

	// Preserve valid source fields even when the SDK omits their zero values.
	require.Len(t, result.Components, 1)
	require.JSONEq(t, `{"type":"application","name":"source component","description":""}`, string(result.Components[0]))
}

func TestEnrichmentWritesJavaRestrictionProperties(t *testing.T) {
	// Use a JDK policy that restricts an algorithm found in Java source.
	previousPlugins := viper.Get("plugins")
	viper.Set("plugins", []string{"javasecurity"})
	t.Cleanup(func() { viper.Set("plugins", previousPlugins) })
	root := t.TempDir()
	securityDir := filepath.Join(root, "jdk", "conf", "security")
	require.NoError(t, os.MkdirAll(securityDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(securityDir, "java.security"), []byte("jdk.tls.disabledAlgorithms=SHA384\n"), 0o600))
	fs := filesystem.NewPlainFilesystem(root)
	input := filepath.Join(t.TempDir(), "input.json")

	for _, version := range []cyclonedx.BOMVersion{cyclonedx.BOMVersion16, cyclonedx.BOMVersion17} {
		t.Run(string(version), func(t *testing.T) {
			// A cipher suite can omit its algorithm list in both versions.
			payload := `{"bomFormat":"CycloneDX","specVersion":"` + string(version) + `","components":[
				{"type":"cryptographic-asset","name":"SHA384","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"hash"}},
				 "evidence":{"occurrences":[{"location":"Test.java"}]}},
				{"type":"cryptographic-asset","name":"TLSv1.2","cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","cipherSuites":[{"name":"TLS_RSA_WITH_AES_128_CBC_SHA"}]}},
				 "evidence":{"occurrences":[{"location":"Test.java"}]}}
			]}`
			require.NoError(t, os.WriteFile(input, []byte(payload), 0o600))

			// Properties added to an existing component must persist in the output.
			var output bytes.Buffer
			require.NoError(t, runScan(input, "", fs, &output))
			bom, err := cyclonedx.ParseBOM(&output)
			require.NoError(t, err)
			algorithm := (*bom.Components)[0]
			require.Equal(t, "SHA384", algorithm.Name)
			require.NotNil(t, algorithm.Properties)
			require.Len(t, *algorithm.Properties, 3)
			require.Equal(t, "ibm:cryptography:restriction:rule", (*algorithm.Properties)[0].Name)
		})
	}
}

func TestOutputIsReproducible(t *testing.T) {
	viper.Set("plugins", GetAllPluginNames())
	t.Cleanup(func() { viper.Set("plugins", nil) })

	// Input components are not in bom-ref order and have a field the SDK drops ("description":
	// ""); they must keep their refs, position and fields.
	inputComponents := []string{
		`{"type":"application","name":"z","bom-ref":"z","description":""}`,
		`{"type":"application","name":"a","bom-ref":"a"}`,
	}
	inputBOM := filepath.Join(t.TempDir(), "bom.json")
	require.NoError(t, os.WriteFile(inputBOM, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","components":[`+
		inputComponents[0]+`,`+inputComponents[1]+`]}`), 0o600))

	testCases := []struct {
		name    string
		dir     string
		bomPath string
	}{
		{name: "openssl", dir: "../testdata/openssl/dir"},
		{name: "certificate with input BOM", dir: "../testdata/certificate/dir", bomPath: inputBOM},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			scan := func() map[string]any {
				out := new(bytes.Buffer)
				require.NoError(t, runScan(tc.bomPath, "", filesystem.NewPlainFilesystem(tc.dir), out))
				var bom map[string]any
				require.NoError(t, json.Unmarshal(out.Bytes(), &bom))
				delete(bom, "serialNumber")
				delete(bom["metadata"].(map[string]any), "timestamp")
				return bom
			}
			first := scan()
			assert.Equal(t, first, scan())

			if tc.bomPath != "" {
				components := first["components"].([]any)
				require.Greater(t, len(components), len(inputComponents))
				for i, expected := range inputComponents {
					actual, err := json.Marshal(components[i])
					require.NoError(t, err)
					assert.JSONEq(t, expected, string(actual))
				}
			}
		})
	}
}
