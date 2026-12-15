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

package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/cbomkit/cbomkit-theia/provider/cyclonedx"
	"github.com/cbomkit/cbomkit-theia/provider/filesystem"
	"github.com/cbomkit/cbomkit-theia/scanner"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/dig"
)

var (
	testFileFolder = "./testdata"
	dirExtension   = "/dir"
)

func TestEmpty(t *testing.T) {
	bom, err := runScanAndReceiveCBOM("/empty")
	assert.NoError(t, err)
	assert.NotEmpty(t, *bom)

	assert.Empty(t, bom.Components)
}

func TestUnknownKeySize(t *testing.T) {
	bom, err := runScanAndReceiveCBOM("/unknown_key_size")
	assert.NoError(t, err)
	assert.NotEmpty(t, *bom)

	// TODO: assert CBOM content

	err = cdx.NewBOMEncoder(os.Stdout, cdx.BOMFileFormatJSON).SetPretty(true).Encode(bom)
	if err != nil {
		t.Fail()
	}
}

func TestSingleCertificate(t *testing.T) {
	bom, err := runScanAndReceiveCBOM("/certificate")
	assert.NoError(t, err)
	assert.NotEmpty(t, *bom)

	// TODO: assert CBOM content

	err = cdx.NewBOMEncoder(os.Stdout, cdx.BOMFileFormatJSON).SetPretty(true).Encode(bom)
	if err != nil {
		t.Fail()
	}
}

func TestMLDSACertificates(t *testing.T) {
	bom, err := runScanAndReceiveCBOM("/mldsa_certificate")
	assert.NoError(t, err)
	assert.NotEmpty(t, *bom)

	// The directory has one certificate for each ML-DSA parameter set, all of them should be in the CBOM
	if !assert.NotNil(t, bom.Components) {
		return
	}
	collectedSignatureAlgorithms := make(map[string]bool)
	for _, component := range *bom.Components {
		if component.CryptoProperties == nil || component.CryptoProperties.AssetType != cdx.CryptoAssetTypeCertificate {
			continue
		}
		// The fresh 1.7 BOM links signature algorithms through related crypto assets.
		related := component.CryptoProperties.CertificateProperties.RelatedCryptographicAssets
		if !assert.NotNil(t, related) {
			continue
		}
		for _, asset := range *related {
			if asset.Type != "algorithm" {
				continue
			}
			algorithm := cyclonedx.GetByBomRef(cdx.BOMReference(asset.Ref), bom.Components)
			if assert.NotNil(t, algorithm) {
				collectedSignatureAlgorithms[algorithm.Name] = true
			}
		}
	}
	assert.Equal(t, map[string]bool{"ML-DSA-44": true, "ML-DSA-65": true, "ML-DSA-87": true}, collectedSignatureAlgorithms)
}

func TestPrivateKey(t *testing.T) {
	bom, err := runScanAndReceiveCBOM("/private_key")
	assert.NoError(t, err)
	assert.NotEmpty(t, *bom)

	// TODO: assert CBOM content

	err = cdx.NewBOMEncoder(os.Stdout, cdx.BOMFileFormatJSON).SetPretty(true).Encode(bom)
	if err != nil {
		t.Fail()
	}
}

func TestSecrets(t *testing.T) {
	bom, err := runScanAndReceiveCBOM("/secrets")
	assert.NoError(t, err)
	assert.NotEmpty(t, *bom)

	// TODO: assert CBOM content

	err = cdx.NewBOMEncoder(os.Stdout, cdx.BOMFileFormatJSON).SetPretty(true).Encode(bom)
	if err != nil {
		t.Fail()
	}
}

func TestCLISpecVersion(t *testing.T) {
	// Build once so each invocation exercises real CLI flags with isolated state.
	work := t.TempDir()
	binary := filepath.Join(work, "cbomkit-theia")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	buildOutput, err := exec.CommandContext(t.Context(), "go", "build", "-o", binary, ".").CombinedOutput()
	require.NoError(t, err, "%s", buildOutput)
	config := filepath.Join(work, "config.yaml")
	require.NoError(t, os.WriteFile(config, []byte("plugins: [certificates]\n"), 0o600))

	// The directory and image contain the same certificate and use the same input BOMs.
	directory := filepath.Join("testdata", "certificate", "dir")
	archive := writeSpecVersionTestImage(t, work, directory)
	input := make(map[string]string)
	for _, version := range []string{"1.6", "1.7"} {
		input[version] = filepath.Join(work, "input-"+version+".json")
		bom := []byte(`{"bomFormat":"CycloneDX","specVersion":"` + version + `","version":1}`)
		require.NoError(t, os.WriteFile(input[version], bom, 0o600))
	}

	for _, source := range []struct{ command, path string }{{"dir", directory}, {"image", "docker-archive:" + archive}} {
		t.Run(source.command, func(t *testing.T) {
			for _, test := range []struct {
				name string
				args []string
				want string
				err  string
			}{
				{name: "default", want: "1.7"},
				{name: "fresh 1.6", args: []string{"--spec-version", "1.6"}, want: "1.6"},
				{name: "fresh 1.7", args: []string{"--spec-version", "1.7"}, want: "1.7"},
				{name: "enrich 1.6", args: []string{"--bom", input["1.6"]}, want: "1.6"},
				{name: "enrich 1.7", args: []string{"--bom", input["1.7"]}, want: "1.7"},
				{name: "match 1.6", args: []string{"--bom", input["1.6"], "--spec-version=1.6"}, want: "1.6"},
				{name: "match 1.7", args: []string{"--bom", input["1.7"], "--spec-version=1.7"}, want: "1.7"},
				{name: "conflict 1.6", args: []string{"--bom", input["1.6"], "--spec-version=1.7"}, err: "--spec-version 1.7 does not match input BOM specVersion 1.6"},
				{name: "conflict 1.7", args: []string{"--bom", input["1.7"], "--spec-version=1.6"}, err: "--spec-version 1.6 does not match input BOM specVersion 1.7"},
				{name: "unsupported", args: []string{"--spec-version=1.5"}, err: "invalid --spec-version: unsupported CycloneDX specVersion"},
				{name: "empty", args: []string{"--spec-version="}, err: "invalid --spec-version: a version is required"},
			} {
				t.Run(test.name, func(t *testing.T) {
					// Keep diagnostics separate from the JSON stream.
					args := append([]string{source.command, source.path, "--config", config, "--log-level", "error"}, test.args...)
					command := exec.CommandContext(t.Context(), binary, args...)
					var stderr bytes.Buffer
					command.Stderr = &stderr
					output, err := command.Output()
					if test.err != "" {
						require.Error(t, err)
						require.Contains(t, stderr.String(), test.err)
						require.Empty(t, output)
						return
					}
					require.NoError(t, err, "%s", stderr.String())

					// Check the raw wire version as well as the certificate link emitted by the plugin.
					var header struct {
						SpecVersion string `json:"specVersion"`
					}
					require.NoError(t, json.Unmarshal(output, &header))
					require.Equal(t, test.want, header.SpecVersion)
					bom, err := cyclonedx.ParseBOM(bytes.NewReader(output))
					require.NoError(t, err)
					require.NotNil(t, bom.Components)
					var certificate *cdx.CertificateProperties
					for _, component := range *bom.Components {
						if component.CryptoProperties != nil && component.CryptoProperties.CertificateProperties != nil {
							certificate = component.CryptoProperties.CertificateProperties
							break
						}
					}
					require.NotNil(t, certificate)
					if test.want == "1.6" {
						require.NotEmpty(t, certificate.SubjectPublicKeyRef)
					} else {
						require.Empty(t, certificate.SubjectPublicKeyRef)
						require.NotNil(t, certificate.RelatedCryptographicAssets)
					}
				})
			}
		})
	}
}

func writeSpecVersionTestImage(t *testing.T, work, directory string) string {
	t.Helper()

	// Put a known certificate into a local image layer without a daemon or registry.
	certificate, err := os.ReadFile(filepath.Join(directory, "cert.pem"))
	require.NoError(t, err)
	var data bytes.Buffer
	writer := tar.NewWriter(&data)
	require.NoError(t, writer.WriteHeader(&tar.Header{Name: "cert.pem", Size: int64(len(certificate)), Mode: 0o644}))
	_, err = writer.Write(certificate)
	require.NoError(t, err)
	require.NoError(t, writer.Close())

	// Store the image where the image command can open it as a Docker archive.
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data.Bytes())), nil
	})
	require.NoError(t, err)
	image, err := mutate.AppendLayers(empty.Image, layer)
	require.NoError(t, err)
	archive := filepath.Join(work, "image.tar")
	require.NoError(t, tarball.WriteToFile(archive, name.MustParseReference("test:latest"), image))
	return archive
}

func runScanAndReceiveCBOM(testPath string) (*cdx.BOM, error) {
	target := new(bytes.Buffer)
	container, err := createScannerConfig(target, testPath)
	if err != nil {
		return nil, err
	}
	err = container.Invoke(scanner.RunScan)
	if err != nil {
		return nil, err
	}

	bom, err := cyclonedx.ParseBOM(target)
	if err != nil {
		return nil, err
	}
	return bom, nil
}

func createScannerConfig(target io.Writer, testPath string) (*dig.Container, error) {
	container := dig.New()

	if err := container.Provide(func() string {
		bomFilePath := testFileFolder + testPath + "/bom.json"
		if _, err := os.Stat(bomFilePath); err != nil {
			return ""
		}
		return testFileFolder + testPath + "/bom.json"
	}, dig.Name("bomFilePath")); err != nil {
		return nil, err
	}

	if err := container.Provide(func() io.Writer {
		return target
	}); err != nil {
		return nil, err
	}

	for _, pluginConstructor := range scanner.GetAllPluginConstructors() {
		if err := container.Provide(pluginConstructor, dig.Group("plugins")); err != nil {
			return nil, err
		}
	}

	if err := container.Provide(func() filesystem.Filesystem {
		return filesystem.NewPlainFilesystem(filepath.Join(testFileFolder, testPath, dirExtension))
	}); err != nil {
		return nil, err
	}

	return container, nil
}

func TestDocumentationIsSkipped(t *testing.T) {
	bom, err := runScanAndReceiveCBOM("/documentation")
	assert.NoError(t, err)

	locations := make(map[string]int)
	if bom.Components != nil {
		for _, component := range *bom.Components {
			if component.Evidence == nil || component.Evidence.Occurrences == nil {
				continue
			}
			for _, occurrence := range *component.Evidence.Occurrences {
				locations[occurrence.Location]++
			}
		}
	}

	for _, documentation := range []string{
		"README.md",
		"docs/index.rst",
		"docs/guide.adoc",
		"usr/share/man/man1/foo.1",
		"usr/share/doc/foo/README.Debian",
		"lib/python3.12/site-packages/foo-1.0.dist-info/METADATA",
		"node_modules/bar/CHANGELOG.md",
	} {
		assert.Zerof(t, locations[documentation], "document file %s was reported when it shouldn't have been", documentation)
	}
	for _, real := range []string{
		"config/app.env",
		"certs/server.pem",
		"lib/python3.12/site-packages/foo/settings.py",
	} {
		assert.NotZerof(t, locations[real], "%s should have been found and reported", real)
	}
}
