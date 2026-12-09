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

package certificates

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/cbomkit/cbomkit-theia/provider/cyclonedx"
	"github.com/cbomkit/cbomkit-theia/scanner/x509"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/viper"

	"github.com/cbomkit/cbomkit-theia/provider/filesystem"
	pemlib "github.com/cbomkit/cbomkit-theia/scanner/pem"
	"github.com/cbomkit/cbomkit-theia/scanner/plugins"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

// Plugin to parse certificates from the filesystem
type Plugin struct{}

// GetName Get the name of the plugin
func (*Plugin) GetName() string {
	return "Certificate File Plugin"
}

func (*Plugin) GetExplanation() string {
	return "Find x.509 certificates"
}

// GetType Get the type of the plugin
func (*Plugin) GetType() plugins.PluginType {
	return plugins.PluginTypeAppend
}

// NewCertificatePlugin Parse all certificates from the given filesystem
func NewCertificatePlugin() (plugins.Plugin, error) {
	return &Plugin{}, nil
}

func (plugin *Plugin) UpdateBOM16(fs filesystem.Filesystem, bom *cdx.BOM) error {
	return plugin.updateBOM(fs, bom, cyclonedx.BOMVersion16)
}

func (plugin *Plugin) UpdateBOM17(fs filesystem.Filesystem, bom *cdx.BOM) error {
	return plugin.updateBOM(fs, bom, cyclonedx.BOMVersion17)
}

// updateBOM adds the certificates found in the filesystem.
func (*Plugin) updateBOM(fs filesystem.Filesystem, bom *cdx.BOM, version cyclonedx.BOMVersion) error {
	var certificates []*x509.CertificateWithMetadata

	// Set GODEBUG to allow negative serial numbers (see https://github.com/golang/go/commit/db13584baedce4909915cb4631555f6dbd7b8c38)
	err := setX509NegativeSerial()
	if err != nil {
		log.Error(err.Error())
	}

	err = fs.WalkDir(
		func(path string) error {
			// Skip large files
			maxFileSize := viper.GetInt64("keys.max_file_size")
			if maxFileSize <= 0 {
				maxFileSize = 1024 * 1024 // Default to 1MB
			}

			readCloser, err := fs.Open(path)
			if err != nil {
				return nil
			}
			defer readCloser.Close()

			limitReader := io.LimitReader(readCloser, maxFileSize+1)
			raw, err := io.ReadAll(limitReader)
			if err != nil {
				return nil
			}

			if int64(len(raw)) > maxFileSize {
				log.Warnf("Skipping large file: %s (exceeds limit of %d bytes)", path, maxFileSize)
				return nil
			}

			// Parse certificate files and look for certificate blocks in other files.
			var certs []*x509.CertificateWithMetadata
			switch filepath.Ext(path) {
			case ".p7a", ".p7b", ".p7c", ".p7r", ".p7s", ".spc":
				certs, err = parsePKCS7FromPath(raw, path)
			case ".pem", ".cer", ".cert", ".der", ".ca-bundle", ".crt":
				certs, err = parseX509CertFromPath(raw, path)
			default:
				certs = parsePEMCertificatesFromPath(raw, path)
			}

			// Report parser failures here so directory and image scans log the same diagnostic.
			if err != nil {
				log.WithField("path", path).WithError(err).Warn("Skipping certificate file")
				return nil
			}
			certificates = append(certificates, certs...)
			return nil
		})

	if err != nil {
		return err
	}

	// Set GODEBUG to old setting
	err = removeX509NegativeSerial()
	if err != nil {
		log.Error(err.Error())
	}

	log.WithField("numberOfDetectedCertificates", len(certificates)).Info("Certificate searching done")

	for _, cert := range certificates {
		components, dependencyMap, err := x509.GenerateCdxComponents(cert)
		if err != nil {
			// A certificate we cannot describe is skipped, not a scan failure, so log where it was found
			// and why it was skipped instead of failing the scan
			log.WithField("path", cert.Path()).WithError(err).Warn("Skipping certificate")
			continue
		}

		// Select field names and relationships for the output version.
		switch version {
		case cyclonedx.BOMVersion16:
			// The X.509 builder already uses the 1.6 representation.
		case cyclonedx.BOMVersion17:
			for _, component := range *components {
				crypto := component.CryptoProperties
				if crypto == nil {
					continue
				}

				// Use the registered 1.7 name for Ed25519.
				if algorithm := crypto.AlgorithmProperties; algorithm != nil && algorithm.Curve == "Ed25519" {
					algorithm.EllipticCurve = "other/Ed25519"
					algorithm.Curve = ""
				}

				// Link the certificate to its identified signature algorithm and public key.
				if certificate := crypto.CertificateProperties; certificate != nil {
					var related []cdx.RelatedCryptographicAsset
					if ref := certificate.SignatureAlgorithmRef; ref != "" {
						related = append(related, cdx.RelatedCryptographicAsset{Type: "algorithm", Ref: string(ref)})
					}
					if ref := certificate.SubjectPublicKeyRef; ref != "" {
						related = append(related, cdx.RelatedCryptographicAsset{Type: "publicKey", Ref: string(ref)})
					}
					if len(related) > 0 {
						certificate.RelatedCryptographicAssets = &related
					}
					certificate.SignatureAlgorithmRef = ""
					certificate.SubjectPublicKeyRef = ""
					certificate.CertificateFileExtension = certificate.CertificateExtension
					certificate.CertificateExtension = ""
				}

				// Link the public key material to its generating algorithm.
				if material := crypto.RelatedCryptoMaterialProperties; material != nil && material.AlgorithmRef != "" {
					material.RelatedCryptographicAssets = &[]cdx.RelatedCryptographicAsset{{Type: "algorithm", Ref: string(material.AlgorithmRef)}}
					material.AlgorithmRef = ""
				}
			}
		}

		// Append the generated assets and their dependencies to the submitted BOM.
		cyclonedx.AddComponents(bom, *components)
		cyclonedx.AddDependencies(bom, *dependencyMap)
	}
	return nil
}

// parsePEMCertificatesFromPath returns nil when no PEM certificate blocks were found.
// If blocks were found but none could be parsed, it returns an empty slice.
func parsePEMCertificatesFromPath(raw []byte, path string) []*x509.CertificateWithMetadata {
	// Select certificate blocks even when the file also contains other PEM data.
	blocks := pemlib.ParsePEMToBlocksWithTypeFilter(raw, pemlib.Filter{
		FilterType: pemlib.TypeAllowlist,
		List:       []pemlib.BlockType{pemlib.BlockTypeCertificate},
	})
	if len(blocks) == 0 {
		return nil
	}

	// Keep certificates from each readable block and warn about rejected blocks.
	certs := make([]*x509.CertificateWithMetadata, 0, len(blocks))
	for block := range blocks {
		moreCerts, err := x509.ParseCertificatesToX509CertificateWithMetadata(block.Bytes, path)
		if err != nil {
			log.WithField("path", path).WithError(err).Warn("Skipping PEM certificate block")
			continue
		}
		certs = append(certs, moreCerts...)
	}

	return certs
}

// parseX509CertFromPath reads certificates in PEM or binary DER format.
func parseX509CertFromPath(raw []byte, path string) ([]*x509.CertificateWithMetadata, error) {
	// Try binary DER only when the file has no PEM certificate blocks.
	if certs := parsePEMCertificatesFromPath(raw, path); certs != nil {
		return certs, nil
	}

	return x509.ParseCertificatesToX509CertificateWithMetadata(raw, path)
}

// Set x509negativeserial=1 in the GODEBUG environment variable.
func setX509NegativeSerial() error {
	godebug := os.Getenv("GODEBUG")
	var newGodebug string

	if strings.Contains(godebug, "x509negativeserial=") {
		// Replace the existing x509negativeserial value with 1
		newGodebug = strings.ReplaceAll(godebug, "x509negativeserial=0", "x509negativeserial=1")
	} else {
		// Append x509negativeserial=1 to the GODEBUG variable
		if godebug != "" {
			newGodebug = godebug + ",x509negativeserial=1"
		} else {
			newGodebug = "x509negativeserial=1"
		}
	}

	// Set the modified GODEBUG environment variable
	return os.Setenv("GODEBUG", newGodebug)
}

// Remove x509negativeserial from the GODEBUG environment variable.
func removeX509NegativeSerial() error {
	godebug := os.Getenv("GODEBUG")
	if godebug == "" {
		return nil // GODEBUG is not set, nothing to remove
	}

	// Split the GODEBUG variable by commas
	parts := strings.Split(godebug, ",")
	var newParts []string

	for _, part := range parts {
		// Skip the part that contains x509negativeserial
		if !strings.HasPrefix(part, "x509negativeserial=") {
			newParts = append(newParts, part)
		}
	}

	// Join the remaining parts back together
	newGodebug := strings.Join(newParts, ",")

	// Set the modified GODEBUG environment variable
	return os.Setenv("GODEBUG", newGodebug)
}
