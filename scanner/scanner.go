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

package scanner

import (
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/cbomkit/cbomkit-theia/provider/cyclonedx"
	"github.com/cbomkit/cbomkit-theia/provider/filesystem"
	pluginpackage "github.com/cbomkit/cbomkit-theia/scanner/plugins"
	"github.com/cbomkit/cbomkit-theia/scanner/plugins/certificates"
	"github.com/cbomkit/cbomkit-theia/scanner/plugins/javasecurity"
	"github.com/cbomkit/cbomkit-theia/scanner/plugins/opensslconf"
	"github.com/cbomkit/cbomkit-theia/scanner/plugins/secrets"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/viper"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"go.uber.org/dig"
)

var Version = "edge"

type ParameterStruct struct {
	dig.In
	Fs                  filesystem.Filesystem
	Target              io.Writer
	BomFilePath         string                 `name:"bomFilePath"`
	RequestedBOMVersion cyclonedx.BOMVersion   `optional:"true"`
	Plugins             []pluginpackage.Plugin `group:"plugins"`
}

func GetAllPluginNames() []string {
	out := make([]string, 0, len(GetAllPluginConstructors()))
	for name := range GetAllPluginConstructors() {
		out = append(out, name)
	}
	return out
}

func GetAllPluginConstructors() map[string]pluginpackage.PluginConstructor {
	return map[string]pluginpackage.PluginConstructor{
		"certificates": certificates.NewCertificatePlugin,
		"javasecurity": javasecurity.NewJavaSecurityPlugin,
		"secrets":      secrets.NewSecretsPlugin,
		"opensslconf":  opensslconf.NewOpenSSLConfPlugin,
	}
}

func getPluginConstructorsFromNames(names []string) ([]pluginpackage.PluginConstructor, error) {
	pluginConstructors := make([]pluginpackage.PluginConstructor, 0, len(names))
	for _, name := range names {
		constructor, ok := GetAllPluginConstructors()[name]
		if !ok {
			return pluginConstructors, fmt.Errorf("%v is not a valid plugin name", name)
		} else {
			pluginConstructors = append(pluginConstructors, constructor)
		}
	}
	return pluginConstructors, nil
}

// RunScan High-level function to do most heavy lifting for scanning a filesystem with a BOM.
func RunScan(params ParameterStruct) error {
	return runScan(params.BomFilePath, params.RequestedBOMVersion, params.Fs, params.Target)
}

func runScan(bomFilePath string, requestedVersion cyclonedx.BOMVersion, fs filesystem.Filesystem, target io.Writer) error {
	// Select the version from the submitted or freshly created BOM before initializing plugins.
	document, err := loadBOM(bomFilePath, requestedVersion)
	if err != nil {
		return err
	}
	bom := document.BOM
	version := cyclonedx.BOMVersion(bom.SpecVersion.String())
	if bomFilePath != "" && requestedVersion != "" && version != requestedVersion {
		return fmt.Errorf("--spec-version %s does not match input BOM specVersion %s", requestedVersion, version)
	}

	// Initialize the configured plugins for this scan.
	pluginConstructors, err := getPluginConstructorsFromNames(viper.GetStringSlice("plugins"))
	if err != nil {
		return err
	}

	var plugins []pluginpackage.Plugin
	for _, pluginConstructor := range pluginConstructors {
		plugin, err := pluginConstructor()
		if err != nil {
			return err
		}
		// exclude java security plugin when no bom is provided
		if bomFilePath == "" && plugin.GetName() == "java.security Plugin" {
			log.Info("Since no BOM is provided as input the java security check is automatically disabled.")
			continue
		}
		plugins = append(plugins, plugin)
	}

	inputComponents := 0
	if bom.Components != nil {
		inputComponents = len(*bom.Components)
	}

	// Enrich the BOM with the selected version before encoding it.
	scan := newScanner(plugins)
	newBom, err := scan.scan(bom, fs, version)
	if err != nil {
		return err
	}
	scan.addMetadata(newBom)
	if bomFilePath != "" {
		// An omitted BOM revision defaults to 1 before enrichment increments it.
		if newBom.Version == 0 {
			newBom.Version = 1
		}
		newBom.Version++
	}

	if err := cyclonedx.MakeReproducible(newBom, inputComponents); err != nil {
		return err
	}

	return document.Write(target)
}

func loadBOM(bomFilePath string, requestedVersion cyclonedx.BOMVersion) (*cyclonedx.BOMDocument, error) {
	// Apply the requested version when creating a fresh BOM.
	if bomFilePath == "" {
		if requestedVersion == "" {
			requestedVersion = cyclonedx.BOMVersion17
		}
		bom, err := cyclonedx.NewBOMWithMetadata(requestedVersion)
		if err != nil {
			return nil, err
		}
		return &cyclonedx.BOMDocument{BOM: bom}, nil
	}

	// Read the version declared in the submitted BOM.
	log.WithField("path", bomFilePath).Debug("bom provided")
	bomReader, err := os.Open(bomFilePath)
	if err != nil {
		return nil, err
	}
	defer bomReader.Close()

	return cyclonedx.ReadBOMDocument(bomReader)
}

// scanner is used internally to represent a single scanner with several plugins (e.g. java.security plugin) scanning a single filesystem (e.g. a docker image layer)
type scanner struct {
	configPlugins []pluginpackage.Plugin
}

// Scan a single BOM using all plugins
func (scanner *scanner) scan(bom *cdx.BOM, fs filesystem.Filesystem, version cyclonedx.BOMVersion) (*cdx.BOM, error) {
	// Give plugins a component list to update when the input omits it.
	if bom.Components == nil {
		log.Warn("No BOM provided or provided BOM does not have any components, this scan will only add components")
		bom.Components = &[]cdx.Component{}
	}

	// Sort the plugins based on the plugin type
	slices.SortFunc(scanner.configPlugins, func(a pluginpackage.Plugin, b pluginpackage.Plugin) int {
		return int(a.GetType()) - int(b.GetType())
	})

	// Run each plugin through the entry point for the selected version.
	for _, plugin := range scanner.configPlugins {
		log.Info("=> Running ", plugin.GetName())
		if err := updatePluginBOM(plugin, fs, bom, version); err != nil {
			return bom, fmt.Errorf("plugin %s failed to update BOM: %w", plugin.GetName(), err)
		}
	}
	return bom, nil
}

func updatePluginBOM(plugin pluginpackage.Plugin, fs filesystem.Filesystem, bom *cdx.BOM, version cyclonedx.BOMVersion) error {
	// Require every plugin to handle each supported version explicitly.
	switch version {
	case cyclonedx.BOMVersion16:
		return plugin.UpdateBOM16(fs, bom)
	case cyclonedx.BOMVersion17:
		return plugin.UpdateBOM17(fs, bom)
	}
	return fmt.Errorf("unsupported CycloneDX specVersion %q", version)
}

// Create a new scanner object for the specific filesystem
func newScanner(plugins []pluginpackage.Plugin) scanner {
	log.WithField("plugins", pluginpackage.PluginSliceToString(plugins)).Debug("initializing a new scanner")
	return scanner{
		configPlugins: plugins,
	}
}

// Add Metadata to the BOM
func (scanner *scanner) addMetadata(bom *cdx.BOM) {
	// Initialize tool metadata when the submitted BOM did not include it.
	if bom.Metadata == nil {
		bom.Metadata = new(cdx.Metadata)
	}
	if bom.Metadata.Tools == nil {
		bom.Metadata.Tools = new(cdx.ToolsChoice)
	}

	// Append to the legacy array when it was used by the input BOM.
	if tools := bom.Metadata.Tools.Tools; tools != nil {
		*tools = append(*tools, cdx.Tool{Vendor: "PQCA", Name: "cbomkit-theia", Version: Version})
		return
	}

	// Record the scanner and its plugins as a service for the object representation.
	if bom.Metadata.Tools.Services == nil {
		services := make([]cdx.Service, 0, 1)
		bom.Metadata.Tools.Services = &services
	}

	pluginServices := make([]cdx.Service, len(scanner.configPlugins))
	for i, plugin := range scanner.configPlugins {
		pluginServices[i] = cdx.Service{
			Name: plugin.GetName(),
		}
	}

	*bom.Metadata.Tools.Services = append(*bom.Metadata.Tools.Services, cdx.Service{
		Provider: &cdx.OrganizationalEntity{
			Name: "PQCA",
		},
		Name:     "cbomkit-theia",
		Version:  Version,
		Services: &pluginServices,
	})
}
