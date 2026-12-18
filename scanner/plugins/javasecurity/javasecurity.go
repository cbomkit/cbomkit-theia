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

package javasecurity

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/cbomkit/cbomkit-theia/provider/filesystem"
	scannererrors "github.com/cbomkit/cbomkit-theia/scanner/errors"
	"github.com/cbomkit/cbomkit-theia/scanner/plugins"

	cdx "github.com/CycloneDX/cyclonedx-go"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/magiconair/properties"
)

// Plugin Represents the java security plugin in a specific scanning context
// Implements the config/ConfigPlugin interface
type Plugin struct{}

// NewJavaSecurityPlugin Creates underlying data structure for evaluation
func NewJavaSecurityPlugin() (plugins.Plugin, error) {
	return &Plugin{}, nil
}

// GetName Get the algorithm of the plugin for debugging purposes
func (*Plugin) GetName() string {
	return "java.security Plugin"
}

func (*Plugin) GetExplanation() string {
	return "Verify the excitability of cryptographic assets from Java code\nAdds a confidence level (0-100) to the CBOM components to show how likely it is that this component is actually executable"
}

// GetType Get the type of the plugin
func (*Plugin) GetType() plugins.PluginType {
	return plugins.PluginTypeVerify
}

func (plugin *Plugin) UpdateBOM16(fs filesystem.Filesystem, bom *cdx.BOM) error {
	return plugin.updateBOM(fs, bom)
}

func (plugin *Plugin) UpdateBOM17(fs filesystem.Filesystem, bom *cdx.BOM) error {
	return plugin.updateBOM(fs, bom)
}

// updateBOM checks the components against the Java security configuration in the filesystem.
func (plugin *Plugin) updateBOM(fs filesystem.Filesystem, bom *cdx.BOM) error {
	log.Warn("Current version does not take dynamic changes of java javaSecurity properties (e.g. via System.setProperty) into account.")
	javaSecurityFiles, err := plugin.findJavaSecurityFiles(fs)
	if err != nil {
		return err
	}

	if len(javaSecurityFiles) == 0 {
		log.Warn("No java.security file found")
		return nil
	}

	log.WithField("number", len(javaSecurityFiles)).Info("java.security files found")

	var javaSecurityFile *JavaSecurity
	if dockerConfig, ok := fs.GetConfig(); ok {
		javaSecurityFile = plugin.selectJavaSecurityFile(javaSecurityFiles, &dockerConfig)
	} else {
		javaSecurityFile = plugin.selectJavaSecurityFile(javaSecurityFiles, nil)
	}

	err = javaSecurityFile.analyse(fs)
	if err != nil {
		log.WithError(err).Error("Could not analyse java.security file")
		return err
	}

	// Append restriction properties to the components in the BOM.
	for i := range *bom.Components {
		component := &(*bom.Components)[i]
		err := javaSecurityFile.updateComponent(component, bom.Components)
		if err != nil {
			log.WithError(err).Warnf("Error while updating component %v", component.Name)
			continue
		}
	}
	log.Info("java.security analysis done!")
	return nil
}

func (plugin *Plugin) findJavaSecurityFiles(fs filesystem.Filesystem) ([]JavaSecurity, error) {
	var javaSecurityFiles []JavaSecurity
	if err := fs.WalkDir(
		func(path string) (err error) {
			if plugin.isConfigFile(path) {
				readCloser, err := fs.Open(path)
				if err != nil {
					return scannererrors.GetParsingFailedAlthoughCheckedError(err, plugin.GetName())
				}
				content, err := filesystem.ReadAllAndClose(readCloser)
				if err != nil {
					return scannererrors.GetParsingFailedAlthoughCheckedError(err, plugin.GetName())
				}
				config, err := properties.LoadString(string(content))
				if err != nil {
					return scannererrors.GetParsingFailedAlthoughCheckedError(err, plugin.GetName())
				}
				if config == nil {
					return fmt.Errorf("java.security: there are no java.security properties")
				}

				log.WithField("path", path).Debug("java.security file found")
				javaSecurityFiles = append(javaSecurityFiles, New(*config, path))
			}
			return nil
		}); err != nil {
		log.WithError(err).Error("Error while trying to find java.security files")
		return nil, err
	}
	return javaSecurityFiles, nil
}

func (plugin *Plugin) selectJavaSecurityFile(javaSecurityFiles []JavaSecurity, dockerConfig *v1.Config) *JavaSecurity {
	if dockerConfig == nil {
		return plugin.chooseFirstConfiguration(javaSecurityFiles)
	}

	jdkPath, ok := getJDKPath(*dockerConfig)
	if !ok {
		return plugin.chooseFirstConfiguration(javaSecurityFiles)
	}
	for _, file := range javaSecurityFiles {
		if isWithinDirectory(file.path, jdkPath) {
			log.WithField("path", file.path).Info("Select java.security file")
			return &file
		}
	}
	return plugin.chooseFirstConfiguration(javaSecurityFiles)
}

// isWithinDirectory reports whether p is dir or lies below it, comparing whole path elements
// so "/opt/java" doesn't match "/opt/java-old". Image paths always use "/", so this uses
// the path package rather than filepath, which would use "\\" on Windows.
func isWithinDirectory(p string, dir string) bool {
	p = path.Clean(p)
	dir = path.Clean(dir)
	return p == dir || strings.HasPrefix(p, dir+"/")
}

// Choose the first one
func (*Plugin) chooseFirstConfiguration(javaSecurityFiles []JavaSecurity) *JavaSecurity {
	for _, file := range javaSecurityFiles {
		log.WithField("path", file.path).Info("Select java.security file")
		return &file
	}
	return nil
}

// Checks whether the current file at a path is a java.security config file
func (*Plugin) isConfigFile(path string) bool {
	// Check if this file is the java.security file and if that is the case extract the path of the active crypto.policy files
	dir, _ := filepath.Split(path)
	dir = filepath.Clean(dir)
	// Check the correct directory
	if !(strings.HasSuffix(dir, filepath.Join("jre", "lib", "security")) ||
		strings.HasSuffix(dir, filepath.Join("conf", "security"))) {
		return false
	}
	// Check a file extension
	ext := filepath.Ext(path)
	if ext != ".security" {
		return false
	}
	// If all checks passed, return true
	return true
}

func getJDKPath(dockerConfig v1.Config) (value string, ok bool) {
	jdkPath, ok := getJDKPathFromEnvironmentVariables(dockerConfig.Env)
	if ok {
		return jdkPath, true
	}

	jdkPath, ok = getJDKPathFromRunCommand(dockerConfig)
	if ok {
		return jdkPath, true
	}

	return "", false
}

func getJDKPathFromEnvironmentVariables(envVariables []string) (value string, ok bool) {
	for _, env := range envVariables {
		// Only the first "=" separates the key. The value may contain more of them.
		key, value, found := strings.Cut(env, "=")
		if !found || value == "" {
			continue
		}

		switch key {
		case "JAVA_HOME", "JDK_HOME":
			return value, true
		case "JRE_HOME":
			// Clean first, so a trailing slash doesn't leave Dir at the jre directory
			return path.Dir(path.Clean(value)), true
		default:
			continue
		}
	}
	return "", false
}

func getJDKPathFromRunCommand(dockerConfig v1.Config) (value string, ok bool) {
	const lineSeparator = "/"
	for _, s := range append(dockerConfig.Cmd, dockerConfig.Entrypoint...) {
		if strings.Contains(s, "java") {
			// Try to extract only the binary path
			fields := strings.Fields(s)
			if len(fields) > 0 {
				path := fields[0]
				pathList := strings.Split(path, lineSeparator)
				for i, pathElement := range pathList {
					if strings.Contains(pathElement, "jdk") {
						return strings.Join(pathList[:i+1], lineSeparator), true
					}
				}
			}
		}
	}
	return "", false
}

// JavaSecurity represents the java.security file(s) found on the system
type JavaSecurity struct {
	properties            properties.Properties
	path                  string
	tlsDisabledAlgorithms []AlgorithmRestriction
}

func New(p properties.Properties, path string) JavaSecurity {
	return JavaSecurity{properties: p, path: path, tlsDisabledAlgorithms: make([]AlgorithmRestriction, 0)}
}

func (javaSecurity *JavaSecurity) analyse(fs filesystem.Filesystem) error {
	// environment
	additionalSecurityProperties, replace, err := javaSecurity.checkForEnvironmentConfigurations(fs)
	if err != nil {
		return err
	}
	if additionalSecurityProperties != nil {
		if replace {
			// "-Djava.security.properties==file": the extra file replaces java.security.
			javaSecurity.properties = *additionalSecurityProperties
		} else {
			// "-Djava.security.properties=file": the extra file is merged, its keys win.
			javaSecurity.properties.Merge(additionalSecurityProperties)
		}
	}
	// Load the TLS policy after applying security property overrides.
	javaSecurity.tlsDisabledAlgorithms = javaSecurity.extractTLSRules()

	return nil
}

// Assesses if the component is from a source affected by this type of config (e.g., a java file),
// requires "Evidence" and "Occurrences" to be present in the BOM
func (*JavaSecurity) isComponentAffectedByConfig(component *cdx.Component) (bool, error) {
	if component.Evidence == nil || component.Evidence.Occurrences == nil { // If there is no evidence telling us that whether this component comes from a java file,
		// we cannot assess it
		return false, scannererrors.GetInsufficientInformationError("Unable to process due to missing evidence/occurrences in BOM", component.Name)
	}

	for _, occurrence := range *component.Evidence.Occurrences {
		if filepath.Ext(occurrence.Location) == ".java" {
			return true, nil
		}
	}
	return false, nil
}

// Update a single component; returns nil if component is not allowed
func (javaSecurity *JavaSecurity) updateComponent(component *cdx.Component, components *[]cdx.Component) error {
	ok, err := javaSecurity.isComponentAffectedByConfig(component)
	if !ok {
		return err
	}

	log.WithFields(log.Fields{
		"component": component.Name,
		"bom-ref":   component.BOMRef,
	}).Info("component is affected by java.security file")

	allowed, restrictionResult, err := isAllowed(component, components, javaSecurity)
	if err != nil {
		return err
	}
	// component has restrictions
	if allowed {
		return nil
	}

	if restrictionResult == nil {
		return fmt.Errorf("no restriction result provided, but component %s is marked as restricted", component.Name)
	}

	var props []cdx.Property
	for _, restriction := range *restrictionResult {
		props = append(props, cdx.Property{
			Name:  fmt.Sprintf("ibm:cryptography:restriction:rule"),
			Value: fmt.Sprintf("%+v", restriction.restriction),
		})
		props = append(props, cdx.Property{
			Name:  fmt.Sprintf("ibm:cryptography:restriction:reason"),
			Value: fmt.Sprintf("%+v", restriction.reason),
		})
		props = append(props, cdx.Property{
			Name:  fmt.Sprintf("ibm:cryptography:restriction:confidence"),
			Value: fmt.Sprintf("%+v", restriction.confidence),
		})
	}

	if component.Properties == nil {
		component.Properties = &[]cdx.Property{}
	}
	*component.Properties = append(*component.Properties, props...)
	return nil
}

// Tries to get a config from the fs and checks the Config for potentially relevant information.
// Returns the additional properties, if any, and whether they replace java.security instead of being merged into it.
func (javaSecurity *JavaSecurity) checkForEnvironmentConfigurations(fs filesystem.Filesystem) (*properties.Properties, bool, error) {
	log.WithField("filesystem", fs.GetIdentifier()).Debug("Checking filesystem configuration for additional java.security properties")

	configuration, ok := fs.GetConfig()
	if !ok {
		log.WithField("filesystem", fs.GetIdentifier()).Debug("Filesystem did not provide a configuration")
		return nil, false, nil
	}
	return javaSecurity.checkForAdditionalSecurityFilesInDockerConfig(configuration, fs)
}

// Searches the image config for the java.security.properties system property and loads the file it names.
// Returns the additional properties, if any, and whether they replace java.security instead of being merged into it.
func (javaSecurity *JavaSecurity) checkForAdditionalSecurityFilesInDockerConfig(config v1.Config, fs filesystem.Filesystem) (*properties.Properties, bool, error) {
	// We have to check if adding additional security files via CMD is even allowed via the java.security file (security.overridePropertiesFile property)
	overridePropertiesFile := javaSecurity.properties.GetBool("security.overridePropertiesFile", true)
	if !overridePropertiesFile {
		// The JVM then ignores -Djava.security.properties entirely.
		log.WithField("filesystem", fs.GetIdentifier()).Debug("java.security file properties don't allow additional security files. Stopping searching directly")
		return nil, false, nil
	}

	// The JVM only uses the last value, so an unusable last value does not fall back to an earlier one.
	value := securityPropertiesValue(config)
	if value == "" {
		// Not set, or set to nothing, java.security applies as is.
		return nil, false, nil
	}
	// A leading "=" (like "-Djava.security.properties==file" -> =file) means replace instead of merge.
	value, replace := strings.CutPrefix(value, "=")
	log.WithFields(log.Fields{"value": value, "replace": replace}).Debug("Found java.security.properties in the image configuration")

	content, err := readImageFile(fs, value, config.WorkingDir)
	if err != nil {
		// For example, the file is mounted only when the container runs.
		log.WithError(err).WithField("value", value).Warn("Failed to read file specified via java.security.properties. Continuing without")
		return nil, false, nil
	}
	// A file that is read but cannot be parsed is returned as an error, which stops the analysis.
	additionalSecurityProperties, err := properties.LoadString(string(content))
	return additionalSecurityProperties, replace, err
}

// readImageFile reads the file a java.security.properties value names.
// Like the JVM, it resolves a relative path against the working directory.
func readImageFile(fs filesystem.Filesystem, name string, workingDir string) ([]byte, error) {
	if name == "" {
		return nil, fmt.Errorf("no file name given")
	}
	if !path.IsAbs(name) {
		name = path.Join(workingDir, name)
	}
	readCloser, err := fs.Open(path.Join("/", name))
	if err != nil {
		return nil, err
	}
	return filesystem.ReadAllAndClose(readCloser)
}

// securityPropertiesValue returns the value the JVM would see for java.security.properties.
// HotSpot reads options from JAVA_TOOL_OPTIONS, then the command line, then _JAVA_OPTIONS.
// The launcher puts JDK_JAVA_OPTIONS in front of the other command line arguments.
// If the property is set more than once, the last value wins. Returns "" if not set.
func securityPropertiesValue(config v1.Config) string {
	options := environmentOptions(config.Env, "JAVA_TOOL_OPTIONS")
	options = append(options, environmentOptions(config.Env, "JDK_JAVA_OPTIONS")...)
	// Entrypoint comes before Cmd. Each element is split on whitespace, so that
	// shell commands (/bin/sh -c 'java -D... -jar app.jar') become separate arguments.
	for _, elements := range [][]string{config.Entrypoint, config.Cmd} {
		for _, element := range elements {
			options = append(options, strings.Fields(element)...)
		}
	}
	options = append(options, environmentOptions(config.Env, "_JAVA_OPTIONS")...)

	var value string
	for _, option := range options {
		if v, found := strings.CutPrefix(option, "-Djava.security.properties="); found {
			value = v
		}
	}
	return value
}

// environmentOptions returns the options in the environment variable key.
// A repeated key takes its last value, entries without "=" are skipped.
func environmentOptions(env []string, key string) []string {
	var value string
	for _, entry := range env {
		if k, v, found := strings.Cut(entry, "="); found && k == key {
			value = v
		}
	}
	return strings.Fields(value)
}
