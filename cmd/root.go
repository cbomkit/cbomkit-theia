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

package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cbomkit/cbomkit-theia/provider/cyclonedx"
	"github.com/cbomkit/cbomkit-theia/scanner"
	"github.com/cbomkit/cbomkit-theia/scanner/plugins/certificates"
	log "github.com/sirupsen/logrus"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	cfgFile          string
	bomFilePath      string
	activatedPlugins []string
	ignorePatterns   []string
	logLevel         string
)

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
	Use:           "cbomkit-theia",
	Short:         "CBOMkit-theia analyzes cryptographic assets in a container image or directory",
	SilenceErrors: true,
	Long: `
 ██████╗██████╗  ██████╗ ███╗   ███╗██╗  ██╗██╗████████╗████████╗██╗  ██╗███████╗██╗ █████╗ 
██╔════╝██╔══██╗██╔═══██╗████╗ ████║██║ ██╔╝██║╚══██╔══╝╚══██╔══╝██║  ██║██╔════╝██║██╔══██╗
██║     ██████╔╝██║   ██║██╔████╔██║█████╔╝ ██║   ██║█████╗██║   ███████║█████╗  ██║███████║
██║     ██╔══██╗██║   ██║██║╚██╔╝██║██╔═██╗ ██║   ██║╚════╝██║   ██╔══██║██╔══╝  ██║██╔══██║
╚██████╗██████╔╝╚██████╔╝██║ ╚═╝ ██║██║  ██╗██║   ██║      ██║   ██║  ██║███████╗██║██║  ██║
 ╚═════╝╚═════╝  ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝   ╚═╝      ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝╚═╝  ╚═╝ by IBM Research

CBOMkit-theia analyzes cryptographic assets in a container image or directory.
It is part of CBOMkit (https://github.com/cbomkit/cbomkit) donated to PQCA by IBM Research.

--> Disclaimer: CBOMkit-theia does *not* perform source code scanning <--
--> Use https://github.com/cbomkit/sonar-cryptography for source code scanning <--

Features
- Find certificates in your image/directory
- Find keys in your image/directory
- Find secrets in your image/directory
- Verify the excitability of cryptographic assets in a CBOM (requires --bom to be set)
- Output: Enriched CBOM to stdout/console

Supported image/filesystem sources:
- local directory 
- local application with dockerfile (ready to be build)
- local docker image from docker daemon
- local docker image as TAR archive
- local OCI image as directory
- local OCI image as TAR archive
- OCI image from OCI registry
- docker image from dockerhub registry
- image from singularity

Supported BOM formats (input & output):
- CycloneDX JSON 1.6 and 1.7

Examples:
cbomkit-theia dir my/cool/directory
cbomkit-theia image nginx` +
		"\n\n" + getPluginExplanations(),
}

// Execute runs the selected command and reports any failure through Logrus.
func Execute() {
	if command, err := rootCmd.ExecuteC(); err != nil {
		// Fall back to the CLI name if Cobra could not identify a command.
		commandName := rootCmd.Name()
		if command != nil {
			commandName = command.Name()
		}

		// Report the failure once at the CLI boundary.
		log.WithField("command", commandName).Error(err)
		os.Exit(1)
	}
}

func init() {
	// add image command
	rootCmd.AddCommand(imageCommand)
	rootCmd.AddCommand(dirCommand)
	// read in config file and ENV variables if set
	cobra.OnInitialize(initConfig)
	// add config flag
	rootCmd.
		PersistentFlags().
		StringVar(&cfgFile, "config", "", "config file (default is $HOME/.cbomkit-theia.yaml)")

	// add bom flag
	rootCmd.
		PersistentFlags().
		StringVarP(&bomFilePath, "bom", "b", "", "BOM file to be verified and enriched")
	err := rootCmd.MarkPersistentFlagFilename("bom", ".json")
	if err != nil {
		log.Error(err)
		return
	}

	// An explicit version selects a new BOM or checks the submitted BOM's version.
	rootCmd.PersistentFlags().String("spec-version", string(cyclonedx.BOMVersion17),
		"CycloneDX specification version (1.6 or 1.7). Must match the input version when used with --bom")

	// add plugins
	rootCmd.
		PersistentFlags().
		StringSliceVarP(&activatedPlugins, "plugins", "p", scanner.GetAllPluginNames(), "list of plugins to use")

	// add ignore patterns
	rootCmd.
		PersistentFlags().
		StringSliceVar(&ignorePatterns, "ignore", []string{}, "file path patterns to ignore during scanning (glob syntax, e.g. 'testdata/,*.tmp')")

	// add OS trust store scan flag
	rootCmd.PersistentFlags().Bool("exclude-os-trust-store", false, "skip the CA certificates of the base OS image's trust store (/etc/ssl/certs, /usr/share/ca-certificates, etc.). Note: CAs added to /usr/local/share/ca-certificates are NOT ignored")

	// add log level flag
	rootCmd.
		PersistentFlags().
		StringVar(&logLevel, "log-level", "info", "log level (trace, debug, info, warn, error, fatal, panic)")

	if err := bindPersistentFlags(); err != nil {
		log.Error(err)
		return
	}
}

func requestedBOMVersion(cmd *cobra.Command) (cyclonedx.BOMVersion, error) {
	// Leave the version unspecified unless the user supplied the flag.
	flags := cmd.Flags()
	if !flags.Changed("spec-version") {
		return "", nil
	}

	// Reject invalid values before opening the scan source.
	value, err := flags.GetString("spec-version")
	if err != nil {
		return "", err
	}
	if value == "" {
		return "", errors.New("invalid --spec-version: a version is required")
	}
	version, err := cyclonedx.ParseBOMVersion(value)
	if err != nil {
		return "", fmt.Errorf("invalid --spec-version: %w", err)
	}
	return version, nil
}

// bindPersistentFlags binds the persistent flags whose value overrides the
// config file to their viper keys.
// --ignore is not bound, as it's meant to be additive.
// Binding it would make the flag replace the config file's "ignore" list,
// and viper.WriteConfig would save its value into the config file.
func bindPersistentFlags() error {
	for key, flag := range map[string]string{
		"plugins":                            "plugins",
		"log_level":                          "log-level",
		certificates.ExcludesOsTrustStoreKey: "exclude-os-trust-store",
	} {
		if err := viper.BindPFlag(key, rootCmd.PersistentFlags().Lookup(flag)); err != nil {
			return err
		}
	}
	return nil
}

const (
	configName = "config"
	configType = "yaml"
)

// initConfig loads the stored configuration and applies runtime settings.
func initConfig() {
	// Use the explicit file or look for the managed config in the home directory.
	var configDir string
	viper.SetConfigType(configType)
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			log.WithError(err).Error("Could not locate the configuration directory")
			return
		}
		configDir = filepath.Join(home, ".cbomkit-theia")
		viper.SetConfigName(configName)
		viper.AddConfigPath(configDir)
	}

	// Share the built-in defaults between runtime lookup and first-run creation.
	allPlugins := scanner.GetAllPluginNames()
	defaults := map[string]any{
		"docker_host":                        "unix:///var/run/docker.sock",
		"plugins":                            allPlugins,
		"ignore":                             []string{},
		"log_level":                          "info",
		certificates.ExcludesOsTrustStoreKey: false,
	}
	for key, value := range defaults {
		viper.SetDefault(key, value)
	}

	// Create a missing config or clean up plugins from an existing file.
	var configNotFound viper.ConfigFileNotFoundError
	switch err := viper.ReadInConfig(); {
	case err == nil:
		if !rootCmd.PersistentFlags().Changed("plugins") {
			if err := pruneStalePlugins(allPlugins); err != nil {
				log.WithError(err).Error("Could not save the updated plugin list")
			}
		}
	case errors.As(err, &configNotFound), errors.Is(err, os.ErrNotExist):
		if err := writeDefaultConfig(configDir, defaults); err != nil {
			log.WithError(err).Error("Could not write the default configuration")
		}
	default:
		log.WithError(err).Error("Could not read the configuration file")
	}

	// Apply the runtime overrides after handling the stored configuration.
	if err := viper.BindPFlag("docker_host", imageCommand.PersistentFlags().Lookup("docker_host")); err != nil {
		log.WithError(err).Error("Could not bind the Docker host flag")
		return
	}
	viper.SetEnvPrefix("THEIA")
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	viper.AutomaticEnv()
	SetLogLevel(viper.GetString("log_level"))
}

func writeDefaultConfig(configDir string, defaults map[string]any) error {
	// Resolve the target and create the directory for the managed config.
	target := cfgFile
	if target == "" {
		if err := os.MkdirAll(configDir, 0o755); err != nil {
			return err
		}
		target = filepath.Join(configDir, configName+"."+configType)
	}

	// Write defaults through a Viper instance without runtime bindings.
	fileConfig := viper.New()
	fileConfig.SetConfigType(configType)
	for key, value := range defaults {
		fileConfig.Set(key, value)
	}
	return fileConfig.SafeWriteConfigAs(target)
}

func pruneStalePlugins(allPlugins []string) error {
	// Keep recognized plugin names in configuration order.
	configuredPlugins := viper.GetStringSlice("plugins")
	var validPlugins []string
	for _, plugin := range configuredPlugins {
		if slices.Contains(allPlugins, plugin) {
			validPlugins = append(validPlugins, plugin)
		}
	}
	if len(validPlugins) == len(configuredPlugins) {
		return nil
	}

	// Use the cleaned list for the current scan even if saving fails.
	viper.Set("plugins", validPlugins)

	// Load the stored settings into a file-only Viper instance to update plugins.
	fileConfig := viper.New()
	fileConfig.SetConfigType(configType)
	fileConfig.SetConfigFile(viper.ConfigFileUsed())
	if err := fileConfig.ReadInConfig(); err != nil {
		return err
	}
	fileConfig.Set("plugins", validPlugins)
	return fileConfig.WriteConfig()
}

// SetLogLevel sets the logrus log level based on the provided string
func SetLogLevel(levelStr string) {
	level, err := log.ParseLevel(levelStr)
	if err != nil {
		log.WithField("level", levelStr).WithError(err).Warn("Invalid log level, defaulting to 'info'")
		log.SetLevel(log.InfoLevel)
		return
	}
	log.SetLevel(level)
}

func getPluginExplanations() string {
	out := "Plugin Explanations:\n"
	for name, constructor := range scanner.GetAllPluginConstructors() {
		p, err := constructor()
		if err != nil {
			panic(err)
		}
		out += fmt.Sprintf("> \"%v\": %v\n%v\n\n", name, p.GetName(), p.GetExplanation())
	}
	return out
}
