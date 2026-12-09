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
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/cbomkit/cbomkit-theia/scanner"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setupTest resets global state and prepares a temp config directory.
// Returns the config directory path.
func setupTest(t *testing.T) string {
	t.Helper()

	// Reset Viper and the flag values before each config test.
	viper.Reset()
	activatedPlugins = scanner.GetAllPluginNames()
	rootCmd.PersistentFlags().Lookup("plugins").Changed = false
	ignorePatterns = []string{}
	logLevel = "info"
	rootCmd.PersistentFlags().Lookup("log-level").Changed = false
	cfgFile = ""

	// Isolate runtime settings from the environment and other tests.
	t.Setenv("THEIA_PLUGINS", "")
	t.Setenv("THEIA_LOG_LEVEL", "")
	previousLogLevel := log.GetLevel()
	t.Cleanup(func() { log.SetLevel(previousLogLevel) })
	return t.TempDir()
}

// writeConfigFile creates a config.yaml in the given directory with specified plugins.
func writeConfigFile(t *testing.T, dir string, plugins []string) {
	t.Helper()
	content := "plugins:\n"
	for _, p := range plugins {
		content += "  - " + p + "\n"
	}
	err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(content), 0644)
	assert.NoError(t, err)
}

// runInitConfigWithDir loads the test fixture through the CLI's config initializer.
func runInitConfigWithDir(t *testing.T, configDir string) {
	t.Helper()
	cfgFile = filepath.Join(configDir, "config.yaml")
	require.NoError(t, bindPersistentFlags())
	initConfig()
}

func TestPluginFlag_FiltersSinglePlugin(t *testing.T) {
	configDir := setupTest(t)
	writeConfigFile(t, configDir, scanner.GetAllPluginNames())

	// Simulate --plugins flag set to "certificates"
	activatedPlugins = []string{"certificates"}
	rootCmd.PersistentFlags().Lookup("plugins").Changed = true

	runInitConfigWithDir(t, configDir)

	got := viper.GetStringSlice("plugins")
	assert.Equal(t, []string{"certificates"}, got)
}

func TestPluginFlag_FiltersMultiplePlugins(t *testing.T) {
	configDir := setupTest(t)
	writeConfigFile(t, configDir, scanner.GetAllPluginNames())

	// Simulate --plugins flag set to "certificates,secrets"
	activatedPlugins = []string{"certificates", "secrets"}
	rootCmd.PersistentFlags().Lookup("plugins").Changed = true

	runInitConfigWithDir(t, configDir)

	got := viper.GetStringSlice("plugins")
	sort.Strings(got)
	assert.Equal(t, []string{"certificates", "secrets"}, got)
}

func TestPluginFlag_OverridesConfigFileSubset(t *testing.T) {
	configDir := setupTest(t)

	// Config has only certificates and secrets
	writeConfigFile(t, configDir, []string{"certificates", "secrets"})

	// User explicitly passes --plugins=opensslconf
	activatedPlugins = []string{"opensslconf"}
	rootCmd.PersistentFlags().Lookup("plugins").Changed = true

	runInitConfigWithDir(t, configDir)

	// Flag value should take priority over config
	got := viper.GetStringSlice("plugins")
	assert.Equal(t, []string{"opensslconf"}, got)

	// Config file should NOT be modified
	configContent, err := os.ReadFile(filepath.Join(configDir, "config.yaml"))
	assert.NoError(t, err)
	assert.Contains(t, string(configContent), "certificates")
	assert.Contains(t, string(configContent), "secrets")
	assert.NotContains(t, string(configContent), "opensslconf")
}

func TestConfigFile_SubsetOfPluginsRespected(t *testing.T) {
	configDir := setupTest(t)

	// Config has only "certificates" and "secrets"
	writeConfigFile(t, configDir, []string{"certificates", "secrets"})

	// Flag NOT changed (user didn't pass --plugins)
	runInitConfigWithDir(t, configDir)

	// Should return only the config file's subset
	got := viper.GetStringSlice("plugins")
	sort.Strings(got)
	assert.Equal(t, []string{"certificates", "secrets"}, got)

	// Config file should NOT have been modified (no invalid entries)
	configContent, err := os.ReadFile(filepath.Join(configDir, "config.yaml"))
	assert.NoError(t, err)
	assert.Contains(t, string(configContent), "certificates")
	assert.Contains(t, string(configContent), "secrets")
	assert.NotContains(t, string(configContent), "javasecurity")
}

func TestConfigFile_InvalidPluginsRemoved(t *testing.T) {
	configDir := setupTest(t)

	// Simulate an existing config that still lists the removed CA plugin.
	writeConfigFile(t, configDir, []string{"certificates", "problematicca", "secrets"})

	runInitConfigWithDir(t, configDir)

	// Viper should only have valid plugins
	got := viper.GetStringSlice("plugins")
	sort.Strings(got)
	assert.Equal(t, []string{"certificates", "secrets"}, got)

	// Config file should have been updated to remove invalid entry
	configContent, err := os.ReadFile(filepath.Join(configDir, "config.yaml"))
	assert.NoError(t, err)
	assert.Contains(t, string(configContent), "certificates")
	assert.Contains(t, string(configContent), "secrets")
	assert.NotContains(t, string(configContent), "problematicca")
}

func TestConfigFile_SinglePluginRespected(t *testing.T) {
	configDir := setupTest(t)

	// Config has only one plugin
	writeConfigFile(t, configDir, []string{"secrets"})

	runInitConfigWithDir(t, configDir)

	got := viper.GetStringSlice("plugins")
	assert.Equal(t, []string{"secrets"}, got)
}

func TestConfigFile_AllPlugins_NoModification(t *testing.T) {
	configDir := setupTest(t)

	allPlugins := scanner.GetAllPluginNames()
	writeConfigFile(t, configDir, allPlugins)

	runInitConfigWithDir(t, configDir)

	got := viper.GetStringSlice("plugins")
	sort.Strings(got)
	expected := make([]string, len(allPlugins))
	copy(expected, allPlugins)
	sort.Strings(expected)
	assert.Equal(t, expected, got)
}

func TestConfigFile_NewConfigDoesNotSaveFlags(t *testing.T) {
	for _, test := range []struct {
		name           string
		explicitConfig bool
	}{
		{name: "default path"},
		{name: "extensionless path", explicitConfig: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Isolate the first run and choose the config destination.
			home := setupTest(t)
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			configDir := filepath.Join(home, ".cbomkit-theia")
			path := filepath.Join(configDir, "config.yaml")
			if test.explicitConfig {
				path = filepath.Join(home, "custom-config")
				cfgFile = path
			}

			// Apply flag overrides through the config initializer.
			require.NoError(t, bindPersistentFlags())
			activatedPlugins = []string{"certificates"}
			rootCmd.PersistentFlags().Lookup("plugins").Changed = true
			logLevel = "debug"
			rootCmd.PersistentFlags().Lookup("log-level").Changed = true
			initConfig()

			// Compare the current scan's settings with the generated file.
			assert.Equal(t, []string{"certificates"}, viper.GetStringSlice("plugins"))
			assert.Equal(t, log.DebugLevel, log.GetLevel())

			fileConfig := viper.New()
			fileConfig.SetConfigType(configType)
			fileConfig.SetConfigFile(path)
			require.NoError(t, fileConfig.ReadInConfig())
			assert.ElementsMatch(t, scanner.GetAllPluginNames(), fileConfig.GetStringSlice("plugins"))
			assert.Equal(t, "info", fileConfig.GetString("log_level"))
			if test.explicitConfig {
				assert.NoDirExists(t, configDir)
			}
		})
	}
}

func TestConfigFile_StalePluginCleanupDoesNotSaveFlags(t *testing.T) {
	// Load a config with a stale plugin and override logging for this run.
	configDir := setupTest(t)
	path := filepath.Join(configDir, "config.yaml")
	content := "plugins: [certificates, nonexistent_plugin]\nlog_level: warn\nignore: [build/]\n"
	require.NoError(t, os.WriteFile(path, []byte(content), 0644))
	logLevel = "debug"
	rootCmd.PersistentFlags().Lookup("log-level").Changed = true
	runInitConfigWithDir(t, configDir)

	// Check that the cleanup changes only the stored plugin list.
	assert.Equal(t, []string{"certificates"}, viper.GetStringSlice("plugins"))
	assert.Equal(t, log.DebugLevel, log.GetLevel())

	fileConfig := viper.New()
	fileConfig.SetConfigFile(path)
	require.NoError(t, fileConfig.ReadInConfig())
	assert.Equal(t, []string{"certificates"}, fileConfig.GetStringSlice("plugins"))
	assert.Equal(t, "warn", fileConfig.GetString("log_level"))
	assert.Equal(t, []string{"build/"}, fileConfig.GetStringSlice("ignore"))
}

func TestConfigFile_MalformedConfigPreservesFiles(t *testing.T) {
	// Set up a malformed file that Viper discovers before config.yaml.
	home := setupTest(t)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	configDir := filepath.Join(home, ".cbomkit-theia")
	require.NoError(t, os.Mkdir(configDir, 0755))
	invalidPath := filepath.Join(configDir, "config.json")
	validPath := filepath.Join(configDir, "config.yaml")
	invalidConfig := "plugins: [\n"
	validConfig := "log_level: warn\n"
	require.NoError(t, os.WriteFile(invalidPath, []byte(invalidConfig), 0644))
	require.NoError(t, os.WriteFile(validPath, []byte(validConfig), 0644))

	// A parse failure should leave both files intact.
	initConfig()
	content, err := os.ReadFile(invalidPath)
	require.NoError(t, err)
	assert.Equal(t, invalidConfig, string(content))
	content, err = os.ReadFile(validPath)
	require.NoError(t, err)
	assert.Equal(t, validConfig, string(content))
}
