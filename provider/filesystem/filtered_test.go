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

package filesystem

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	log "github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewFilteredFilesystem_NoPatterns(t *testing.T) {
	plain := NewPlainFilesystem(".")
	result := NewFilteredFilesystem(plain, nil)
	// Should return the inner filesystem directly when no patterns
	assert.Equal(t, plain, result)

	result = NewFilteredFilesystem(plain, []string{})
	assert.Equal(t, plain, result)
}

func TestFilteredFilesystem_ShouldIgnore(t *testing.T) {
	paths := []string{
		"testdata/cert.pem",
		"testdata/sub/file.txt",
		"testdata_backup/file.txt",
		"vendor/lib/file.go",
		"file.tmp",
		"some/path/file.tmp",
		"secret.key",
		"sub/secret.key",
		"docs/manual.pdf",
		"docs/intro/manual.pdf",
		"pages/i/page.ts",
		"pages/[id]/page.ts",
		"certificates/cert.pem",
		"src/main.go",
		"file.txt",
	}

	// pattern -> ignored paths, every other path must not be ignored
	tests := map[string][]string{
		"testdata/":     {"testdata/cert.pem", "testdata/sub/file.txt"},
		"vendor/":       {"vendor/lib/file.go"},
		"*.tmp":         {"file.tmp", "some/path/file.tmp"},
		"secret.key":    {"secret.key", "sub/secret.key"},
		"docs/**/*.pdf": {"docs/manual.pdf", "docs/intro/manual.pdf"},
		"pages/[id]/":   {"pages/i/page.ts"},    // "[id]" is a character class, will only match i/ and d/
		`pages/\[id\]/`: {"pages/[id]/page.ts"}, // escaped, matches literally
	}
	for pattern, ignored := range tests {
		fs := &FilteredFilesystem{inner: NewPlainFilesystem("."), patterns: []string{pattern}}
		for _, path := range paths {
			t.Run(pattern+"/"+path, func(t *testing.T) {
				assert.Equal(t, slices.Contains(ignored, path), fs.shouldIgnore(path))
			})
		}
	}
}

func TestFilteredFilesystem_WalkDir(t *testing.T) {
	// Create a temporary directory structure for testing
	tmpDir := t.TempDir()

	// Create files
	files := []string{
		"src/main.go",
		"src/util.go",
		"testdata/cert.pem",
		"testdata/key.pem",
		"vendor/lib.go",
		"README.md",
		"temp.tmp",
	}

	for _, f := range files {
		path := filepath.Join(tmpDir, f)
		err := os.MkdirAll(filepath.Dir(path), 0755)
		assert.NoError(t, err)
		err = os.WriteFile(path, []byte("test"), 0644)
		assert.NoError(t, err)
	}

	plain := NewPlainFilesystem(tmpDir)
	patterns := []string{"testdata/", "vendor/", "*.tmp"}
	filtered := NewFilteredFilesystem(plain, patterns)

	var walked []string
	err := filtered.WalkDir(func(path string) error {
		walked = append(walked, path)
		return nil
	})

	assert.NoError(t, err)
	assert.Contains(t, walked, "src/main.go")
	assert.Contains(t, walked, "src/util.go")
	assert.Contains(t, walked, "README.md")
	assert.NotContains(t, walked, "testdata/cert.pem")
	assert.NotContains(t, walked, "testdata/key.pem")
	assert.NotContains(t, walked, "vendor/lib.go")
	assert.NotContains(t, walked, "temp.tmp")
}

func TestFilteredFilesystem_WalkDirOnlyPrunesDirPatterns(t *testing.T) {
	tmpDir := t.TempDir()
	for _, f := range []string{"cache.tmp/cert.pem", "docs/sub/cert.pem", "src/build/cert.pem", "certs.pem/cert.crt"} {
		path := filepath.Join(tmpDir, f)
		assert.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		assert.NoError(t, os.WriteFile(path, []byte("test"), 0o644))
	}

	walk := func(pattern string) []string {
		var walked []string
		err := NewFilteredFilesystem(NewPlainFilesystem(tmpDir), []string{pattern}).WalkDir(func(path string) error {
			walked = append(walked, path)
			return nil
		})
		assert.NoError(t, err)
		return walked
	}

	assert.Contains(t, walk("*.tmp"), "cache.tmp/cert.pem")
	assert.NotContains(t, walk("cache.tmp/"), "cache.tmp/cert.pem")

	assert.Contains(t, walk("docs/*"), "docs/sub/cert.pem")
	assert.NotContains(t, walk("docs/"), "docs/sub/cert.pem")

	assert.Contains(t, walk("build"), "src/build/cert.pem")
	assert.NotContains(t, walk("src/build/"), "src/build/cert.pem")

	assert.Contains(t, walk("*.pem"), "certs.pem/cert.crt")
	assert.NotContains(t, walk("certs.pem/"), "certs.pem/cert.crt")
}

func TestFilteredFilesystem_DelegatesMethods(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "test.txt")
	err := os.WriteFile(testFile, []byte("hello"), 0644)
	assert.NoError(t, err)

	plain := NewPlainFilesystem(tmpDir)
	filtered := NewFilteredFilesystem(plain, []string{"*.tmp"})

	// Test Open
	rc, err := filtered.Open("test.txt")
	assert.NoError(t, err)
	rc.Close()

	// Test Exists
	exists, err := filtered.Exists("test.txt")
	assert.NoError(t, err)
	assert.True(t, exists)

	exists, err = filtered.Exists("nonexistent.txt")
	assert.NoError(t, err)
	assert.False(t, exists)

	// Test GetConfig
	_, ok := filtered.GetConfig()
	assert.False(t, ok)

	// Test GetIdentifier
	assert.Contains(t, filtered.GetIdentifier(), tmpDir)
}

func TestFilteredFilesystem_CommentsAndEmptyLines(t *testing.T) {
	inner := NewPlainFilesystem(".")
	patterns := []string{
		"# comment",
		"",
		"  # indented comment",
		"  ",
		"*.log",
	}
	fs := &FilteredFilesystem{inner: inner, patterns: patterns}

	// Comments and empty lines should not affect matching
	assert.False(t, fs.shouldIgnore("src/main.go"))
	assert.True(t, fs.shouldIgnore("output.log"))
}

func TestLoadIgnorePatterns(t *testing.T) {
	tmpDir := t.TempDir()

	// Create .cbomkitignore file
	ignoreContent := "# Test ignore file\ntestdata/\n*.tmp\n\nvendor/\n"
	err := os.WriteFile(filepath.Join(tmpDir, IgnoreFileName), []byte(ignoreContent), 0644)
	assert.NoError(t, err)

	configPatterns := []string{"build/"}
	cliPatterns := []string{"*.log"}

	patterns := LoadIgnorePatterns(tmpDir, configPatterns, cliPatterns)

	assert.Contains(t, patterns, "testdata/")
	assert.Contains(t, patterns, "*.tmp")
	assert.Contains(t, patterns, "vendor/")
	assert.Contains(t, patterns, "build/")
	assert.Contains(t, patterns, "*.log")
	// Comments and empty lines should be excluded
	assert.NotContains(t, patterns, "# Test ignore file")
	assert.NotContains(t, patterns, "")
}

func TestLoadIgnorePatterns_NoIgnoreFile(t *testing.T) {
	tmpDir := t.TempDir()

	configPatterns := []string{"build/"}
	cliPatterns := []string{"*.log"}

	patterns := LoadIgnorePatterns(tmpDir, configPatterns, cliPatterns)

	// Should still have config and CLI patterns
	assert.Contains(t, patterns, "build/")
	assert.Contains(t, patterns, "*.log")
	assert.Len(t, patterns, 2)
}

func TestLoadIgnorePatterns_EmptyRootPath(t *testing.T) {
	configPatterns := []string{"build/"}
	cliPatterns := []string{"*.log"}

	patterns := LoadIgnorePatterns("", configPatterns, cliPatterns)

	assert.Contains(t, patterns, "build/")
	assert.Contains(t, patterns, "*.log")
	assert.Len(t, patterns, 2)
}

func TestLoadIgnorePatterns_TrimsDeduplicatesAndWarns(t *testing.T) {
	// Capture log entries and restore the logger's hooks after the test.
	logger := log.StandardLogger()
	previousHooks := logger.ReplaceHooks(make(log.LevelHooks))
	t.Cleanup(func() { logger.ReplaceHooks(previousHooks) })
	hook := test.NewGlobal()

	// Trimming should deduplicate the valid pattern, and both invalid patterns should remain.
	patterns := LoadIgnorePatterns("", []string{" build/ ", "["}, []string{"build/", "[", "[cli"})
	assert.Equal(t, []string{"build/", "[", "[cli"}, patterns)

	// Each invalid pattern should warn once and identify its first source.
	entries := hook.AllEntries()
	require.Len(t, entries, 2)
	assert.Equal(t, log.WarnLevel, entries[0].Level)
	assert.Contains(t, entries[0].Message, "'[' (from config file or THEIA_IGNORE)")
	assert.Equal(t, log.WarnLevel, entries[1].Level)
	assert.Contains(t, entries[1].Message, "'[cli' (from --ignore flag)")
}
