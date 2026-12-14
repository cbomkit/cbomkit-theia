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

package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func runCLI(t *testing.T, args ...string) (error, string, *test.Hook) {
	t.Helper()
	dir := setupTest(t)
	bomFilePath = ""
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	require.NoError(t, bindPersistentFlags())

	stdout, err := os.Create(filepath.Join(t.TempDir(), "stdout"))
	require.NoError(t, err)
	realStdout := os.Stdout
	os.Stdout = stdout
	defer func() { os.Stdout = realStdout }()

	hook := test.NewGlobal()
	t.Cleanup(hook.Reset)
	rootCmd.SetArgs(args)
	t.Cleanup(func() { rootCmd.SetArgs(nil) })
	runErr := rootCmd.Execute()

	out, err := os.ReadFile(stdout.Name())
	require.NoError(t, err)
	return runErr, string(out), hook
}

func warnings(hook *test.Hook) string {
	var b strings.Builder
	for _, entry := range hook.AllEntries() {
		if entry.Level <= logrus.WarnLevel {
			b.WriteString(entry.Message)
			for k, v := range entry.Data {
				b.WriteString(" ")
				b.WriteString(k)
				b.WriteString("=")
				if s, ok := v.(string); ok {
					b.WriteString(s)
				} else if e, ok := v.(error); ok {
					b.WriteString(e.Error())
				}
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}

func TestFailedScanIsAnError(t *testing.T) {
	t.Run("non-existent directory", func(t *testing.T) {
		err, stdout, _ := runCLI(t, "dir", filepath.Join(t.TempDir(), "missing"))
		assert.Error(t, err)
		assert.Empty(t, stdout)
	})

	t.Run("non-existent image", func(t *testing.T) {
		err, stdout, _ := runCLI(t, "image", "docker-archive:"+filepath.Join(t.TempDir(), "missing.tar"))
		assert.Error(t, err)
		assert.Empty(t, stdout)
	})

	t.Run("non-existent BOM", func(t *testing.T) {
		err, stdout, _ := runCLI(t, "--bom", filepath.Join(t.TempDir(), "missing.json"), "dir", t.TempDir())
		assert.Error(t, err)
		assert.Empty(t, stdout)
	})
}

func TestUnscannablePaths(t *testing.T) {
	t.Run("unreadable directory", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Fail()
		}
		root := t.TempDir()
		locked := filepath.Join(root, "locked")
		require.NoError(t, os.Mkdir(locked, 0o000))
		t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })

		err, stdout, hook := runCLI(t, "dir", root)
		assert.NoError(t, err)
		assert.Contains(t, stdout, `"bomFormat": "CycloneDX"`)
		assert.Contains(t, warnings(hook), "locked")
	})

	t.Run("symlink cycle", func(t *testing.T) {
		root := t.TempDir()
		require.NoError(t, os.Symlink("b", filepath.Join(root, "a")))
		require.NoError(t, os.Symlink("a", filepath.Join(root, "b")))

		err, stdout, hook := runCLI(t, "dir", root)
		assert.NoError(t, err)
		assert.Contains(t, stdout, `"bomFormat": "CycloneDX"`)
		assert.Contains(t, warnings(hook), "symlink")
	})
}
