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
	"testing"

	"github.com/stretchr/testify/assert"
)

// WalkDir must skip directories that are deleted after being listed.
func TestFilesystem_WalkDirSkipsDeletedDirectories(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b", "c.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	var visited []string
	err := NewPlainFilesystem(dir).WalkDir(func(p string) error {
		visited = append(visited, p)

		// WalkDir visits entries in lexical order, a.txt comes before b,
		// dir 'b' is deleted after a.txt is visited, but WalkDir will still try to visit.
		if p == "a.txt" {
			return os.RemoveAll(filepath.Join(dir, "b"))
		}
		return nil
	})

	assert.NoError(t, err)
	assert.Equal(t, []string{"a.txt"}, visited)
}

// WalkDir must skip a directory that is replaced by a regular file after being listed.
func TestFilesystem_WalkDirSkipsDirectoryReplacedByFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b", "c.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	var visited []string
	err := NewPlainFilesystem(dir).WalkDir(func(p string) error {
		visited = append(visited, p)

		// WalkDir visits entries in lexical order, a.txt comes before b,
		// dir 'b' is replaced by a file named b after a.txt is read.
		if p == "a.txt" {
			if err := os.RemoveAll(filepath.Join(dir, "b")); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(dir, "b"), []byte("x"), 0o644)
		}
		return nil
	})

	assert.NoError(t, err)
	assert.Equal(t, []string{"a.txt"}, visited)
}
