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

package docker

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	logtest "github.com/sirupsen/logrus/hooks/test"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cbomkit/cbomkit-theia/provider/filesystem"
)

var testFiles = []string{
	"secret.key",
	"sub/secret.key",
	"vendor/lib.go",
	"docs/sub/file.txt",
	"a/vendor/lib.go",
	"pages/[id]/page.ts",
}

// newTestImage writes testFiles to a single layer image archive and loads it
func newTestImage(t *testing.T) Layer {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range testFiles {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: f, Typeflag: tar.TypeReg, Mode: 0o644}))
	}
	require.NoError(t, tw.Close())

	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(buf.Bytes())), nil
	})
	require.NoError(t, err)
	img, err := mutate.AppendLayers(empty.Image, layer)
	require.NoError(t, err)

	archive := filepath.Join(t.TempDir(), "image.tar")
	require.NoError(t, tarball.WriteToFile(archive, name.MustParseReference("test:latest"), img))
	image, err := GetImage("docker-archive:" + archive)
	require.NoError(t, err)
	t.Cleanup(image.TearDown)
	return GetSquashedFilesystem(image).(Layer)
}

// skipRecorder wraps a DirSkippingWalker and records the directories it was told to skip.
// The unix test proves correct pruning with an unreadable dir, which fails the walk if it is entered.
// An image layer is walked in memory, so entering a dir never fails. Recording skipped dirs is
// the only way to verify correct pruning.
type skipRecorder struct {
	filesystem.Filesystem
	skipped []string
}

func (r *skipRecorder) WalkDirSkipping(fn filesystem.FilePathAnalysisFunc, skipDir func(path string) bool) error {
	return r.Filesystem.(filesystem.DirSkippingWalker).WalkDirSkipping(fn, func(p string) bool {
		skip := skipDir(p)
		if skip {
			r.skipped = append(r.skipped, strings.TrimPrefix(p, "/"))
		}
		return skip
	})
}

// Ignore patterns must give the same result on an image and a local dir with the same files
func TestLayer_WalkDirMatchesPlainFilesystem(t *testing.T) {
	root := t.TempDir()
	for _, f := range testFiles {
		p := filepath.Join(root, f)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, nil, 0o644))
	}
	filesystems := map[string]filesystem.Filesystem{
		"dir":   filesystem.NewPlainFilesystem(root),
		"image": newTestImage(t),
	}

	tests := map[string]struct {
		ignored []string
		skipped []string
	}{
		"vendor/":       {ignored: []string{"vendor/lib.go"}, skipped: []string{"vendor"}},
		"/vendor/":      {ignored: []string{"vendor/lib.go"}, skipped: []string{"vendor"}},
		"./vendor/**":   {ignored: []string{"vendor/lib.go"}, skipped: []string{"vendor"}},
		"secret.key":    {ignored: []string{"secret.key", "sub/secret.key"}},
		"/secret.key":   {ignored: []string{"secret.key"}},
		"docs/*":        {}, // direct children only, docs/sub/ is still walked
		"**/vendor/":    {ignored: []string{"vendor/lib.go", "a/vendor/lib.go"}, skipped: []string{"vendor", "a/vendor"}},
		"pages/[id]/":   {}, // "[id]" is a character class, it matches only i/ and d/
		`pages/\[id\]/`: {ignored: []string{"pages/[id]/page.ts"}, skipped: []string{"pages/[id]"}},
		// every top-level dir is pruned, so nested dirs like docs/sub are never reached
		"**":  {ignored: testFiles, skipped: []string{"sub", "vendor", "docs", "a", "pages"}},
		"/**": {ignored: testFiles, skipped: []string{"sub", "vendor", "docs", "a", "pages"}},
	}
	for pattern, tt := range tests {
		var expected []string
		for _, f := range testFiles {
			if !slices.Contains(tt.ignored, f) {
				expected = append(expected, f)
			}
		}
		for name, fs := range filesystems {
			t.Run(name+"/"+pattern, func(t *testing.T) {
				recorder := &skipRecorder{Filesystem: fs}
				var walked []string
				err := filesystem.NewFilteredFilesystem(recorder, []string{pattern}).WalkDir(func(p string) error {
					walked = append(walked, strings.TrimPrefix(p, "/"))
					return nil
				})
				require.NoError(t, err)
				assert.ElementsMatch(t, expected, walked)
				assert.ElementsMatch(t, tt.skipped, recorder.skipped)
			})
		}
	}
}

// A skipped dir must not be descended into
func TestLayer_WalkDirSkipping(t *testing.T) {
	var asked, walked []string
	err := newTestImage(t).WalkDirSkipping(func(p string) error {
		walked = append(walked, p)
		return nil
	}, func(p string) bool {
		asked = append(asked, p)
		return p == "/vendor"
	})
	require.NoError(t, err)

	assert.Contains(t, asked, "/vendor")
	assert.NotContains(t, walked, "/vendor/lib.go")
	assert.Len(t, walked, len(testFiles)-1)
}

func newImageFromTarball(t *testing.T, headers []*tar.Header) Layer {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range headers {
		require.NoError(t, tw.WriteHeader(h))
	}
	require.NoError(t, tw.Close())

	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(buf.Bytes())), nil
	})
	require.NoError(t, err)
	img, err := mutate.AppendLayers(empty.Image, layer)
	require.NoError(t, err)

	archive := filepath.Join(t.TempDir(), "image.tar")
	require.NoError(t, tarball.WriteToFile(archive, name.MustParseReference("test:latest"), img))
	image, err := GetImage("docker-archive:" + archive)
	require.NoError(t, err)
	t.Cleanup(image.TearDown)
	return GetSquashedFilesystem(image).(Layer)
}

func TestLayer_WalkDirSymlinks(t *testing.T) {
	layer := newImageFromTarball(t, []*tar.Header{
		{Name: "usr/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "usr/lib/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "usr/lib/cert.pem", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "lib", Typeflag: tar.TypeSymlink, Linkname: "usr/lib"},
		{Name: "usr/lib/cert-link.pem", Typeflag: tar.TypeSymlink, Linkname: "cert.pem"},
		{Name: "loop/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "loop/up", Typeflag: tar.TypeSymlink, Linkname: ".."},
		{Name: "loop/root", Typeflag: tar.TypeSymlink, Linkname: "/"},
		{Name: "loop/a", Typeflag: tar.TypeSymlink, Linkname: "b"},
		{Name: "loop/b", Typeflag: tar.TypeSymlink, Linkname: "a"},
	})

	hook := logtest.NewGlobal()
	t.Cleanup(hook.Reset)

	type result struct {
		walked []string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		var walked []string
		err := layer.WalkDir(func(p string) error {
			walked = append(walked, p)
			return nil
		})
		done <- result{walked, err}
	}()

	select {
	case r := <-done:
		require.NoError(t, r.err)
		assert.ElementsMatch(t, []string{"/usr/lib/cert.pem"}, r.walked)
	case <-time.After(30 * time.Second):
		t.Fatal("walk did not finish")
	}

	var warned []string
	for _, entry := range hook.AllEntries() {
		if entry.Level <= logrus.WarnLevel {
			warned = append(warned, fmt.Sprint(entry.Message, entry.Data))
		}
	}
	assert.Condition(t, func() bool {
		for _, w := range warned {
			if strings.Contains(w, "/loop/a") || strings.Contains(w, "/loop/b") {
				return true
			}
		}
		return false
	}, "a -> b -> a cycle should be reported, got %v", warned)
}
