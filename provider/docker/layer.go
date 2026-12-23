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
	"errors"
	"fmt"
	"io"
	pathpkg "path"
	"strings"

	"github.com/cbomkit/cbomkit-theia/provider/filesystem"
	scannererrors "github.com/cbomkit/cbomkit-theia/scanner/errors"
	log "github.com/sirupsen/logrus"

	"github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/stereoscope/pkg/filetree"
	"github.com/anchore/stereoscope/pkg/filetree/filenode"
	"github.com/anchore/stereoscope/pkg/image"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// Layer Struct to represent a single layer in an ActiveImage
type Layer struct { // implements Filesystem and DirSkippingWalker
	*image.Layer
	index int
	image *ActiveImage
}

// This is to keep implementations consistent. In case the signature changes it won't compile.
var _ filesystem.DirSkippingWalker = Layer{}

// WalkDir Walk all files in the squashed layer using fn
func (layer Layer) WalkDir(fn filesystem.FilePathAnalysisFunc) error {
	return layer.WalkDirSkipping(fn, nil)
}

// the number of symlinks we tolerate walking before deciding we're in a cycle
const maxSymlinkHops = 20

// WalkDirSkipping Walk all files in the layer using fn without reading directories for which skipDir returns true.
// A nil skipDir will walk everything.
//
// Symlinks are not reported because the image necessarily has them in it anyway
// and would mean reporting the same result multiple times as we inevitably
// will find what it points to, and would start over pointlessly and forever.
// Additionally, cycle-like behavior (symlink -> symlink) beyond our limit is
// reported so we don't get stuck on it
func (layer Layer) WalkDirSkipping(fn filesystem.FilePathAnalysisFunc, skipDir func(path string) bool) error {
	symlinks := make(map[string]string)

	conditions := &filetree.WalkConditions{
		LinkOptions: []filetree.LinkResolutionOption{},
		ShouldContinueBranch: func(path file.Path, f filenode.FileNode) bool {
			if f.FileType == file.TypeSymLink {
				return false
			}
			if skipDir != nil && f.FileType == file.TypeDirectory {
				return !skipDir(string(path))
			}
			return true
		},
	}

	err := layer.SquashedTree.Walk(
		func(path file.Path, f filenode.FileNode) error {
			switch f.FileType {
			case file.TypeRegular, file.TypeHardLink:
			case file.TypeSymLink:
				symlinks[string(path)] = string(f.LinkPath)
				return nil
			default:
				return nil
			}

			err := fn(string(path))

			if errors.Is(err, scannererrors.ErrParsingFailedAlthoughChecked) {
				return nil
			} else {
				return err
			}
		}, conditions)
	if err != nil {
		return err
	}
	reportSymlinkCycles(symlinks)
	return nil
}

func reportSymlinkCycles(links map[string]string) {
	for start := range links {
		current := start
		for hops := 0; ; hops++ {
			target, isLink := links[current]
			if !isLink {
				break
			}
			if hops == maxSymlinkHops {
				log.WithFields(log.Fields{"path": start, "maxHops": maxSymlinkHops}).Warn("Symlink cycle: link does not resolve, skipping")
				break
			}
			if !pathpkg.IsAbs(target) {
				target = pathpkg.Join(pathpkg.Dir(current), target)
			}
			current = pathpkg.Clean(target)
		}
	}
}

// Open Read a file from this layer
func (layer Layer) Open(path string) (io.ReadCloser, error) {
	readCloser, err := layer.OpenPathFromSquash(file.Path(path))
	if err != nil {
		return nil, err
	}
	return readCloser, err
}

// Exists Check if a file at path exists in this layer
func (layer Layer) Exists(path string) (bool, error) {
	_, err := layer.OpenPathFromSquash(file.Path(path))
	if err != nil {
		if strings.HasPrefix(err.Error(), "could not find file path in Tree") {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// GetConfig Get the image config
func (layer Layer) GetConfig() (config v1.Config, ok bool) {
	return layer.image.GetConfig()
}

// GetIdentifier Get a unique string for this layer in the image; can be used for logging, etc.
func (layer Layer) GetIdentifier() string {
	return fmt.Sprintf("Docker Image Layer (id:%v, layer:%v)", layer.image.id, layer.index)
}
