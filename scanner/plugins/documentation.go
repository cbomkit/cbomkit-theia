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

package plugins

import (
	"path"
	"slices"
	"strings"

	"github.com/spf13/viper"
)

const SkipDocumentationKey = "skip_documentation"

var cryptoExtensions = map[string]bool{
	".pem": true, ".crt": true, ".cer": true, ".cert": true, ".der": true, ".ca-bundle": true,
	".key": true, ".pub": true, ".p8": true, ".p12": true, ".pfx": true, ".jks": true, ".keystore": true,
	".p7a": true, ".p7b": true, ".p7c": true, ".p7r": true, ".p7s": true, ".spc": true,
	".csr": true, ".gpg": true, ".asc": true,
}

var documentationExtensions = map[string]bool{
	".md": true, ".markdown": true, ".mdown": true, ".mkd": true,
	".rst": true, ".adoc": true, ".asciidoc": true, ".rdoc": true, ".pod": true,
	".texi": true, ".texinfo": true,
}

var documentationNames = map[string]bool{
	"readme": true, "changelog": true, "changes": true, "history": true, "news": true,
	"license": true, "licence": true, "copying": true, "notice": true, "authors": true,
	"contributors": true, "contributing": true, "code_of_conduct": true,
}

var documentationDirs = [][]string{
	{"share", "doc"},
	{"share", "man"},
	{"share", "info"},
	{"share", "gtk-doc"},
	{"share", "help"},
}

var packageDirs = map[string]bool{
	"site-packages": true, "dist-packages": true, "node_modules": true, "vendor": true,
}

func ShouldSkipDocumentation(filePath string) bool {
	disabled := viper.IsSet(SkipDocumentationKey) && !viper.GetBool(SkipDocumentationKey)
	return !disabled && IsDocumentationPath(filePath)
}

func IsDocumentationPath(filePath string) bool {
	filePath = strings.TrimPrefix(path.Clean("/"+filePath), "/")
	base := path.Base(filePath)
	lowerBase := strings.ToLower(base)
	extension := path.Ext(lowerBase)

	if cryptoExtensions[extension] {
		return false
	}
	if documentationExtensions[extension] {
		return true
	}

	stem := lowerBase
	if i := strings.IndexAny(stem, ".-"); i > 0 {
		stem = stem[:i]
	}
	if documentationNames[stem] || documentationNames[strings.SplitN(lowerBase, ".", 2)[0]] {
		return true
	}

	segments := strings.Split(filePath, "/")
	dirs := segments[:len(segments)-1]

	if len(dirs) > 0 {
		parent := strings.ToLower(dirs[len(dirs)-1])
		if (strings.HasSuffix(parent, ".dist-info") && base == "METADATA") || (strings.HasSuffix(parent, ".egg-info") && base == "PKG-INFO") {
			return true
		}
	}

	for _, documentationDir := range documentationDirs {
		for i := 0; i+len(documentationDir) <= len(dirs); i++ {
			if slices.EqualFunc(dirs[i:i+len(documentationDir)], documentationDir, strings.EqualFold) {
				return true
			}
		}
	}

	documentationDirNames := map[string]bool{
		"doc":      true,
		"docs":     true,
		"examples": true,
	}

	seenPackage := false
	for _, dir := range dirs {
		lowerDir := strings.ToLower(dir)
		if packageDirs[lowerDir] {
			seenPackage = true
		} else if seenPackage && documentationDirNames[lowerDir] {
			return true
		}
	}
	return false
}
