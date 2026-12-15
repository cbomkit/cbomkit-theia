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
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
)

func TestIsDocumentationPath(t *testing.T) {
	for path, expected := range map[string]bool{
		"README.md":                            true,
		"/app/README":                          true,
		"/usr/share/doc/openssl/README.Debian": true,
		"LICENSE-MIT":                          true,
		"node_modules/foo/CHANGELOG.md":        true,
		"docs/index.rst":                       true,
		"guide.adoc":                           true,
		"/usr/share/man/man1/openssl.1ssl.gz":  true,
		"/usr/share/info/gnutls.info.gz":       true,
		"/usr/lib/python3/dist-packages/requests-2.31.0.dist-info/METADATA": true,
		"/usr/lib/python3/site-packages/foo.egg-info/PKG-INFO":              true,
		"/usr/lib/python3/site-packages/foo/docs/conf.py":                   true,
		"node_modules/jsonwebtoken/examples/sign.js":                        true,

		"/usr/share/doc/openssl/demos/server.pem": false,
		"README.key":           false,
		"config/app.env":       false,
		"/etc/ssl/openssl.cnf": false,
		"/usr/lib/python3/site-packages/foo/settings.py": false,
		"docs/settings.py": false,
		"/usr/lib/python3/site-packages/foo-1.0.dist-info/RECORD": false,
		"news/settings.json": false,
		"newsletter.txt":     false,
	} {
		assert.Equalf(t, expected, IsDocumentationPath(path), "IsDocumentationPath(%q)", path)
	}
}

func TestShouldSkipDocumentation(t *testing.T) {
	t.Cleanup(func() { viper.Set(SkipDocumentationKey, nil) })

	assert.True(t, ShouldSkipDocumentation("README.md"), "skipping on by default")
	viper.Set(SkipDocumentationKey, false)
	assert.False(t, ShouldSkipDocumentation("README.md"))
	viper.Set(SkipDocumentationKey, true)
	assert.True(t, ShouldSkipDocumentation("README.md"))
}
