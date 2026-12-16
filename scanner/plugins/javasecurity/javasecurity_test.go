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
	"os"
	"path/filepath"
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/magiconair/properties"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	v1 "github.com/google/go-containerregistry/pkg/v1"

	"github.com/cbomkit/cbomkit-theia/provider/filesystem"
)

func TestJDKPath(t *testing.T) {
	type args struct {
		dockerConfig v1.Config
	}
	tests := []struct {
		name      string
		args      args
		wantValue string
		wantOk    bool
	}{
		{
			name: "Test 1",
			args: args{
				dockerConfig: v1.Config{
					Cmd: []string{"java", "-jar", "app.jar"},
				},
			},
			wantValue: "",
			wantOk:    false,
		},
		{
			name: "Test 2",
			args: args{
				dockerConfig: v1.Config{
					Cmd: []string{"java", "-jar", "app.jar"},
					Env: []string{"JAVA_HOME=/usr/lib/jvm/java-1.8.0-openjdk-1.8.0.292.b10-0.el8_4.x86_64"},
				},
			},
			wantValue: "/usr/lib/jvm/java-1.8.0-openjdk-1.8.0.292.b10-0.el8_4.x86_64",
			wantOk:    true,
		},
		{
			name: "Test 3",
			args: args{
				dockerConfig: v1.Config{
					Cmd: []string{"/usr/lib/jvm/java-1.8.0-openjdk-1.8.0.292.b10-0.el8_4.x86_64/bin/java", "-jar", "app.jar"},
				},
			},
			wantValue: "/usr/lib/jvm/java-1.8.0-openjdk-1.8.0.292.b10-0.el8_4.x86_64",
			wantOk:    true,
		},
		{
			name: "Test 4",
			args: args{
				dockerConfig: v1.Config{
					Entrypoint: []string{"/usr/lib/jvm/java-1.8.0-openjdk-1.8.0.292.b10-0.el8_4.x86_64/bin/java", "-jar", "app.jar"},
				},
			},
			wantValue: "/usr/lib/jvm/java-1.8.0-openjdk-1.8.0.292.b10-0.el8_4.x86_64",
			wantOk:    true,
		},
		{
			name: "env value containing equals sign is preserved",
			args: args{
				dockerConfig: v1.Config{
					Env: []string{"JAVA_HOME=/opt/jdk=17"},
				},
			},
			wantValue: "/opt/jdk=17",
			wantOk:    true,
		},
		{
			name: "env entry without equals sign is skipped",
			args: args{
				dockerConfig: v1.Config{
					Env: []string{"MALFORMED", "JAVA_HOME=/opt/jdk"},
				},
			},
			wantValue: "/opt/jdk",
			wantOk:    true,
		},
		{
			name: "empty env value is skipped",
			args: args{
				dockerConfig: v1.Config{
					Env: []string{"JAVA_HOME=", "JDK_HOME=/opt/jdk"},
				},
			},
			wantValue: "/opt/jdk",
			wantOk:    true,
		},
		{
			name: "JRE_HOME with trailing slash resolves to the JDK home",
			args: args{
				dockerConfig: v1.Config{
					Env: []string{"JRE_HOME=/opt/jdk/jre/"},
				},
			},
			wantValue: "/opt/jdk",
			wantOk:    true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotValue, gotOk := getJDKPath(tt.args.dockerConfig)
			if gotValue != tt.wantValue {
				t.Errorf("getJDKPathFromRunCommand() gotValue = %v, want %v", gotValue, tt.wantValue)
			}
			if gotOk != tt.wantOk {
				t.Errorf("getJDKPathFromRunCommand() gotOk = %v, want %v", gotOk, tt.wantOk)
			}
		})
	}
}

func TestExtractTLSRules(t *testing.T) {
	// Keep valid rules even when the property contains unsupported or malformed entries.
	props := properties.NewProperties()
	_, _, err := props.Set(tlsDisabledAlgorithmsProperty, "SHA384, RSA keySize <, RSA jdkCA, , EC keySize <224")
	require.NoError(t, err)

	javaSecurity := New(*props, "java.security")
	require.Equal(t, []AlgorithmRestriction{
		{algorithm: "SHA384", keySizeOperator: keySizeOperatorNone},
		{algorithm: "EC", keySizeOperator: keySizeOperatorLower, keySize: 224},
	}, javaSecurity.extractTLSRules())
}

func TestParseTLSRuleKeySizeComparisons(t *testing.T) {
	// Check the parser and evaluator together on sizes below, at, and above the limit.
	for _, test := range []struct {
		operator string
		disabled [3]bool
	}{
		{"<", [3]bool{true, false, false}},
		{"<=", [3]bool{true, true, false}},
		{"==", [3]bool{false, true, false}},
		{"!=", [3]bool{true, false, true}},
		{">=", [3]bool{false, true, true}},
		{">", [3]bool{false, false, true}},
	} {
		t.Run(test.operator, func(t *testing.T) {
			rule, err := parseTLSRule("RSA keySize " + test.operator + " 2048")
			require.NoError(t, err)

			component := cyclonedx.Component{
				Name: "RSA",
				CryptoProperties: &cyclonedx.CryptoProperties{
					AssetType:           cyclonedx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cyclonedx.CryptoAlgorithmProperties{},
				},
			}
			for i, size := range []string{"1024", "2048", "4096"} {
				component.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier = size
				allowed, err := rule.allowed(&component)
				require.NoError(t, err)
				require.Equal(t, !test.disabled[i], allowed, "key size %s", size)
			}
		})
	}
}

func TestParseTLSRuleRejectsUnsupportedAndMalformedEntries(t *testing.T) {
	// None of these entries can be evaluated as an unconditional algorithm restriction.
	for _, entry := range []string{
		"", "RSA keySize", "RSA keySize >", "RSA keySize | 2048", "RSA keySize < 2147483648",
		"RSA keySize < 2048 & usage TLSServer", "RSA jdkCA", "SHA1 denyAfter 2025-01-01",
		"SHA1 usage HandshakeSignature", "include jdk.disabled.namedCurves", "TLS_RSA_*",
	} {
		t.Run(entry, func(t *testing.T) {
			_, err := parseTLSRule(entry)
			require.Error(t, err)
		})
	}
}

func TestUpdateComponent(t *testing.T) {
	t.Run("Extracting TLS Rules from security file", func(t *testing.T) {
		props := properties.NewProperties()
		_, _, err := props.Set("jdk.tls.disabledAlgorithms", "SHA384, RSA keySize < 4096")
		if err != nil {
			t.Error("could not prepare java.security file")
		}

		javaSecurity := New(*props, "java.security")
		javaSecurity.tlsDisabledAlgorithms = javaSecurity.extractTLSRules()

		assert.NoError(t, err)
		assert.Len(t, javaSecurity.tlsDisabledAlgorithms, 2)

		component := rsa2048Component()

		err = javaSecurity.updateComponent(&component, &[]cyclonedx.Component{component})
		assert.NoError(t, err)
		assert.Len(t, *component.Properties, 3)
	})
}

// rsa2048Component is an RSA-2048 key found in a Java source file.
func rsa2048Component() cyclonedx.Component {
	return cyclonedx.Component{
		Name: "RSA-2048",
		Type: cyclonedx.ComponentTypeCryptographicAsset,
		Evidence: &cyclonedx.Evidence{
			Occurrences: &[]cyclonedx.EvidenceOccurrence{{Location: "src/main/java/App.java"}},
		},
		CryptoProperties: &cyclonedx.CryptoProperties{
			AssetType: cyclonedx.CryptoAssetTypeAlgorithm,
			AlgorithmProperties: &cyclonedx.CryptoAlgorithmProperties{
				Primitive:              cyclonedx.CryptoPrimitivePKE,
				ParameterSetIdentifier: "2048",
			},
			OID: "1.2.840.113549.1.1.1",
		},
	}
}

type imageFilesystem struct {
	filesystem.PlainFilesystem
	config v1.Config
}

// imageFilesystem is a PlainFilesystem with an image configuration.
// This is a workaround, because PlainFilesystem.GetConfig reports no configuration, so analyse() would not look for java.security.properties.
func (f imageFilesystem) GetConfig() (v1.Config, bool) { return f.config, true }

func newImageFilesystem(t *testing.T, files map[string]string, config v1.Config) imageFilesystem {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		file := filepath.Join(root, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o755))
		require.NoError(t, os.WriteFile(file, []byte(content), 0o644))
	}
	return imageFilesystem{filesystem.NewPlainFilesystem(root), config}
}

// analyseImage runs analyse() for a java.security file and
// returns the effective jdk.tls.disabledAlgorithms and jdk.certpath.disabledAlgorithms.
func analyseImage(t *testing.T, path string, content string, config v1.Config) (tls string, certpath string) {
	t.Helper()
	javaSecurity := New(*properties.MustLoadString(content), path)
	fs := newImageFilesystem(t, map[string]string{
		"/app/extra.security": "jdk.tls.disabledAlgorithms=RSA keySize < 4096\n",
	}, config)

	require.NoError(t, javaSecurity.analyse(fs))

	return javaSecurity.properties.GetString(tlsDisabledAlgorithmsProperty, ""),
		javaSecurity.properties.GetString("jdk.certpath.disabledAlgorithms", "")
}

func TestAnalyseAdditionalSecurityProperties(t *testing.T) {
	const (
		securityFile = "/opt/jdk/conf/security/java.security"
		// Only java.security sets jdk.certpath.disabledAlgorithms, so it survives a merge but not a replacement.
		javaSecurity = "jdk.tls.disabledAlgorithms=SSLv3\njdk.certpath.disabledAlgorithms=MD2\n"
	)

	t.Run("= merges the extra file into java.security", func(t *testing.T) {
		tls, certpath := analyseImage(t, securityFile, javaSecurity, v1.Config{
			Cmd: []string{"java", "-Djava.security.properties=/app/extra.security", "-jar", "app.jar"},
		})
		assert.Equal(t, "RSA keySize < 4096", tls)
		assert.Equal(t, "MD2", certpath)
	})

	t.Run("== replaces java.security", func(t *testing.T) {
		tls, certpath := analyseImage(t, securityFile, javaSecurity, v1.Config{
			Cmd: []string{"java", "-Djava.security.properties==/app/extra.security", "-jar", "app.jar"},
		})
		assert.Equal(t, "RSA keySize < 4096", tls)
		assert.Equal(t, "", certpath)
	})

	t.Run("== is ignored when java.security disallows overriding", func(t *testing.T) {
		tls, certpath := analyseImage(t, securityFile, javaSecurity+"security.overridePropertiesFile=false\n", v1.Config{
			Cmd: []string{"java", "-Djava.security.properties==/app/extra.security", "-jar", "app.jar"},
		})
		assert.Equal(t, "SSLv3", tls)
		assert.Equal(t, "MD2", certpath)
	})

	// A missing last file does not fall back to an earlier flag.
	t.Run("missing == file keeps java.security", func(t *testing.T) {
		tls, certpath := analyseImage(t, securityFile, javaSecurity, v1.Config{
			Cmd: []string{"java",
				"-Djava.security.properties==/app/extra.security",
				"-Djava.security.properties==/app/missing.security",
				"-jar", "app.jar"},
		})
		assert.Equal(t, "SSLv3", tls)
		assert.Equal(t, "MD2", certpath)
	})

	t.Run("relative path resolves against the working directory", func(t *testing.T) {
		tls, certpath := analyseImage(t, securityFile, javaSecurity, v1.Config{
			WorkingDir: "/app",
			Cmd:        []string{"java", "-Djava.security.properties=extra.security", "-jar", "app.jar"},
		})
		assert.Equal(t, "RSA keySize < 4096", tls)
		assert.Equal(t, "MD2", certpath)
	})
}

// Each value names where it was set, so the expected value shows which one the JVM uses.
func TestSecurityPropertiesValue(t *testing.T) {
	// Precedence: JAVA_TOOL_OPTIONS < JDK_JAVA_OPTIONS < command line < _JAVA_OPTIONS.
	t.Run("JDK_JAVA_OPTIONS overrides JAVA_TOOL_OPTIONS", func(t *testing.T) {
		// Listed in reverse, so the result does not depend on the order of Env.
		value := securityPropertiesValue(v1.Config{Env: []string{
			"JDK_JAVA_OPTIONS=-Djava.security.properties=/jdk-java-options.security",
			"JAVA_TOOL_OPTIONS=-Djava.security.properties=/java-tool-options.security",
		}})
		assert.Equal(t, "/jdk-java-options.security", value)
	})

	t.Run("command line overrides JDK_JAVA_OPTIONS", func(t *testing.T) {
		value := securityPropertiesValue(v1.Config{
			Env: []string{"JDK_JAVA_OPTIONS=-Djava.security.properties=/jdk-java-options.security"},
			Cmd: []string{"java", "-Djava.security.properties=/cmd.security", "-jar", "app.jar"},
		})
		assert.Equal(t, "/cmd.security", value)
	})

	t.Run("_JAVA_OPTIONS overrides the command line", func(t *testing.T) {
		value := securityPropertiesValue(v1.Config{
			Env: []string{"_JAVA_OPTIONS=-Djava.security.properties=/java-options.security"},
			Cmd: []string{"java", "-Djava.security.properties=/cmd.security", "-jar", "app.jar"},
		})
		assert.Equal(t, "/java-options.security", value)
	})

	t.Run("repeated variable takes its last value", func(t *testing.T) {
		value := securityPropertiesValue(v1.Config{Env: []string{
			"JAVA_TOOL_OPTIONS=-Djava.security.properties=/first.security",
			"JAVA_TOOL_OPTIONS=-Djava.security.properties=/last.security",
		}})
		assert.Equal(t, "/last.security", value)
	})

	t.Run("Cmd comes after Entrypoint", func(t *testing.T) {
		value := securityPropertiesValue(v1.Config{
			Entrypoint: []string{"java", "-Djava.security.properties=/entrypoint.security"},
			Cmd:        []string{"-Djava.security.properties=/cmd.security", "-jar", "app.jar"},
		})
		assert.Equal(t, "/cmd.security", value)
	})

	t.Run("last flag in a shell command wins", func(t *testing.T) {
		value := securityPropertiesValue(v1.Config{Cmd: []string{"/bin/sh", "-c",
			"java -Djava.security.properties=/first.security -Djava.security.properties=/last.security -jar app.jar",
		}})
		assert.Equal(t, "/last.security", value)
	})
}

func TestIsWithinDirectory(t *testing.T) {
	tests := []struct {
		path string
		dir  string
		want bool
	}{
		{path: "/opt/java/conf/security/java.security", dir: "/opt/java", want: true},
		{path: "/opt/java-old/conf/security/java.security", dir: "/opt/java", want: false},
		{path: "/opt/java/conf/security/java.security", dir: "/opt/java/", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.path+" in "+tt.dir, func(t *testing.T) {
			assert.Equal(t, tt.want, isWithinDirectory(tt.path, tt.dir))
		})
	}
}

func TestSelectJavaSecurityFile(t *testing.T) {
	const (
		oldJDK     = "/opt/java-old/conf/security/java.security"
		currentJDK = "/opt/java/conf/security/java.security"
	)
	// Old JDK comes first, so a prefix match would select it.
	files := []JavaSecurity{
		New(*properties.NewProperties(), oldJDK),
		New(*properties.NewProperties(), currentJDK),
	}
	config := v1.Config{Env: []string{"JAVA_HOME=/opt/java"}}
	got := (&Plugin{}).selectJavaSecurityFile(files, &config)
	require.NotNil(t, got)
	assert.Equal(t, currentJDK, got.path)
}

func TestUpdateBOMAppliesRulesFromSingleEqualsExtraFile(t *testing.T) {
	// java.security allows RSA-2048. The extra file passed with "=" restricts it.
	fs := newImageFilesystem(t, map[string]string{
		"/opt/jdk/conf/security/java.security": "jdk.tls.disabledAlgorithms=RSA keySize < 1024\n",
		"/app/extra.security":                  "jdk.tls.disabledAlgorithms=RSA keySize < 4096\n",
	}, v1.Config{
		Cmd: []string{"java", "-Djava.security.properties=/app/extra.security", "-jar", "app.jar"},
	})
	bom := cyclonedx.BOM{Components: &[]cyclonedx.Component{rsa2048Component()}}

	require.NoError(t, (&Plugin{}).updateBOM(fs, &bom))

	componentProperties := (*bom.Components)[0].Properties
	require.NotNil(t, componentProperties)
	assert.Contains(t, *componentProperties, cyclonedx.Property{
		Name:  "ibm:cryptography:restriction:rule",
		Value: fmt.Sprintf("%+v", AlgorithmRestriction{algorithm: "RSA", keySizeOperator: keySizeOperatorLower, keySize: 4096}),
	})
}
