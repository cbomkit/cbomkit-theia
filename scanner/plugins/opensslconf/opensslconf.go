// Copyright 2025 PQCA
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

package opensslconf

import (
	"bufio"
	"io"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	provcdx "github.com/cbomkit/cbomkit-theia/provider/cyclonedx"
	"github.com/cbomkit/cbomkit-theia/provider/cyclonedx/mapper"
	"github.com/cbomkit/cbomkit-theia/provider/filesystem"
	"github.com/cbomkit/cbomkit-theia/scanner/plugins"
	"github.com/cbomkit/cbomkit-theia/scanner/tls"
	log "github.com/sirupsen/logrus"
)

// Plugin implements plugins.Plugin
// It scans for OpenSSL configuration files (openssl.cnf) and adds relevant settings to the BOM.
type Plugin struct{}

func NewOpenSSLConfPlugin() (plugins.Plugin, error) { return &Plugin{}, nil }

func (*Plugin) GetName() string { return "OpenSSL Config Plugin" }

func (*Plugin) GetExplanation() string {
	return "Scans for OpenSSL configuration files (openssl.cnf) and adds selected TLS settings (Min/MaxProtocol, CipherString, Groups/Curves, Options, CAfile/CApath, default_md) to the CBOM as component properties. Groups/Curves are matched case-insensitively (Groups preferred when both are set in the same section); a match in an earlier preferred section wins over a later section even when the later section's directive name would otherwise be preferred. When Groups is set without a TLS 1.3 protocol or suite, OpenSSL's defaults (MaxProtocol TLSv1.3, default TLS 1.3 Ciphersuites) are assumed for tlsGroups and recorded as theia:openssl:assumedDefault properties."
}

func (*Plugin) GetType() plugins.PluginType { return plugins.PluginTypeAppend }

func (p *Plugin) UpdateBOM16(fs filesystem.Filesystem, bom *cdx.BOM) error {
	return p.updateBOM(fs, bom, provcdx.BOMVersion16)
}

func (p *Plugin) UpdateBOM17(fs filesystem.Filesystem, bom *cdx.BOM) error {
	return p.updateBOM(fs, bom, provcdx.BOMVersion17)
}

// updateBOM walks the filesystem and adds components for the OpenSSL configuration files it finds.
func (p *Plugin) updateBOM(fs filesystem.Filesystem, bom *cdx.BOM, version provcdx.BOMVersion) error {
	found := make([]configFinding, 0)
	if err := fs.WalkDir(func(path string) error {
		if isOpenSSLConf(path) {
			exists, err := fs.Exists(path)
			if err != nil {
				return err
			} else if !exists {
				return nil
			}
			rc, err := fs.Open(path)
			if err != nil {
				return nil // skip unreadable files
			}
			defer rc.Close()
			settings, err := parseOpenSSLConf(rc)
			if err != nil {
				log.WithError(err).WithField("path", path).Warn("Failed to parse openssl.cnf")
				return nil
			}
			found = append(found, configFinding{path: path, settings: settings})
			log.WithFields(log.Fields{"file": path}).Info("OpenSSL config detected")
		}
		return nil
	}); err != nil {
		return err
	}

	if len(found) == 0 {
		log.Info("No OpenSSL configuration files found.")
		return nil
	}

	output := mapper.New(version)
	components := make([]cdx.Component, 0)

	for _, f := range found {
		// 1) Add openssl.cnf file component with properties
		props := extractRelevantProperties(f.settings)

		// If CipherString uses DEFAULT[@SECLEVEL=X], attempt to expand it into a concrete list
		if opensslNames, expanded := expandDefaultCipherString(f.settings); expanded && len(opensslNames) > 0 {
			// replace the property value with expanded colon-separated list for transparency
			joined := strings.Join(opensslNames, ":")
			for i := range props {
				if props[i].Name == "theia:openssl:CipherString" {
					props[i].Value = joined
					break
				}
			}
		}

		fileComp := output.File(f.path, "OpenSSL configuration", props)
		components = append(components, fileComp)

		// 2) Build protocol + cipher suite components (if possible)
		versions := detectTLSVersions(f.settings)
		suites := detectCipherSuiteNames(f.settings)
		groups := detectGroups(f.settings)
		// If default cipher string was detected, map expanded OpenSSL cipher names -> TLS_* and add to suites
		if opensslNames, expanded := expandDefaultCipherString(f.settings); expanded && len(opensslNames) > 0 {
			mapped := tls.MapOpenSSLNamesToTLS(opensslNames)
			if len(mapped) > 0 {
				// merge and deduplicate
				set := make(map[string]struct{}, len(suites)+len(mapped))
				for _, s := range suites {
					set[s] = struct{}{}
				}
				for _, s := range mapped {
					set[s] = struct{}{}
				}
				merged := make([]string, 0, len(set))
				for s := range set {
					merged = append(merged, s)
				}
				sort.Strings(merged)
				suites = merged
			}
		}

		// A config may set Groups and nothing else about the protocol. OpenSSL
		// then still negotiates TLS 1.3 with its default TLS 1.3 suites, and the
		// configured groups apply there, so fill in those defaults and say so.
		// Only CycloneDX 1.7 can carry tlsGroups, so only it needs them.
		var assumed []string
		if version == provcdx.BOMVersion17 {
			versions, suites, assumed = addTLS13Defaults(f.settings, versions, suites, groups)
		}

		// Resolve cipher suites once and map them into each configured TLS version.
		cipherSuites := tls.DescribeCipherSuites(suites)
		if len(cipherSuites) == 0 {
			continue
		}
		for _, tlsVersion := range versions {
			protocolComponents, dependencies := output.TLS(tlsVersion, cipherSuites, f.path)
			// Record the configured key-exchange groups on the cipher suites
			// they apply to (cipherSuite.tlsGroups, CycloneDX 1.7), where the
			// group list can be mapped accurately.
			if version == provcdx.BOMVersion17 {
				for i := range protocolComponents {
					protocol := &protocolComponents[i]
					tls.AddTLSGroups(protocol, groups)
					if tlsVersion == "1.3" && len(assumed) > 0 && protocol.CryptoProperties != nil &&
						protocol.CryptoProperties.ProtocolProperties != nil {
						props := make([]cdx.Property, 0, len(assumed))
						if protocol.Properties != nil {
							props = append(props, *protocol.Properties...)
						}
						for _, a := range assumed {
							props = append(props, cdx.Property{Name: "theia:openssl:assumedDefault", Value: a})
						}
						protocol.Properties = &props
					}
				}
			}
			components = append(components, protocolComponents...)
			provcdx.AddDependencies(bom, dependencies)
		}
	}

	// Keep deterministic order in BOM
	sort.Slice(components, func(i, j int) bool { return components[i].BOMRef < components[j].BOMRef })

	provcdx.AddComponents(bom, components)
	return nil
}

// defaultTLS13Ciphersuites is OpenSSL's default TLS 1.3 suite list (the
// Ciphersuites setting), in OpenSSL's preference order.
var defaultTLS13Ciphersuites = []string{"TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"}

// addTLS13Defaults returns versions and suites extended so that the configured
// groups reach a TLS 1.3 protocol component when OpenSSL would negotiate
// TLS 1.3 with them: the group list maps accurately, MaxProtocol is unset or
// TLSv1.3, and the config does not already give a TLS 1.3 component with a
// TLS 1.3 suite. It adds TLS 1.3 to versions when MaxProtocol is unset, and
// OpenSSL's default TLS 1.3 suites when no TLS 1.3 suite is configured, and
// returns one note per value it assumed. Otherwise the inputs come back as
// they were.
func addTLS13Defaults(cfg map[string]map[string]string, versions, suites []string, groups tls.GroupList) ([]string, []string, []string) {
	if len(groups.Groups) == 0 || !groups.Accurate() {
		return versions, suites, nil
	}
	maxProto, maxSet := getFirstKey(cfg, []string{"system_default_sect", "default", "openssl_init"}, "MaxProtocol")
	if maxSet {
		m := tlsVersionRe.FindStringSubmatch(strings.TrimSpace(maxProto))
		if len(m) != 2 || m[1] != "1.3" {
			return versions, suites, nil
		}
	}
	tls13Suite := false
	for _, s := range suites {
		if tls.IsTLS13Suite(s) {
			tls13Suite = true
			break
		}
	}
	if !tls13Suite {
		// An explicit empty or unrecognized list must not enable default suites.
		for _, section := range tlsConfigSections {
			if _, ok := lookupKeyCI(cfg[section], []string{"Ciphersuites"}); ok {
				return versions, suites, nil
			}
		}
	}
	var assumed []string
	has13 := false
	for _, v := range versions {
		if v == "1.3" {
			has13 = true
		}
	}
	if !has13 {
		versions = append(append([]string{}, versions...), "1.3")
		sort.Strings(versions)
		assumed = append(assumed, "MaxProtocol=TLSv1.3 (OpenSSL default; not set in this file)")
	}
	if !tls13Suite {
		merged := append(append([]string{}, suites...), defaultTLS13Ciphersuites...)
		sort.Strings(merged)
		suites = merged
		assumed = append(assumed, "Ciphersuites="+strings.Join(defaultTLS13Ciphersuites, ":")+" (OpenSSL default; not set in this file)")
	}
	return versions, suites, assumed
}

type configFinding struct {
	path     string
	settings map[string]map[string]string // section -> key -> val
}

func isOpenSSLConf(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	if name == "openssl.cnf" {
		return true
	}
	// common alternative names
	return strings.HasSuffix(name, "openssl.cnf.dist") || strings.HasSuffix(name, ".openssl.cnf")
}

// parseOpenSSLConf parses a minimal subset of the OpenSSL config format.
// - Supports [sections]
// - Key/Value as "key = value" or "key=value"
// - Comments with '#' or ';'
// - Line continuation when the next line starts with whitespace
func parseOpenSSLConf(rc io.Reader) (map[string]map[string]string, error) {
	// Note: use bufio.Scanner and handle continuations
	scanner := bufio.NewScanner(rc)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	section := "default"
	cfg := map[string]map[string]string{section: {}}
	var pending string
	flushPending := func() {
		if strings.TrimSpace(pending) == "" {
			pending = ""
			return
		}
		line := strings.TrimSpace(pending)
		pending = ""
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			if _, ok := cfg[section]; !ok {
				cfg[section] = map[string]string{}
			}
			return
		}
		// key=value
		if i := strings.IndexAny(line, ":="); i != -1 { // allow ':' or '=' as separator (some distros use ':')
			key := strings.TrimSpace(line[:i])
			val := strings.TrimSpace(strings.TrimLeft(line[i+1:], "= :"))
			if key != "" {
				cfg[section][key] = val
			}
		}
	}
	for scanner.Scan() {
		row := scanner.Text()
		trim := strings.TrimSpace(row)
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";") {
			// flush previous pending complete statement
			flushPending()
			continue
		}
		if strings.HasPrefix(row, " ") || strings.HasPrefix(row, "\t") {
			// continuation lines: only append if we are in a key/value pending line
			trimmed := strings.TrimSpace(row)
			p := strings.TrimSpace(pending)
			if p == "" || (strings.HasPrefix(p, "[") && strings.HasSuffix(p, "]")) {
				// no pending key/value or pending is a section header → start a new pending statement
				pending = trimmed
			} else {
				pending += " " + trimmed
			}
			continue
		}
		// flush previous before starting a new one
		flushPending()
		pending = trim
	}
	// flush tail
	flushPending()
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// --- TLS mapping to cryptographic-asset components ---

var tlsVersionRe = regexp.MustCompile(`(?i)^TLSv?(\d(?:\.\d)?)$`)

func detectTLSVersions(cfg map[string]map[string]string) []string {
	versions := make([]string, 0, 2)
	preferredSections := []string{"system_default_sect", "default", "openssl_init"}
	keys := []string{"MinProtocol", "MaxProtocol"}
	seen := map[string]struct{}{}
	for _, k := range keys {
		if v, ok := getFirstKey(cfg, preferredSections, k); ok {
			if m := tlsVersionRe.FindStringSubmatch(strings.TrimSpace(v)); len(m) == 2 {
				ver := m[1]
				if _, ex := seen[ver]; !ex {
					versions = append(versions, ver)
					seen[ver] = struct{}{}
				}
			}
		}
	}
	// deterministic order: ascending by version string
	sort.Strings(versions)
	return versions
}

var cipherNameRe = regexp.MustCompile(`\bTLS_[A-Z0-9_]+\b`)

func detectCipherSuiteNames(cfg map[string]map[string]string) []string {
	names := make([]string, 0)
	seen := map[string]struct{}{}
	// scan all values for tokens like TLS_FOO_BAR
	secNames := make([]string, 0, len(cfg))
	for s := range cfg {
		secNames = append(secNames, s)
	}
	sort.Strings(secNames)
	for _, s := range secNames {
		for _, v := range cfg[s] {
			for _, m := range cipherNameRe.FindAllString(v, -1) {
				if _, ok := seen[m]; !ok {
					seen[m] = struct{}{}
					names = append(names, m)
				}
			}
		}
	}
	sort.Strings(names)
	return names
}

// expandDefaultCipherString detects if the config sets CipherString to DEFAULT[@SECLEVEL=n]
// and tries to expand it to a concrete list of OpenSSL cipher names using the local openssl binary.
// It returns the list of OpenSSL cipher names and true if expansion was attempted, otherwise false.
func expandDefaultCipherString(cfg map[string]map[string]string) ([]string, bool) {
	preferredSections := []string{"system_default_sect", "default", "openssl_init"}
	if v, ok := getFirstKey(cfg, preferredSections, "CipherString"); ok {
		val := strings.TrimSpace(v)
		if defaultCipherStringRe.MatchString(val) {
			// try openssl ciphers DEFAULT
			out, err := exec.Command("openssl", "ciphers", "DEFAULT").Output()
			if err == nil {
				text := strings.TrimSpace(string(out))
				if text != "" {
					// split by colon and whitespace
					fields := strings.FieldsFunc(text, func(r rune) bool { return r == ':' || r == '\n' || r == '\r' || r == '\t' || r == ' ' })
					list := make([]string, 0, len(fields))
					for _, f := range fields {
						ff := strings.TrimSpace(f)
						if ff != "" {
							list = append(list, ff)
						}
					}
					if len(list) > 0 {
						sort.Strings(list)
						return list, true
					}
				}
			}
			// return empty list
			return []string{}, true
		}
	}
	return nil, false
}

var defaultCipherStringRe = regexp.MustCompile(`(?i)^DEFAULT(?:@SECLEVEL=\d+)?$`)

// propertySections are the sections searched, in order, for the settings
// recorded as properties.
var propertySections = []string{"system_default_sect", "default", "openssl_init", "req", "ca_default"}

func extractRelevantProperties(cfg map[string]map[string]string) []cdx.Property {
	properties := make([]cdx.Property, 0)
	// collect across sections, prefer system_default_sect and default
	keys := []string{"MinProtocol", "MaxProtocol", "CipherString", "Options", "CAfile", "CApath", "default_md"}
	preferredSections := propertySections
	for _, k := range keys {
		if v, ok := getFirstKey(cfg, preferredSections, k); ok && v != "" {
			properties = append(properties, cdx.Property{Name: "theia:openssl:" + k, Value: v})
		}
	}
	// Groups (TLS 1.3 key-exchange groups, e.g. post-quantum/hybrid groups such
	// as X25519MLKEM768) is read from the "Groups" directive, or from its
	// legacy alias "Curves" -- OpenSSL itself matches directive names
	// case-insensitively, so both names are matched case-insensitively here
	// too, with "Groups" preferred when a config sets both in the same
	// section. Section priority still takes precedence over name priority:
	// a match in an earlier preferred section wins even when a later section
	// has the otherwise-preferred name (see
	// Test_parseOpenSSLConf_SectionPriorityOverNamePriority).
	if v, ok := getFirstKeyCI(cfg, preferredSections, "Groups", "Curves"); ok && v != "" {
		properties = append(properties, cdx.Property{Name: "theia:openssl:Groups", Value: v})
	}
	return properties
}

var tlsConfigSections = []string{"system_default_sect", "default", "openssl_init"}

// detectGroups parses the Groups (or Curves) directive for tlsGroups. Unlike
// the property, it reads only the preferred sections: a Groups line in some
// other section may configure a different SSL context, so it isn't taken as
// the groups of the system default context. No match gives an empty list.
func detectGroups(cfg map[string]map[string]string) tls.GroupList {
	for _, s := range tlsConfigSections {
		if sec, ok := cfg[s]; ok {
			if v, ok := lookupKeyCI(sec, []string{"Groups", "Curves"}); ok {
				return tls.ParseOpenSSLGroups(v)
			}
		}
	}
	return tls.GroupList{}
}

// getFirstKeyCI is like getFirstKey but matches each of names case-insensitively,
// trying them in priority order (first name wins if multiple are present in the
// same section). Used for directives with a case-insensitive alias (Groups/Curves).
func getFirstKeyCI(cfg map[string]map[string]string, sections []string, names ...string) (string, bool) {
	for _, s := range sections {
		if sec, ok := cfg[s]; ok {
			if v, ok2 := lookupKeyCI(sec, names); ok2 {
				return v, true
			}
		}
	}
	secNames := make([]string, 0, len(cfg))
	for s := range cfg {
		secNames = append(secNames, s)
	}
	sort.Strings(secNames)
	for _, s := range secNames {
		if v, ok := lookupKeyCI(cfg[s], names); ok {
			return v, true
		}
	}
	return "", false
}

func lookupKeyCI(section map[string]string, names []string) (string, bool) {
	for _, name := range names {
		lname := strings.ToLower(name)
		var matched []string
		for k := range section {
			if strings.ToLower(k) == lname {
				matched = append(matched, k)
			}
		}
		if len(matched) > 0 {
			sort.Strings(matched) // deterministic if the same name appears with different casing
			return section[matched[0]], true
		}
	}
	return "", false
}

func getFirstKey(cfg map[string]map[string]string, sections []string, key string) (string, bool) {
	for _, s := range sections {
		if sec, ok := cfg[s]; ok {
			if v, ok2 := sec[key]; ok2 {
				return v, true
			}
		}
	}
	// fallback: search any section deterministically
	secNames := make([]string, 0, len(cfg))
	for s := range cfg {
		secNames = append(secNames, s)
	}
	sort.Strings(secNames)
	for _, s := range secNames {
		if v, ok := cfg[s][key]; ok {
			return v, true
		}
	}
	return "", false
}
