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

package javasecurity

import (
	"fmt"
	"strconv"
	"strings"

	log "github.com/sirupsen/logrus"
)

// OpenJDK's TLS policy is a comma-separated list of rules. This verifier evaluates
// bare names such as SHA1 and key-size rules such as RSA keySize < 2048.
// It recognizes and skips jdkCA, denyAfter, usage, constraints joined with &,
// include directives, and TLS cipher-suite wildcards.
// See https://github.com/openjdk/jdk/blob/master/src/java.base/share/conf/security/java.security.
const tlsDisabledAlgorithmsProperty = "jdk.tls.disabledAlgorithms"

// AlgorithmRestriction represents one disabled algorithm rule from java.security.
type AlgorithmRestriction struct {
	algorithm       string
	keySizeOperator keySizeOperator
	keySize         int
}

// keySizeOperator identifies a key-size comparison or an unconditional rule.
type keySizeOperator int

const (
	keySizeOperatorGreaterEqual keySizeOperator = iota + 1
	keySizeOperatorGreater
	keySizeOperatorLowerEqual
	keySizeOperatorLower
	keySizeOperatorEqual
	keySizeOperatorNotEqual
	keySizeOperatorNone
)

// Each comparison disables a key when its reported size satisfies the condition.
var keySizeComparisons = map[keySizeOperator]struct {
	token    string
	disables func(size, threshold int) bool
}{
	keySizeOperatorLower:        {"<", func(size, threshold int) bool { return size < threshold }},
	keySizeOperatorLowerEqual:   {"<=", func(size, threshold int) bool { return size <= threshold }},
	keySizeOperatorEqual:        {"==", func(size, threshold int) bool { return size == threshold }},
	keySizeOperatorNotEqual:     {"!=", func(size, threshold int) bool { return size != threshold }},
	keySizeOperatorGreaterEqual: {">=", func(size, threshold int) bool { return size >= threshold }},
	keySizeOperatorGreater:      {">", func(size, threshold int) bool { return size > threshold }},
}

func (javaSecurity *JavaSecurity) extractTLSRules() []AlgorithmRestriction {
	// Read the TLS property and parse each comma-separated entry independently.
	value, found := javaSecurity.properties.Get(tlsDisabledAlgorithmsProperty)
	if !found {
		return nil
	}

	var rules []AlgorithmRestriction
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		rule, err := parseTLSRule(entry)
		if err != nil {
			log.WithError(err).WithFields(log.Fields{
				"algorithm": entry,
				"property":  tlsDisabledAlgorithmsProperty,
				"path":      javaSecurity.path,
			}).Warn("Skipping java.security rule")
			continue
		}
		rules = append(rules, rule)
	}
	return rules
}

func parseTLSRule(entry string) (AlgorithmRestriction, error) {
	// Handle unconditional rules and special forms before parsing a constraint.
	fields := strings.Fields(entry)
	if len(fields) == 0 {
		return AlgorithmRestriction{}, fmt.Errorf("expected an algorithm name")
	}
	rule := AlgorithmRestriction{algorithm: fields[0], keySizeOperator: keySizeOperatorNone}
	switch {
	case fields[0] == "include":
		return AlgorithmRestriction{}, fmt.Errorf("include directives are unsupported")
	case strings.Contains(fields[0], "*"):
		return AlgorithmRestriction{}, fmt.Errorf("cipher suite wildcards are unsupported")
	case len(fields) == 1:
		return rule, nil
	case strings.Contains(entry, "&"):
		return AlgorithmRestriction{}, fmt.Errorf("combined constraints are unsupported")
	}

	// Recognize context-dependent rule forms without treating them as unconditional.
	switch fields[1] {
	case "jdkCA", "denyAfter", "usage":
		return AlgorithmRestriction{}, fmt.Errorf("constraint %q is unsupported", fields[1])
	case "keySize":
		return parseKeySizeRule(rule, strings.Join(fields[2:], " "))
	default:
		return AlgorithmRestriction{}, fmt.Errorf("unknown constraint %q", fields[1])
	}
}

func parseKeySizeRule(rule AlgorithmRestriction, condition string) (AlgorithmRestriction, error) {
	// Separate the operator from the value, including forms such as "<2048".
	index := strings.IndexAny(condition, "0123456789")
	if index < 0 {
		return AlgorithmRestriction{}, fmt.Errorf("expected a key size after the comparison operator")
	}
	token := strings.TrimSpace(condition[:index])
	size, err := strconv.ParseUint(condition[index:], 10, 31)
	if err != nil {
		return AlgorithmRestriction{}, fmt.Errorf("invalid key size %q", condition[index:])
	}

	// Use the comparison table for both parsing and evaluation.
	for operator, comparison := range keySizeComparisons {
		if comparison.token == token {
			rule.keySizeOperator = operator
			rule.keySize = int(size)
			return rule, nil
		}
	}
	return AlgorithmRestriction{}, fmt.Errorf("unknown key size operator %q", token)
}
