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
	"strconv"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/cbomkit/cbomkit-theia/provider/cyclonedx"
	"github.com/cbomkit/cbomkit-theia/scanner/confidenceLevel"
	scannererrors "github.com/cbomkit/cbomkit-theia/scanner/errors"
	log "github.com/sirupsen/logrus"
)

type RestrictionResult struct {
	target      string
	restriction AlgorithmRestriction
	reason      string
	confidence  confidenceLevel.ConfidenceLevel // how confident are we that this algorithm is restricted by the given rule
}

// Evaluates all AlgorithmRestriction for a component
func isAllowed(component *cdx.Component, components *[]cdx.Component, javaSecurity *JavaSecurity) (bool, *[]RestrictionResult, error) {
	if javaSecurity == nil {
		return true, nil, fmt.Errorf("no java.security file provided")
	}

	// only check for tls restrictions here

	if len(javaSecurity.tlsDisabledAlgorithms) == 0 {
		return true, nil, fmt.Errorf("no restrictions found in java.security file")
	}

	if component.Type != cdx.ComponentTypeCryptographicAsset {
		return true, nil, fmt.Errorf("component is not a cryptographic asset")
	}

	if component.CryptoProperties == nil {
		return true, nil, fmt.Errorf("component does not have any cryptographic properties")
	}

	assetType := component.CryptoProperties.AssetType
	switch assetType {
	case cdx.CryptoAssetTypeProtocol:
		return updateProtocolComponent(component, components, javaSecurity.tlsDisabledAlgorithms)
	case cdx.CryptoAssetTypeAlgorithm:
		return updateAlgorithmComponent(component, components, javaSecurity.tlsDisabledAlgorithms)
	}
	return true, nil, nil
}

func updateProtocolComponent(component *cdx.Component, components *[]cdx.Component, algorithmRestrictions []AlgorithmRestriction) (bool, *[]RestrictionResult, error) {
	if component.CryptoProperties.ProtocolProperties == nil {
		return true, nil, fmt.Errorf("component has not enough information (protocolProperties)")
	}

	if component.CryptoProperties.ProtocolProperties.Type == cdx.CryptoProtocolTypeTLS {
		return updateTLSComponent(component, components, algorithmRestrictions)
	}
	return true, nil, nil
}

func updateAlgorithmComponent(component *cdx.Component, components *[]cdx.Component, algorithmRestrictions []AlgorithmRestriction) (bool, *[]RestrictionResult, error) {
	var restrictionResults []RestrictionResult
	for _, algorithmRestriction := range algorithmRestrictions {
		allowed, err := algorithmRestriction.allowed(component)
		if err != nil {
			continue
		}

		if !allowed {
			restrictionResults = append(restrictionResults, RestrictionResult{
				target:      component.Name,
				restriction: algorithmRestriction,
				reason:      "The algorithm is restricted for TLS usage, but not for other purposes",
				confidence:  confidenceLevel.New(0.5),
			})
		}
	}
	return len(restrictionResults) == 0, &restrictionResults, nil
}

func updateTLSComponent(component *cdx.Component, components *[]cdx.Component, algorithmRestrictions []AlgorithmRestriction) (bool, *[]RestrictionResult, error) {
	if component.CryptoProperties.ProtocolProperties.CipherSuites == nil {
		return true, nil, fmt.Errorf("component has not enough information (cipherSuites)")
	}

	var restrictionResults []RestrictionResult
	for _, cipherSuite := range *component.CryptoProperties.ProtocolProperties.CipherSuites {
		for _, algorithmRestriction := range algorithmRestrictions {
			allowed, err := algorithmRestriction.allowed(component)
			if err != nil {
				continue
			}

			if !allowed {
				restrictionResults = append(restrictionResults, RestrictionResult{
					target:      cipherSuite.Name,
					restriction: algorithmRestriction,
					reason:      "The cipher suite uses an algorithm which is restricted for TLS usage",
					confidence:  confidenceLevel.Max,
				})
			}
		}

		// test all algorithms related to cipher suite
		if cipherSuite.Algorithms == nil {
			continue
		}
		for _, algorithmRef := range *cipherSuite.Algorithms {
			algorithmComponent := cyclonedx.GetByBomRef(algorithmRef, components)
			if algorithmComponent == nil {
				continue
			}

			for _, algorithmRestriction := range algorithmRestrictions {
				allowed, err := algorithmRestriction.allowed(algorithmComponent)
				if err != nil {
					continue
				}

				if !allowed {
					restrictionResults = append(restrictionResults, RestrictionResult{
						target:      algorithmComponent.Name,
						restriction: algorithmRestriction,
						reason:      "The algorithm is restricted for TLS usage",
						confidence:  confidenceLevel.Max,
					})
				}
			}
		}
	}
	return len(restrictionResults) == 0, &restrictionResults, nil
}

// Evaluates if a single component is allowed based on a single restriction; returns true if the component is allowed, false otherwise;
func (restriction AlgorithmRestriction) allowed(component *cdx.Component) (bool, error) {
	log.WithFields(log.Fields{
		"component":           component.Name,
		"bom-ref":             component.BOMRef,
		"restrictedAlgorithm": restriction.algorithm,
		"restrictionOperator": restriction.keySizeOperator,
		"restriction_value":   restriction.keySize,
	}).Debug("Evaluating component with restriction")

	if component.CryptoProperties == nil {
		return false, fmt.Errorf("cannot allow components other than algorithm or protocol for applying restrictions")
	}

	if component.CryptoProperties.AssetType != cdx.CryptoAssetTypeAlgorithm {
		return false, fmt.Errorf("cannot allow components other than algorithm for applying restrictions")
	}

	if component.CryptoProperties.AlgorithmProperties == nil {
		return false, fmt.Errorf("cannot allow components other than algorithm for applying restrictions")
	}

	// Match the algorithm before evaluating size constraints.
	properties := component.CryptoProperties.AlgorithmProperties
	if !matchesAlgorithmRestriction(component.Name, properties, restriction.algorithm) {
		return true, nil
	}
	if restriction.keySizeOperator == keySizeOperatorNone {
		return false, nil
	}

	// A size-based rule requires a numeric key size in the BOM.
	param, err := strconv.Atoi(properties.ParameterSetIdentifier)
	if err != nil {
		return false, scannererrors.GetInsufficientInformationError(fmt.Sprintf("missing key size parameter in BOM for rule affecting %v", restriction.algorithm), component.Name)
	}
	if param <= 0 || param > 2147483647 {
		return false, fmt.Errorf("key size is outside the Java integer range: %d", param)
	}

	// Evaluate the same comparison recognized by the policy parser.
	comparison, found := keySizeComparisons[restriction.keySizeOperator]
	if !found {
		return true, fmt.Errorf("invalid key size operator in java.security %v", restriction.keySizeOperator)
	}
	return !comparison.disables(param, restriction.keySize), nil
}
