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

package key

import (
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"fmt"

	"github.com/cbomkit/cbomkit-theia/scanner/cryptography"
	"github.com/cbomkit/cbomkit-theia/scanner/errors"
)

// DescribeKeys identifies the keys in their input order.
func DescribeKeys(keys []any) ([]cryptography.Key, error) {
	result := make([]cryptography.Key, 0, len(keys))
	for _, key := range keys {
		material, err := DescribeKey(key)
		if err != nil {
			return nil, err
		}
		result = append(result, *material)
	}
	return result, nil
}

// DescribeKey identifies a standard-library public or private key.
func DescribeKey(key any) (*cryptography.Key, error) {
	switch key := key.(type) {
	case *rsa.PublicKey:
		size := key.Size() * 8
		return &cryptography.Key{
			Algorithm: cryptography.Algorithm{Name: "RSA", OID: "1.2.840.113549.1.1.1", Family: cryptography.FamilyRSA, KeyLengthBits: key.N.BitLen()},
			Name:      fmt.Sprintf("RSA-%d", size),
			SizeBits:  &size,
			PublicDER: publicKeyDER(key),
		}, nil
	case *dsa.PublicKey:
		// DSA key length comes from the group modulus when it is available.
		algorithm := cryptography.Algorithm{Name: "DSA", OID: "1.3.14.3.2.12", Family: cryptography.FamilyDSA}
		if key.P != nil {
			algorithm.KeyLengthBits = key.P.BitLen()
		}
		return &cryptography.Key{
			Algorithm: algorithm,
			SizeBits:  new(key.Y.BitLen()),
		}, nil
	case *ecdsa.PublicKey:
		params := key.Params()
		return &cryptography.Key{
			Algorithm: cryptography.Algorithm{Name: "ECDSA", OID: "1.2.840.10045.2.1", Family: cryptography.FamilyECDSA, Curve: namedCurve(params.Name), KeyLengthBits: params.BitSize},
			PublicDER: publicKeyDER(key),
		}, nil
	case ed25519.PublicKey:
		// crypto/x509 returns Ed25519 public keys by value.
		return &cryptography.Key{
			Algorithm: cryptography.NewEd25519(),
			Name:      "ED25519",
			SizeBits:  new(len(key) * 8),
			PublicDER: publicKeyDER(key),
		}, nil
	case *ed25519.PublicKey:
		return DescribeKey(*key)
	case *ecdh.PublicKey:
		algorithm := cryptography.NewECDH(ecdhCurve(key.Curve()))
		algorithm.OID = "1.2.840.10045.2.1"
		return &cryptography.Key{
			Algorithm: algorithm,
			SizeBits:  new(len(key.Bytes()) * 8),
			PublicDER: publicKeyDER(key),
		}, nil
	case *rsa.PrivateKey:
		size := key.PublicKey.Size() * 8
		return &cryptography.Key{
			Algorithm: cryptography.Algorithm{Name: "RSA", OID: "1.2.840.113549.1.1.1", Family: cryptography.FamilyRSA, KeyLengthBits: key.N.BitLen()},
			Name:      fmt.Sprintf("RSA-%d", size),
			SizeBits:  &size,
			Private:   true,
		}, nil
	case *ecdsa.PrivateKey:
		params := key.Params()
		return &cryptography.Key{
			Algorithm:   cryptography.Algorithm{Name: "ECDSA", Family: cryptography.FamilyECDSA, Curve: namedCurve(params.Name), KeyLengthBits: params.BitSize},
			Description: fmt.Sprintf("Curve: %v", params.Name),
			Private:     true,
		}, nil
	case ed25519.PrivateKey:
		return &cryptography.Key{Algorithm: cryptography.NewEd25519(), Name: "ED25519", Private: true}, nil
	case *ecdh.PrivateKey:
		return &cryptography.Key{Algorithm: cryptography.NewECDH(ecdhCurve(key.Curve())), Private: true}, nil
	default:
		return nil, errors.ErrUnknownKeyAlgorithm
	}
}

func namedCurve(name string) cryptography.Curve {
	// Preserve a curve name supplied by a key type outside the known registry.
	if curve, found := cryptography.LookupCurve(name); found {
		return curve
	}
	return cryptography.Curve(name)
}

func ecdhCurve(curve ecdh.Curve) cryptography.Curve {
	switch curve {
	case ecdh.P256():
		return cryptography.CurveP256
	case ecdh.P384():
		return cryptography.CurveP384
	case ecdh.P521():
		return cryptography.CurveP521
	case ecdh.X25519():
		return cryptography.CurveX25519
	}
	return ""
}

func publicKeyDER(key any) []byte {
	// A key can still be identified when the standard library cannot encode it.
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil
	}
	return der
}
