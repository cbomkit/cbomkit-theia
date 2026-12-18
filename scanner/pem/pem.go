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

package pem

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	goerrors "errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/cbomkit/cbomkit-theia/scanner/cryptography"
	scannererrors "github.com/cbomkit/cbomkit-theia/scanner/errors"
	"github.com/cbomkit/cbomkit-theia/scanner/key"

	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/ssh"
)

// Filter that describes which PEMBlockTypes to allow
type Filter struct {
	FilterType TypeFilterType
	List       []BlockType
}

// TypeFilterType Used to specify whether a filter is an allow- or blocklist
type TypeFilterType bool

const (
	TypeAllowlist TypeFilterType = true  // Allowlist
	TypeBlocklist TypeFilterType = false // Blocklist
)

// BlockType A not complete list of PEMBlockTypes that can be detected currently
type BlockType string

const (
	BlockTypeCertificate         BlockType = "CERTIFICATE"
	BlockTypeX509Certificate     BlockType = "X509 CERTIFICATE"
	BlockTypeTrustedCertificate  BlockType = "TRUSTED CERTIFICATE"
	BlockTypePrivateKey          BlockType = "PRIVATE KEY"
	BlockTypeEncryptedPrivateKey BlockType = "ENCRYPTED PRIVATE KEY"
	BlockTypePublicKey           BlockType = "PUBLIC KEY"
	BlockTypeECPrivateKey        BlockType = "EC PRIVATE KEY"
	BlockTypeRSAPrivateKey       BlockType = "RSA PRIVATE KEY"
	BlockTypeRSAPublicKey        BlockType = "RSA PUBLIC KEY"
	BlockTypeOPENSSHPrivateKey   BlockType = "OPENSSH PRIVATE KEY"
)

// pbkdf2Params mirrors RFC 8018's PBKDF2-params. PRF defaults to HMAC-SHA1 per the RFC
// when omitted, which is why it is optional here rather than required.
type pbkdf2Params struct {
	Salt           asn1.RawValue
	IterationCount int
	KeyLength      int                      `asn1:"optional"`
	PRF            pkix.AlgorithmIdentifier `asn1:"optional"`
}

// opensshKeyMagic is the fixed header of the OpenSSH "openssh-key-v1" private key wire format. See
// https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.key.
const opensshKeyMagic = "openssh-key-v1\x00"

// describeOpenSSHEncryption inspects the plaintext cipher, KDF, and public-key fields
// in an OpenSSH private key header without attempting to decrypt it.
func describeOpenSSHEncryption(keyBytes []byte) cryptography.KeyFinding {
	if !bytes.HasPrefix(keyBytes, []byte(opensshKeyMagic)) {
		return cryptography.KeyFinding{Encryption: unknownEncryption("OpenSSH encrypted private key")}
	}

	// Decode the header fields before the encrypted private key material.
	var header struct {
		CipherName   string
		KdfName      string
		KdfOpts      string
		NumKeys      uint32
		PubKey       []byte
		PrivKeyBlock []byte
		Rest         []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(keyBytes[len(opensshKeyMagic):], &header); err != nil {
		log.WithError(err).Debug("Could not parse OpenSSH private key header; recording as generic encrypted private key")
		return cryptography.KeyFinding{Encryption: unknownEncryption("OpenSSH encrypted private key")}
	}

	// Describe the protection and the public key recorded in the header.
	encryption := describeOpenSSHAlgorithms(header.CipherName, header.KdfName)
	if encryption.KDF.Family == cryptography.FamilyBcrypt {
		var options struct {
			Salt   string
			Rounds uint32
		}
		if err := ssh.Unmarshal([]byte(header.KdfOpts), &options); err == nil && options.Rounds > 0 {
			encryption.KDF.KDF = &cryptography.KDFParameters{
				Iterations:      uint64(options.Rounds),
				SaltLengthBytes: len(options.Salt),
			}
		}
	}
	finding := cryptography.KeyFinding{Encryption: &encryption}
	if public := describeOpenSSHPublicKey(header.PubKey); public != nil {
		finding.Keys = []cryptography.Key{*public}
	}
	return finding
}

// describeOpenSSHPublicKey parses the public key in an OpenSSH private key header.
func describeOpenSSHPublicKey(pubKeyBytes []byte) *cryptography.Key {
	// Decode the SSH key and get its standard-library representation.
	sshPubKey, err := ssh.ParsePublicKey(pubKeyBytes)
	if err != nil {
		log.WithError(err).Debug("Could not parse OpenSSH public key header; omitting key type metadata")
		return nil
	}
	cryptoPubKey, ok := sshPubKey.(ssh.CryptoPublicKey)
	if !ok {
		return nil
	}

	// Use the same descriptions as other key encodings.
	material, err := key.DescribeKey(cryptoPubKey.CryptoPublicKey())
	if err != nil {
		log.WithError(err).Debug("Could not describe OpenSSH public key algorithm; omitting key type metadata")
		return nil
	}
	return material
}

// ParsePEMToBlocksWithTypeFilter Just like ParsePEMToBlocksWithTypes but uses a filter for filtering
func ParsePEMToBlocksWithTypeFilter(raw []byte, filter Filter) map[*pem.Block]BlockType {
	blocksWithType := parsePEMToBlocksWithTypes(raw)
	filteredBlocksWithType := make(map[*pem.Block]BlockType)

	for block, t := range blocksWithType {
		if slices.Contains(filter.List, t) == bool(filter.FilterType) {
			filteredBlocksWithType[block] = t
		}
	}
	return filteredBlocksWithType
}

// DescribeKey identifies key material or encryption from a PEM block.
func DescribeKey(block *pem.Block) (cryptography.KeyFinding, error) {
	switch BlockType(block.Type) {
	case BlockTypePrivateKey:
		rawKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err == nil {
			keys, keyErr := key.DescribeKeys([]any{rawKey})
			if !goerrors.Is(keyErr, scannererrors.ErrUnknownKeyAlgorithm) {
				return cryptography.KeyFinding{Keys: keys}, keyErr
			}
		}
		// crypto/x509 does not know every algorithm (e.g., ML-DSA before Go 1.27), so check the OID in the key
		if material, pqcErr := key.DescribePKCS8PrivateKey(block.Bytes); pqcErr == nil {
			return cryptography.KeyFinding{Keys: []cryptography.Key{*material}}, nil
		}
		if err != nil {
			if looksLikeEncryptedPKCS8(block.Bytes) {
				return cryptography.KeyFinding{Encryption: describePKCS8Encryption(block.Bytes)}, nil
			}
			return cryptography.KeyFinding{}, err
		}
		return cryptography.KeyFinding{}, scannererrors.ErrUnknownKeyAlgorithm
	case BlockTypeEncryptedPrivateKey:
		return cryptography.KeyFinding{Encryption: describePKCS8Encryption(block.Bytes)}, nil
	case BlockTypeECPrivateKey:
		rawKey, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			if encryption := describeLegacyEncryption(block.Headers); encryption != nil {
				return cryptography.KeyFinding{Encryption: encryption}, nil
			}
			return cryptography.KeyFinding{}, err
		}
		keys, err := key.DescribeKeys([]any{rawKey, &rawKey.PublicKey})
		return cryptography.KeyFinding{Keys: keys}, err
	case BlockTypeRSAPrivateKey:
		rawKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			if encryption := describeLegacyEncryption(block.Headers); encryption != nil {
				return cryptography.KeyFinding{Encryption: encryption}, nil
			}
			return cryptography.KeyFinding{}, err
		}
		keys, err := key.DescribeKeys([]any{rawKey, &rawKey.PublicKey})
		return cryptography.KeyFinding{Keys: keys}, err
	case BlockTypePublicKey:
		rawKey, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err == nil {
			keys, keyErr := key.DescribeKeys([]any{rawKey})
			if !goerrors.Is(keyErr, scannererrors.ErrUnknownKeyAlgorithm) {
				return cryptography.KeyFinding{Keys: keys}, keyErr
			}
		}
		// crypto/x509 does not know every algorithm (e.g., ML-DSA before Go 1.27), so check the OID in the key
		if material, pqcErr := key.DescribePKIXPublicKey(block.Bytes); pqcErr == nil {
			return cryptography.KeyFinding{Keys: []cryptography.Key{*material}}, nil
		}
		if err != nil {
			return cryptography.KeyFinding{}, err
		}
		return cryptography.KeyFinding{}, scannererrors.ErrUnknownKeyAlgorithm
	case BlockTypeRSAPublicKey:
		rawKey, err := x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return cryptography.KeyFinding{}, err
		}
		keys, err := key.DescribeKeys([]any{rawKey})
		return cryptography.KeyFinding{Keys: keys}, err
	case BlockTypeOPENSSHPrivateKey:
		rawKey, err := ssh.ParseRawPrivateKey(pem.EncodeToMemory(block))
		if err != nil {
			if _, ok := err.(*ssh.PassphraseMissingError); ok {
				return describeOpenSSHEncryption(block.Bytes), nil
			}
			return cryptography.KeyFinding{}, err
		}
		keys, err := key.DescribeKeys([]any{rawKey})
		return cryptography.KeyFinding{Keys: keys}, err
	default:
		return cryptography.KeyFinding{}, fmt.Errorf("could not describe PEM key: block type is unknown or not a key")
	}
}

// describeLegacyEncryption identifies the cipher in the legacy OpenSSL PEM headers.
func describeLegacyEncryption(headers map[string]string) *cryptography.KeyEncryption {
	if !strings.Contains(headers["Proc-Type"], "ENCRYPTED") {
		return nil
	}

	// The optional DEK-Info header puts the cipher name before the IV.
	cipherName, iv, _ := strings.Cut(headers["DEK-Info"], ",")
	cipher := describeLegacyPEMCipher(cipherName)
	if decoded, err := hex.DecodeString(iv); err == nil {
		cipher.IVLengthBytes = len(decoded)
	}
	return &cryptography.KeyEncryption{Cipher: cipher}
}

// pkcs8EncryptedPrivateKeyInfo mirrors PKCS8's EncryptedPrivateKeyInfo (RFC 5958 §3): SEQUENCE {
// encryptionAlgorithm AlgorithmIdentifier, encryptedData OCTET STRING }. Its first field is a
// SEQUENCE (AlgorithmIdentifier), unlike PrivateKeyInfo's first field, which is an INTEGER
// (version) — so successfully decoding into this shape is a reasonable signal that DER content is
// encrypted PKCS8, even when it arrived in a PEM block labeled "PRIVATE KEY" rather than
// "ENCRYPTED PRIVATE KEY" (some tools mislabel it this way).
type pkcs8EncryptedPrivateKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Encrypted asn1.RawValue
}

// looksLikeEncryptedPKCS8 reports whether der decodes as pkcs8EncryptedPrivateKeyInfo, used to
// distinguish a mislabeled encrypted PKCS8 key from genuinely malformed key material before
// treating x509.ParsePKCS8PrivateKey's failure as encryption rather than corruption.
func looksLikeEncryptedPKCS8(der []byte) bool {
	var info pkcs8EncryptedPrivateKeyInfo
	_, err := asn1.Unmarshal(der, &info)
	return err == nil
}

// describePKCS8Encryption identifies the scheme in the outer EncryptedPrivateKeyInfo.
func describePKCS8Encryption(der []byte) *cryptography.KeyEncryption {
	// Read the outer encryption identifier, then look up its scheme.
	var info pkcs8EncryptedPrivateKeyInfo
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		log.WithError(err).Debug("Could not parse EncryptedPrivateKeyInfo; recording as generic encrypted private key")
		return unknownEncryption("PKCS#8 encrypted private key")
	}
	oid := info.Algorithm.Algorithm.String()
	if scheme, ok := cryptography.LookupPBEScheme(oid); ok {
		var params struct {
			Salt       []byte
			Iterations int
		}
		if _, err := asn1.Unmarshal(info.Algorithm.Parameters.FullBytes, &params); err == nil && params.Iterations > 0 {
			scheme.KDF.KDF = &cryptography.KDFParameters{
				Iterations:      uint64(params.Iterations),
				SaltLengthBytes: len(params.Salt),
			}
		}
		return &scheme
	}

	// Unwrap PBES2 parameters or record the outer identifier as a generic scheme.
	if oid == cryptography.PBES2OID {
		return describePBES2(info.Algorithm.Parameters.FullBytes)
	}
	if algorithm, ok := lookupPasswordAlgorithm(oid); ok {
		return unknownEncryption(algorithm.Name)
	}
	return unknownEncryption(fmt.Sprintf("PKCS#8 encrypted private key (%s)", oid))
}

// describePBES2 resolves the cipher and KDF named in PBES2's AlgorithmIdentifiers.
func describePBES2(params []byte) *cryptography.KeyEncryption {
	// Read the separate cipher and key derivation identifiers.
	var scheme struct {
		KDF    pkix.AlgorithmIdentifier
		Cipher pkix.AlgorithmIdentifier
	}
	if _, err := asn1.Unmarshal(params, &scheme); err != nil {
		log.WithError(err).Debug("Could not parse PBES2-params; recording as generic PBES2 encryption")
		return unknownEncryption("PBES2")
	}

	// Resolve the cipher OID and retain the label of an unknown cipher.
	cipherOID := scheme.Cipher.Algorithm.String()
	cipher, found := cryptography.LookupAlgorithm(cipherOID)
	if !found || (cipher.Primitive != cryptography.BlockCipher && cipher.Primitive != cryptography.AuthenticatedEncryption) {
		cipher = cryptography.Algorithm{Name: cipherOID, Primitive: cryptography.Unknown}
	}
	describePBES2CipherParameters(&cipher, scheme.Cipher.Parameters.FullBytes)

	// Resolve the KDF and attach the parameters from its identifier.
	kdfOID := scheme.KDF.Algorithm.String()
	kdf, found := lookupPasswordAlgorithm(kdfOID)
	if !found {
		kdf = cryptography.Algorithm{Name: kdfOID}
	}
	kdf.Primitive = cryptography.KeyDerivation
	switch kdfOID {
	case cryptography.PBKDF2OID:
		prfOID, parameters := describePBKDF2Parameters(scheme.KDF.Parameters.FullBytes)
		if parameters == nil {
			break
		}
		prf, found := lookupPasswordAlgorithm(prfOID)
		if !found {
			prf = cryptography.Algorithm{Name: prfOID, OID: prfOID}
		}
		parameters.PRF = prf
		kdf.Name += "-" + prf.Name
		kdf.KDF = parameters
	case cryptography.ScryptOID:
		kdf.KDF = describeScryptParameters(scheme.KDF.Parameters.FullBytes)
	}
	return &cryptography.KeyEncryption{Cipher: cipher, KDF: &kdf}
}

func lookupPasswordAlgorithm(oid string) (cryptography.Algorithm, bool) {
	algorithm, found := cryptography.LookupAlgorithm(oid)
	return algorithm, found && (oid == cryptography.PBES2OID || algorithm.Primitive == cryptography.KeyDerivation ||
		algorithm.Primitive == cryptography.MessageAuthentication)
}

// describePBKDF2Parameters returns the PRF OID and the known lengths and iteration count.
func describePBKDF2Parameters(der []byte) (string, *cryptography.KDFParameters) {
	// Leave the PRF unknown when the parameters cannot be decoded.
	var params pbkdf2Params
	if _, err := asn1.Unmarshal(der, &params); err != nil {
		log.WithError(err).Debug("Could not parse PBKDF2-params; omitting PRF from KDF name")
		return "", nil
	}

	// The salt may be specified directly or by an algorithm identifier (RFC 8018).
	parameters := &cryptography.KDFParameters{
		Iterations:            uint64(max(params.IterationCount, 0)),
		DerivedKeyLengthBytes: max(params.KeyLength, 0),
	}
	if params.Salt.Class == asn1.ClassUniversal && params.Salt.Tag == asn1.TagOctetString {
		parameters.SaltLengthBytes = len(params.Salt.Bytes)
	}
	prfOID := cryptography.HMACSHA1OID
	if len(params.PRF.Algorithm) != 0 {
		prfOID = params.PRF.Algorithm.String()
	}
	return prfOID, parameters
}

func describeScryptParameters(der []byte) *cryptography.KDFParameters {
	// The scrypt parameter sequence specifies N, r, p, and an optional key length.
	var params struct {
		Salt            []byte
		Cost            int
		BlockSize       int
		Parallelization int
		KeyLength       int `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(der, &params); err != nil {
		return nil
	}

	return &cryptography.KDFParameters{
		SaltLengthBytes:       len(params.Salt),
		Cost:                  max(params.Cost, 0),
		BlockSize:             max(params.BlockSize, 0),
		Parallelization:       max(params.Parallelization, 0),
		DerivedKeyLengthBytes: max(params.KeyLength, 0),
	}
}

func describePBES2CipherParameters(cipher *cryptography.Algorithm, der []byte) {
	switch cipher.Mode {
	case cryptography.CBC, cryptography.CFB, cryptography.OFB:
		var iv []byte
		if _, err := asn1.Unmarshal(der, &iv); err == nil {
			cipher.IVLengthBytes = len(iv)
		}
	case cryptography.GCM:
		var params struct {
			Nonce          []byte
			TagLengthBytes int `asn1:"optional,default:12"`
		}
		if _, err := asn1.Unmarshal(der, &params); err == nil {
			cipher.IVLengthBytes = len(params.Nonce)
			if params.TagLengthBytes >= 12 && params.TagLengthBytes <= 16 {
				cipher.TagLengthBits = params.TagLengthBytes * 8
			}
		}
	}
}

func unknownEncryption(name string) *cryptography.KeyEncryption {
	return &cryptography.KeyEncryption{Cipher: cryptography.Algorithm{Name: name, Primitive: cryptography.Unknown}}
}

// Parse the []byte of a PEM file to a map containing the *pem.Block and a PEMBlockType for each block
func parsePEMToBlocksWithTypes(raw []byte) map[*pem.Block]BlockType {
	blocks := parsePEMToBlocks(raw)

	blocksWithType := make(map[*pem.Block]BlockType, len(blocks))

	for _, block := range blocks {
		blocksWithType[block] = BlockType(block.Type)
	}
	return blocksWithType
}

// parsePEMToBlocks decodes the PEM blocks in raw, including PEM embedded in YAML or JSON (see
// unwrapEmbeddedPEM).
func parsePEMToBlocks(raw []byte) []*pem.Block {
	rest := unwrapEmbeddedPEM(raw)
	var blocks []*pem.Block
	for len(rest) != 0 {
		var newBlock *pem.Block
		newBlock, rest = pem.Decode(rest)
		if newBlock != nil {
			blocks = append(blocks, newBlock)
		} else {
			break
		}
	}
	return blocks
}

var (
	pemBeginPrefix = []byte("-----BEGIN ")
	pemEndPrefix   = []byte("-----END ")
	pemBeginMarker = regexp.MustCompile(`-----BEGIN [^\n]*?-----`)
	pemEndMarker   = regexp.MustCompile(`-----END [^\n]*?-----`)
	lineIndent     = regexp.MustCompile(`(?m)^[ \t]+`)
	// JSON and YAML escapes that can occur in PEM. System.Text.Json writes + as \u002B.
	pemEscapes = strings.NewReplacer(
		`\r\n`, "\n", `\n`, "\n",
		`\/`, "/", `\u002F`, "/", `\u002f`, "/",
		`\u002B`, "+", `\u002b`, "+",
	)
)

// unwrapEmbeddedPEM lays out the PEM blocks in raw the way encoding/pem expects them. That needs
// each BEGIN and END marker to start a line and to end it, which PEM embedded in other text often
// does not do:
//   - in a YAML block scalar, such as a Kubernetes Secret's stringData, every line is indented;
//   - in a JSON or YAML quoted string, line breaks are escaped as \n, and a quote stands before
//     the BEGIN marker and after the END marker.
//
// It unescapes \n, \r\n, \/ and the \u escapes of + and / in the whole text, starts a new line
// before each BEGIN marker and after each END marker, and removes the indentation of every line.
// Unescaping outside quoted strings as well is safe because encoding/pem still checks the markers
// and the base64 of every block. PEM written flush left decodes as before. Text without both a
// "-----BEGIN " and an "-----END " marker is returned unchanged.
func unwrapEmbeddedPEM(raw []byte) []byte {
	if !bytes.Contains(raw, pemBeginPrefix) || !bytes.Contains(raw, pemEndPrefix) {
		return raw
	}
	text := []byte(pemEscapes.Replace(string(raw)))
	text = pemBeginMarker.ReplaceAll(text, []byte("\n${0}"))
	text = pemEndMarker.ReplaceAll(text, []byte("${0}\n"))
	return lineIndent.ReplaceAll(text, nil)
}
