package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"strings"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

type EncryptedDataKey struct {
	keyProviderID    string
	encryptedDataKey []byte
	keyProviderInfo  string
}

var encryptedDataKeys []EncryptedDataKey

var encryptionContext = make(map[string]string)

func readUint16(data []byte, offset int, label string) (int, int) {
	const fieldLen = 2

	if offset+fieldLen > len(data) {
		panic(fmt.Sprintf("%s: not enough bytes", label))
	}

	val := data[offset : offset+fieldLen]
	value := int(binary.BigEndian.Uint16(val))
	offset += fieldLen

	fmt.Printf("%s: %d\n", label, value)

	return offset, value
}

func readUint32(data []byte, offset int, label string) (int, uint32) {
	const fieldLen = 4

	if offset+fieldLen > len(data) {
		panic(fmt.Sprintf("%s: not enough bytes", label))
	}

	raw := data[offset : offset+fieldLen]
	value := binary.BigEndian.Uint32(raw)
	offset += fieldLen

	fmt.Printf("%s: %d (raw: % x)\n", label, value, raw)

	return offset, value
}

func readUint64(data []byte, offset int, label string) (int, uint64) {
	const fieldLen = 8

	if offset+fieldLen > len(data) {
		panic(fmt.Sprintf("%s: not enough bytes", label))
	}

	raw := data[offset : offset+fieldLen]
	value := binary.BigEndian.Uint64(raw)
	offset += fieldLen

	fmt.Printf("%s: %d (raw: % x)\n", label, value, raw)

	return offset, value
}

func readBytes(
	data []byte,
	offset int,
	length int,
	label string,
) (int, []byte) {
	if offset+length > len(data) {
		panic(fmt.Sprintf(
			"%s: need %d bytes, remaining %d",
			label,
			length,
			len(data)-offset,
		))
	}

	value := data[offset : offset+length]
	offset += length

	fmt.Printf("%s: % x\n", label, value)

	return offset, value
}

func readString(
	data []byte,
	offset int,
	length int,
	label string,
) (int, string) {
	if offset+length > len(data) {
		panic(fmt.Sprintf("%s: not enough bytes", label))
	}

	raw := data[offset : offset+length]
	value := string(raw)
	offset += length

	fmt.Printf("%s: %q\n", label, value)

	return offset, value
}

func parseAAD(aad []byte) {
	aadOffset := 0

	var keyValuePairCount int
	aadOffset, keyValuePairCount = readUint16(
		aad,
		aadOffset,
		"Key-Value Pair Count",
	)
	for cnt := range keyValuePairCount {
		fmt.Printf("--- pair[%d] ---\n", cnt)

		var keyLength int
		aadOffset, keyLength = readUint16(
			aad,
			aadOffset,
			"Key Length",
		)

		var key string
		aadOffset, key = readString(
			aad,
			aadOffset,
			keyLength,
			"Key",
		)

		var valueLength int
		aadOffset, valueLength = readUint16(
			aad,
			aadOffset,
			"Value Length",
		)

		var value string
		aadOffset, value = readString(
			aad,
			aadOffset,
			valueLength,
			"Value",
		)

		encryptionContext[key] = value
	}

	fmt.Printf("AAD offset: %d\n", aadOffset)
	fmt.Printf("AAD total length: %d\n", len(aad))

	if aadOffset != len(aad) {
		panic(fmt.Sprintf(
			"AAD was not consumed exactly: consumed=%d total=%d",
			aadOffset,
			len(aad),
		))
	}
}

func parseEncryptedDataKey(data []byte, offset int, index int) int {
	fmt.Printf("--- Encrypted Data Key[%d] ---\n", index)

	var keyProviderIDLength int
	offset, keyProviderIDLength = readUint16(
		data,
		offset,
		"Key Provider ID Length",
	)

	var keyProviderIDBytes []byte
	offset, keyProviderIDBytes = readBytes(
		data,
		offset,
		keyProviderIDLength,
		"Key Provider ID",
	)

	var keyProviderInfoLength int
	offset, keyProviderInfoLength = readUint16(
		data,
		offset,
		"Key Provider Information Length",
	)

	var keyProviderInfoBytes []byte
	offset, keyProviderInfoBytes = readBytes(
		data,
		offset,
		keyProviderInfoLength,
		"Key Provider Information",
	)

	var encryptedDataKeyLength int
	offset, encryptedDataKeyLength = readUint16(
		data,
		offset,
		"Encrypted Data Key Length",
	)

	var encryptedDataKey []byte
	offset, encryptedDataKey = readBytes(
		data,
		offset,
		encryptedDataKeyLength,
		"Encrypted Data Key",
	)

	edk := EncryptedDataKey{
		keyProviderID:    string(keyProviderIDBytes),
		encryptedDataKey: encryptedDataKey,
		keyProviderInfo:  string(keyProviderInfoBytes),
	}

	encryptedDataKeys = append(encryptedDataKeys, edk)

	return offset
}

/*
 * AWS encryption SDK
 * https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/message-format.html
 */
func main() {
	fileName := "./ciphertext.b64"

	data, err := os.ReadFile(fileName)
	if err != nil {
		panic(err)
	}
	encoded := strings.TrimSpace(string(data))

	base64Decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		panic(err)
	}

	offset := 0

	var raw []byte
	offset, raw = readBytes(
		base64Decoded,
		offset,
		1,
		"Version raw",
	)
	version := raw[0]
	fmt.Printf("Version: %d\n", version)

	var algorithmID int
	offset, algorithmID = readUint16(
		base64Decoded,
		offset,
		"Algorithm ID raw",
	)
	fmt.Printf("Algorithm ID: 0x%04x\n", algorithmID)

	var messageID []byte
	offset, messageID = readBytes(
		base64Decoded,
		offset,
		32,
		"Message ID",
	)

	var aadLength int
	offset, aadLength = readUint16(
		base64Decoded,
		offset,
		"AAD Length",
	)

	var aad []byte
	offset, aad = readBytes(
		base64Decoded,
		offset,
		aadLength,
		"AAD raw",
	)

	fmt.Printf("offset: %d\n", offset)

	fmt.Printf("AAD text-ish: %q\n", string(aad))

	// AAD の中身
	parseAAD(aad)

	fmt.Printf("message offset after AAD: %d\n", offset)

	var encryptedDataKeyCount int
	offset, encryptedDataKeyCount = readUint16(
		base64Decoded,
		offset,
		"Encrypted Data Key Count",
	)

	for cnt := range encryptedDataKeyCount {
		offset = parseEncryptedDataKey(
			base64Decoded,
			offset,
			cnt,
		)
	}

	var raw2 []byte
	offset, raw2 = readBytes(
		base64Decoded,
		offset,
		1,
		"Content Type raw",
	)
	contentType := raw2[0]
	fmt.Printf("Content Type: %d\n", contentType)

	offset, _ = readUint32(
		base64Decoded,
		offset,
		"Frame Length",
	)

	// Determined by the algorithm that generated the message.
	// AES-GCM:32
	var algorithmSuitData []byte
	offset, algorithmSuitData = readBytes(
		base64Decoded,
		offset,
		32,
		"Algorithm Suite Data",
	)

	// Determined by the algorithm that generated the message.
	// AES-GCM:16
	offset, _ = readBytes(
		base64Decoded,
		offset,
		16,
		"Header Authentication",
	)

	fmt.Printf("Header end offset: %d\n", offset)
	fmt.Printf("Remaining bytes: %d\n", len(base64Decoded)-offset)

	// Framed Body Structure, Final Frame
	var sequenceNumberEnd uint32
	offset, sequenceNumberEnd = readUint32(
		base64Decoded,
		offset,
		"Sequence Number End",
	)

	if sequenceNumberEnd != 0xffffffff {
		panic(fmt.Sprintf(
			"expected final frame marker, got 0x%08x",
			sequenceNumberEnd,
		))
	}

	var sequenceNumber uint32
	offset, sequenceNumber = readUint32(
		base64Decoded,
		offset,
		"Sequence Number",
	)

	var iv []byte
	offset, iv = readBytes(
		base64Decoded,
		offset,
		12,
		"IV",
	)

	var encryptedContentLength uint32
	offset, encryptedContentLength = readUint32(
		base64Decoded,
		offset,
		"Encrypted Content Length",
	)

	var encryptedContent []byte
	offset, encryptedContent = readBytes(
		base64Decoded,
		offset,
		int(encryptedContentLength),
		"Encrypted Content",
	)

	var authenticationTag []byte
	offset, authenticationTag = readBytes(
		base64Decoded,
		offset,
		16,
		"Authentication Tag",
	)

	fmt.Printf("Body end offset: %d\n", offset)
	fmt.Printf("Remaining after body: %d\n", len(base64Decoded)-offset)

	var signatureLength int
	offset, signatureLength = readUint16(
		base64Decoded,
		offset,
		"Signature Length",
	)

	offset, _ = readBytes(
		base64Decoded,
		offset,
		signatureLength,
		"Signature",
	)

	// Footer structure
	fmt.Printf("Message end offset: %d\n", offset)
	fmt.Printf("Remaining bytes: %d\n", len(base64Decoded)-offset)

	if offset != len(base64Decoded) {
		panic(fmt.Sprintf(
			"message was not consumed exactly: consumed=%d total=%d",
			offset,
			len(base64Decoded),
		))
	}

	fmt.Printf("Encryption Context Count: %d\n", len(encryptionContext))
	fmt.Printf("Encrypted Data Key Count: %d\n", len(encryptedDataKeys))

	// Decrypt DataKey
	cfg, err := config.LoadDefaultConfig(context.TODO())
	if err != nil {
		panic(err)
	}

	kmsClient := kms.NewFromConfig(cfg, func(o *kms.Options) {
		o.Region = "ap-northeast-1"
	})

	// DataKey が複数登録されていたとしても、1 つ入手できれば良い
	var derivedKey []byte
	for _, edk := range encryptedDataKeys {

		// https://pkg.go.dev/github.com/aws/aws-sdk-go-v2/service/kms
		if edk.keyProviderID == "aws-kms" {
			input := &kms.DecryptInput{
				CiphertextBlob:    edk.encryptedDataKey,
				EncryptionContext: encryptionContext,
				KeyId:             &edk.keyProviderInfo,
			}
			decResult, err := kmsClient.Decrypt(context.TODO(), input)

			if err != nil {
				// この EDK は使えないので次を試す
				continue
			}

			fmt.Printf("Plaintext Data Key length: %d\n", len(decResult.Plaintext))

			// hkdf
			algorithmIDBytes := []byte{0x05, 0x78}
			info := append(algorithmIDBytes, []byte("DERIVEKEY")...)

			key, err := hkdf.Key(
				sha512.New,
				decResult.Plaintext,
				messageID,
				string(info),
				32,
			)
			if err != nil {
				// この key は使えないので次を試す
				continue
			}

			fmt.Printf("Derived key length: %d\n", len(key))

			// キーコミットメント確認
			// https://github.com/awslabs/aws-encryption-sdk-specification/blob/master/framework/transitive-requirements.md
			// algorithmSuitData
			commitment, err := hkdf.Key(
				sha512.New,
				decResult.Plaintext,
				messageID,
				"COMMITKEY",
				32,
			)
			if err != nil {
				continue
			}

			if subtle.ConstantTimeCompare(commitment, algorithmSuitData) != 1 {
				// このDataKeyはメッセージのコミットメントと一致しない
				continue
			}

			derivedKey = key
			break
		}
	}

	if derivedKey == nil {
		panic("usable encrypted data key was not found")
	}

	// decrypt
	// https://pkg.go.dev/crypto/cipher

	// https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/body-aad-reference.html
	var bodyAAD []byte
	bodyAAD = append(bodyAAD, messageID...)
	bodyAAD = append(bodyAAD, []byte("AWSKMSEncryptionClient Final Frame")...)

	sequenceNumberBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(sequenceNumberBytes, sequenceNumber)
	bodyAAD = append(bodyAAD, sequenceNumberBytes...)

	contentLengthBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(contentLengthBytes, uint64(encryptedContentLength))
	bodyAAD = append(bodyAAD, contentLengthBytes...)

	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		panic(err)
	}

	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}

	ciphertextWithTag := append([]byte{}, encryptedContent...)
	ciphertextWithTag = append(ciphertextWithTag, authenticationTag...)

	plaintext, err := aesGCM.Open(
		nil,
		iv,
		ciphertextWithTag,
		bodyAAD,
	)
	if err != nil {
		panic(err)
	}

	fmt.Printf("Plaintext: %s", plaintext)
}
