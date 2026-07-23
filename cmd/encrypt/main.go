package main

import (
	"context"
	"encoding/base64"
	"fmt"
	mpl "github.com/aws/aws-cryptographic-material-providers-library/releases/go/mpl/awscryptographymaterialproviderssmithygenerated"
	mpltypes "github.com/aws/aws-cryptographic-material-providers-library/releases/go/mpl/awscryptographymaterialproviderssmithygeneratedtypes"
	client "github.com/aws/aws-encryption-sdk/releases/go/encryption-sdk/awscryptographyencryptionsdksmithygenerated"
	esdktypes "github.com/aws/aws-encryption-sdk/releases/go/encryption-sdk/awscryptographyencryptionsdksmithygeneratedtypes"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"os"
)

func main() {
	fmt.Println("Hello, Encryption SDK!")

	kmsKeyID := os.Getenv("KMS_KEY_ID")
	const stringToEncrypt = "hello encryption sdk"

	if kmsKeyID == "" {
		panic("missing kmsKeyID")
	}

	cfg, err := config.LoadDefaultConfig(context.TODO())
	if err != nil {
		panic(err)
	}

	kmsClient := kms.NewFromConfig(cfg, func(o *kms.Options) {
		o.Region = "ap-northeast-1"
	})

	matProv, err := mpl.NewClient(mpltypes.MaterialProvidersConfig{})
	if err != nil {
		panic(err)
	}

	awsKmsKeyringInput := mpltypes.CreateAwsKmsKeyringInput{
		KmsClient: kmsClient,
		KmsKeyId:  kmsKeyID,
	}
	awsKmsKeyring, err := matProv.CreateAwsKmsKeyring(context.Background(), awsKmsKeyringInput)
	if err != nil {
		panic(err)
	}

	encryptionClient, err := client.NewClient(esdktypes.AwsEncryptionSdkConfig{})
	if err != nil {
		panic(err)
	}

	// encryption context
	encryptionContext := map[string]string{
		"key": "hoge",
	}

	// Encrypt
	res, err := encryptionClient.Encrypt(context.Background(), esdktypes.EncryptInput{
		Plaintext:         []byte(stringToEncrypt),
		EncryptionContext: encryptionContext,
		Keyring:           awsKmsKeyring,
	})
	if err != nil {
		panic(err)
	}

	base64encoded := base64.StdEncoding.EncodeToString(res.Ciphertext)
	fmt.Println(base64encoded)

	if err := os.WriteFile("plaintext.txt", []byte(stringToEncrypt), 0644); err != nil {
		panic(err)
	}

	if err := os.WriteFile("ciphertext.bin", res.Ciphertext, 0644); err != nil {
		panic(err)
	}

	if err := os.WriteFile("ciphertext.b64", []byte(base64encoded+"\n"), 0644); err != nil {
		panic(err)
	}

	// Decrypt
	base64decoded, err := base64.StdEncoding.DecodeString(base64encoded)
	if err != nil {
		panic(err)
	}
	decryptOutput, err := encryptionClient.Decrypt(context.Background(), esdktypes.DecryptInput{
		EncryptionContext: encryptionContext,
		Keyring:           awsKmsKeyring,
		Ciphertext:        base64decoded,
	})
	if err != nil {
		panic(err)
	}

	fmt.Printf("もとの文：%s\n", string(decryptOutput.Plaintext))
	fmt.Println("AWS KMS Keyring Example Completed Successfully")
}
