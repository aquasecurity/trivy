package kms

import (
	iacTypes "github.com/aquasecurity/trivy/pkg/iac/types"
)

type KMS struct {
	Keys []Key
}

const (
	KeyUsageEncryptDecrypt = "ENCRYPT_DECRYPT"
	KeyUsageSignAndVerify  = "SIGN_VERIFY"
)

const (
	KeySpecSymmetricDefault = "SYMMETRIC_DEFAULT"
)

// Origins of the key material.
// cf. https://docs.aws.amazon.com/kms/latest/APIReference/API_KeyMetadata.html#KMS-Type-KeyMetadata-Origin
const (
	KeyOriginAWSKMS           = "AWS_KMS"
	KeyOriginAWSCloudHSM      = "AWS_CLOUDHSM"
	KeyOriginExternalKeyStore = "EXTERNAL_KEY_STORE"
)

type Key struct {
	Metadata        iacTypes.Metadata
	Usage           iacTypes.StringValue
	Spec            iacTypes.StringValue
	Origin          iacTypes.StringValue
	RotationEnabled iacTypes.BoolValue
}
