package vmstorage

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmassign"
)

// RenderConfig is /etc/cathedral-storage/rclone.conf for a record: the s3 remote "hippius" with
// the record's scoped key, and the crypt remote "storage" over the VM's folder, which the mount
// unit mounts at /storage. The options come from the step 0 run against Hippius:
//   - provider Other, path style, region "decentralized";
//   - no_check_bucket: a sub-token may not create or locate buckets (GetBucketLocation 403);
//   - list_version 2: rclone 1.60 lists with v1 for provider Other, and only v2 was proven
//     inside a prefix;
//   - the remote ends in "/": rclone then lists "vm/<id>/" and skips the HeadObject on
//     "vm/<id>" (rclone backend/s3 NewFs), which a sub-token for "vm/<id>/" is refused.
func RenderConfig(rec vmassign.Storage, key []byte, random io.Reader) ([]byte, error) {
	crypt, err := CryptSection(rec.Bucket, rec.Prefix, key, random)
	if err != nil {
		return nil, err
	}
	return []byte(fmt.Sprintf("# cathedral-storage writes this file from mailbox record seq %d; the next record rewrites it.\n"+
		"[hippius]\n"+
		"type = s3\n"+
		"provider = Other\n"+
		"access_key_id = %s\n"+
		"secret_access_key = %s\n"+
		"endpoint = %s\n"+
		"region = %s\n"+
		"force_path_style = true\n"+
		"no_check_bucket = true\n"+
		"list_version = 2\n"+
		"\n%s",
		rec.Seq, rec.AccessKeyID, rec.SecretAccessKey.Reveal(), rec.Endpoint, rec.Region, crypt)), nil
}

// CryptSection is the "storage" crypt remote: file and folder names encrypted, and both
// passwords from the VM's key (hex of each 32-byte half), obscured as rclone stores them.
func CryptSection(bucket, prefix string, key []byte, random io.Reader) (string, error) {
	if len(key) != KeyBytes {
		return "", errors.New("storage key: wrong size")
	}
	password, err := Obscure(hex.EncodeToString(key[:32]), random)
	if err != nil {
		return "", err
	}
	password2, err := Obscure(hex.EncodeToString(key[32:]), random)
	if err != nil {
		return "", err
	}
	return "[storage]\n" +
		"type = crypt\n" +
		"remote = hippius:" + bucket + "/" + prefix + "\n" +
		"filename_encryption = standard\n" +
		"directory_name_encryption = true\n" +
		"password = " + password + "\n" +
		"password2 = " + password2 + "\n", nil
}

// rcloneObscureKey is rclone's fixed key for obscured config values (fs/config/obscure). Obscuring
// is an encoding the config format requires, not protection: the file is root-only instead.
var rcloneObscureKey = []byte{
	0x9c, 0x93, 0x5b, 0x48, 0x73, 0x0a, 0x55, 0x4d,
	0x6b, 0xfd, 0x7c, 0x63, 0xc8, 0x86, 0xa9, 0x2b,
	0xd3, 0x90, 0x19, 0x8e, 0xb8, 0x12, 0x8a, 0xfb,
	0xf4, 0xde, 0x16, 0x2b, 0x8b, 0x95, 0xf6, 0x38,
}

// Obscure is rclone's obscure.Obscure: base64url (no padding) of a random IV and the value under
// AES-256-CTR with rcloneObscureKey.
func Obscure(value string, random io.Reader) (string, error) {
	block, err := aes.NewCipher(rcloneObscureKey)
	if err != nil {
		return "", err
	}
	out := make([]byte, aes.BlockSize+len(value))
	iv := out[:aes.BlockSize]
	if _, err := io.ReadFull(random, iv); err != nil {
		return "", fmt.Errorf("obscure: %w", err)
	}
	cipher.NewCTR(block, iv).XORKeyStream(out[aes.BlockSize:], []byte(value))
	return base64.RawURLEncoding.EncodeToString(out), nil
}
