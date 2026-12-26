package vlessenc

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// GenerateKeyPair returns a matching server "decryption" and client "encryption" string, in the
// same form as "xray vlessenc". auth selects the authentication key: "x25519" (or "") or "mlkem768".
func GenerateKeyPair(auth string) (decryption, encryption string, err error) {
	var private, public []byte
	switch auth {
	case "", "x25519":
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return "", "", err
		}
		private, public = k.Bytes(), k.PublicKey().Bytes()
	case "mlkem768":
		k, err := mlkem.GenerateKey768()
		if err != nil {
			return "", "", err
		}
		private, public = k.Bytes(), k.EncapsulationKey().Bytes()
	default:
		return "", "", fmt.Errorf("vless encryption: unsupported authentication %q", auth)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return Method + ".native.600s." + enc(private), Method + ".native.0rtt." + enc(public), nil
}
