package vlessenc

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestGenerateKeyPair(t *testing.T) {
	for _, auth := range []string{"", "x25519", "mlkem768"} {
		dec, enc, err := GenerateKeyPair(auth)
		if err != nil {
			t.Fatal(err)
		}
		s := newTestServer(t, dec)
		pub, ok := strings.CutPrefix(enc, Method+".native.0rtt.")
		if !ok || pub != base64.RawURLEncoding.EncodeToString(s.keys[0].public) {
			t.Fatalf("auth %q: encryption does not match decryption", auth)
		}
		if (s.keys[0].mlkem != nil) != (auth == "mlkem768") {
			t.Fatalf("auth %q: wrong key type", auth)
		}
		exchange(t, s, clientFor(s, true, true), 4096)
		if again, _, _ := GenerateKeyPair(auth); again == dec {
			t.Fatal("key reused")
		}
	}
	if _, _, err := GenerateKeyPair("rsa"); err == nil {
		t.Fatal("unknown authentication accepted")
	}
}
