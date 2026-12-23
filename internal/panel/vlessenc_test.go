package panel

import (
	"encoding/json"
	"testing"
)

func TestVLESSDecryption(t *testing.T) {
	const set = `{"mode":"xorpub","rtt":"0rtt","ticket":"600s","server_padding":null,"client_padding":null,"private_key":"KEY","password":"PUB"}`
	for _, c := range []struct {
		dec, enc, set, want string
		err                 bool
	}{
		{"", "", "", "", false},
		{"none", "none", "", "", false},
		{"", "", set, "", false}, // V2Board keeps the parameters when the method is off
		{"", "mlkem768x25519plus", set, "mlkem768x25519plus.xorpub.600s.KEY", false},
		{"", "mlkem768x25519plus", `{"mode":"random","ticket":"300-600s","server_padding":"100-111-1111.75-0-111","private_key":"K"}`, "mlkem768x25519plus.random.300-600s.100-111-1111.75-0-111.K", false},
		{"", "mlkem768x25519plus", `{"mode":"native","private_key":"K"}`, "mlkem768x25519plus.native.0s.K", false},
		{"mlkem768x25519plus.native.600s.K", "", "", "mlkem768x25519plus.native.600s.K", false},
		{"", "mlkem768x25519plus.native.0rtt.PUB", "", "", false},
		{"", "mlkem768x25519plus", `[]`, "", true},
		{"", "mlkem768x25519plus", `{"mode":"native"}`, "", true},
		{"", "mlkem768x25519plus", ``, "", true},
	} {
		got, err := vlessDecryption(c.dec, c.enc, json.RawMessage(c.set))
		if got != c.want || (err != nil) != c.err {
			t.Errorf("%+v: got %q, %v", c, got, err)
		}
	}
}
