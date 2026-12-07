package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	cryptox "github.com/licat233/cryptox/golang/v2"
)

type exchange struct {
	Envelope  cryptox.Envelope `json:"envelope"`
	Plaintext string           `json:"plaintext"`
	Password  string           `json:"password"`
	ShareKey  *cryptox.ShareKey `json:"shareKey"`
}

func main() {
	if len(os.Args) < 2 { panic("expected emit or decrypt") }
	const password = "cryptox-v2-cross-language-test-passphrase"
	const plaintext = "Cryptox v2 interoperability — 你好 🔐"
	switch os.Args[1] {
	case "emit":
		result, err := cryptox.EncryptText(plaintext, cryptox.Options{Password: ptr(password), CreateShareKey: true})
		if err != nil { panic(err) }
		if err := json.NewEncoder(os.Stdout).Encode(exchange{Envelope: result.Envelope, Plaintext: plaintext, Password: password, ShareKey: result.ShareKey}); err != nil { panic(err) }
	case "decrypt":
		data, err := io.ReadAll(os.Stdin); if err != nil { panic(err) }
		var input exchange
		if err := json.Unmarshal(data, &input); err != nil { panic(err) }
		byPassword, err := cryptox.DecryptText(input.Envelope, cryptox.Credentials{Password: ptr(input.Password)}); if err != nil { panic(err) }
		byShare, err := cryptox.DecryptText(input.Envelope, cryptox.Credentials{ShareKey: input.ShareKey}); if err != nil { panic(err) }
		if byPassword != input.Plaintext || byShare != input.Plaintext { panic("Go interoperability mismatch") }
	default:
		panic(fmt.Sprintf("unknown mode %q", os.Args[1]))
	}
}

func ptr(value string) *string { return &value }
