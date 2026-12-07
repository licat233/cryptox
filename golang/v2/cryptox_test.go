package cryptox

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

type testVector struct {
	Plaintext string   `json:"plaintextUtf8"`
	Password  string   `json:"password"`
	ShareKey  string   `json:"shareKey"`
	Envelope  Envelope `json:"envelope"`
}

func loadVector(t *testing.T) testVector {
	t.Helper()
	data, err := os.ReadFile("../../spec/v2/TEST-VECTORS.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector testVector
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	return vector
}

func TestInteroperabilityVectorPasswordAndShare(t *testing.T) {
	vector := loadVector(t)
	password := vector.Password
	got, err := DecryptText(vector.Envelope, Credentials{Password: &password})
	if err != nil {
		t.Fatal(err)
	}
	if got != vector.Plaintext {
		t.Fatalf("password decrypt mismatch: %q", got)
	}
	shareSlot := vector.Envelope.KeySlots[1]
	got, err = DecryptText(vector.Envelope, Credentials{ShareKey: &ShareKey{SlotID: shareSlot.ID, Key: vector.ShareKey}})
	if err != nil {
		t.Fatal(err)
	}
	if got != vector.Plaintext {
		t.Fatalf("share decrypt mismatch: %q", got)
	}
}

func TestRoundTripAndTamperDetection(t *testing.T) {
	password := "a long test passphrase"
	result, err := EncryptText("Licat Go 测试 🔐", Options{Password: &password, CreateShareKey: true})
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptText(result.Envelope, Credentials{Password: &password})
	if err != nil || got != "Licat Go 测试 🔐" {
		t.Fatalf("password round trip failed: %q %v", got, err)
	}
	got, err = DecryptText(result.Envelope, Credentials{ShareKey: result.ShareKey})
	if err != nil || got != "Licat Go 测试 🔐" {
		t.Fatalf("share round trip failed: %q %v", got, err)
	}
	wrong := "wrong password"
	if _, err := Decrypt(result.Envelope, Credentials{Password: &wrong}); err == nil {
		t.Fatal("wrong password must fail")
	}
	changed := result.Envelope
	changed.Content.Tag = "AAAAAAAAAAAAAAAAAAAAAA"
	if _, err := Decrypt(changed, Credentials{Password: &password}); err == nil {
		t.Fatal("modified tag must fail")
	}
}

func TestJSONAndKeySlotOperations(t *testing.T) {
	password := "json-passphrase"
	result, err := EncryptJSON(map[string]any{"hello": "世界", "count": 2}, Options{Password: &password})
	if err != nil {
		t.Fatal(err)
	}
	value, err := DecryptJSON(result.Envelope, Credentials{Password: &password})
	if err != nil {
		t.Fatal(err)
	}
	object := value.(map[string]any)
	if object["hello"] != "世界" || object["count"] != float64(2) {
		t.Fatalf("unexpected JSON: %#v", object)
	}
	updated, passwordSlotID, err := AddPassword(result.Envelope, Credentials{Password: &password}, "added-password")
	if err != nil {
		t.Fatal(err)
	}
	addedPassword := "added-password"
	if _, err := Decrypt(updated, Credentials{Password: &addedPassword, SlotID: passwordSlotID}); err != nil {
		t.Fatal(err)
	}
	updated, share, err := AddShareKey(updated, Credentials{Password: &password})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(updated, Credentials{ShareKey: &share}); err != nil {
		t.Fatal(err)
	}
	removed, err := RemoveKeySlot(updated, Credentials{Password: &password}, share.SlotID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(removed, Credentials{ShareKey: &share}); err == nil {
		t.Fatal("removed slot must not decrypt")
	}
}

func TestCustomKey(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	result, err := EncryptText("custom key", Options{ShareKey: &key})
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptText(result.Envelope, Credentials{ShareKey: result.ShareKey})
	if err != nil || got != "custom key" {
		t.Fatalf("custom key round trip failed: %q %v", got, err)
	}
}

func TestShareFragment(t *testing.T) {
	vector := loadVector(t)
	share := ShareKey{SlotID: vector.Envelope.KeySlots[1].ID, Key: vector.ShareKey}
	fragment, err := CreateShareFragment(share)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseShareFragment(fragment)
	if err != nil {
		t.Fatal(err)
	}
	if parsed != share {
		t.Fatalf("fragment mismatch: %#v", parsed)
	}
}

func TestBinaryPayloadAndStrictShareSlotID(t *testing.T) {
	password := "binary-passphrase"
	input := []byte{0, 1, 2, 127, 128, 255}
	result, err := Encrypt(input, Options{Password: &password})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decrypt(result.Envelope, Credentials{Password: &password})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, input) {
		t.Fatalf("binary round trip mismatch: %v", got)
	}
	vector := loadVector(t)
	if _, err := Decrypt(vector.Envelope, Credentials{ShareKey: &ShareKey{Key: vector.ShareKey}}); err == nil {
		t.Fatal("share key without slot ID must fail")
	}
}
