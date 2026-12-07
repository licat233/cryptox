package cryptox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"
)

const (
	Version           = 2
	Algorithm         = "A256GCM"
	DefaultIterations = 600000
	MinIterations     = 600000
	MaxIterations     = 1000000
	MaxKeySlots       = 16
	contentAAD        = "cryptox:v2:content:A256GCM"
)

type CryptoxError struct {
	Code    string
	Message string
}

func (e *CryptoxError) Error() string { return e.Message }
func fail(code, message string) error { return &CryptoxError{Code: code, Message: message} }

type CipherData struct {
	IV         string `json:"iv"`
	Ciphertext string `json:"ciphertext"`
	Tag        string `json:"tag"`
}

type KDFParams struct {
	Name       string `json:"name"`
	Hash       string `json:"hash"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
}

type KeySlot struct {
	ID   string     `json:"id"`
	Type string     `json:"type"`
	KDF  *KDFParams `json:"kdf,omitempty"`
	Wrap CipherData `json:"wrap"`
}

type Envelope struct {
	V        int        `json:"v"`
	Alg      string     `json:"alg"`
	Content  CipherData `json:"content"`
	KeySlots []KeySlot  `json:"keySlots"`
}

type ShareKey struct {
	SlotID string `json:"slotId"`
	Key    string `json:"key"`
}

type Options struct {
	Password       *string
	ShareKey       *string
	CreateShareKey bool
	Iterations     int
}

type Credentials struct {
	Password *string
	ShareKey *ShareKey
	SlotID   string
}

type EncryptResult struct {
	Envelope       Envelope  `json:"envelope"`
	PasswordSlotID string    `json:"passwordSlotId,omitempty"`
	ShareKey       *ShareKey `json:"shareKey,omitempty"`
}

func randomBytes(length int) ([]byte, error) {
	out := make([]byte, length)
	if _, err := rand.Read(out); err != nil {
		return nil, fail("ERR_CRYPTO_UNAVAILABLE", "Secure random number generation is unavailable")
	}
	return out, nil
}

func encodeBase64URL(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func decodeBase64URL(value string, expectedLength int, field string) ([]byte, error) {
	if value == "" && expectedLength < 0 && strings.HasSuffix(field, "ciphertext") {
		return []byte{}, nil
	}
	if strings.ContainsAny(value, "+/=") {
		return nil, fail("ERR_INVALID_ENVELOPE", "Invalid Base64URL field: "+field)
	}
	data, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || encodeBase64URL(data) != value || (expectedLength >= 0 && len(data) != expectedLength) {
		return nil, fail("ERR_INVALID_ENVELOPE", "Invalid length or encoding for "+field)
	}
	return data, nil
}

func slotAAD(slot KeySlot) []byte {
	descriptor := "RAW-256"
	if slot.Type == "password" && slot.KDF != nil {
		descriptor = fmt.Sprintf("PBKDF2-SHA256:%d:%s", slot.KDF.Iterations, slot.KDF.Salt)
	}
	return []byte(fmt.Sprintf("cryptox:v2:keywrap:A256GCM:%s:%s:%s", slot.ID, slot.Type, descriptor))
}

func encryptGCM(key, plaintext, aad []byte) (CipherData, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return CipherData{}, fail("ERR_CRYPTO_UNAVAILABLE", "AES-256 key is invalid")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return CipherData{}, fail("ERR_CRYPTO_UNAVAILABLE", "AES-GCM is unavailable")
	}
	iv, err := randomBytes(gcm.NonceSize())
	if err != nil {
		return CipherData{}, err
	}
	sealed := gcm.Seal(nil, iv, plaintext, aad)
	tagStart := len(sealed) - gcm.Overhead()
	return CipherData{IV: encodeBase64URL(iv), Ciphertext: encodeBase64URL(sealed[:tagStart]), Tag: encodeBase64URL(sealed[tagStart:])}, nil
}

func decryptGCM(key []byte, data CipherData, aad []byte) ([]byte, error) {
	iv, err := decodeBase64URL(data.IV, 12, "iv")
	if err != nil {
		return nil, err
	}
	ciphertext, err := decodeBase64URL(data.Ciphertext, -1, "ciphertext")
	if err != nil {
		return nil, err
	}
	tag, err := decodeBase64URL(data.Tag, 16, "tag")
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fail("ERR_DECRYPT_FAILED", "Decryption failed: wrong credential or modified data")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fail("ERR_CRYPTO_UNAVAILABLE", "AES-GCM is unavailable")
	}
	sealed := append(append([]byte{}, ciphertext...), tag...)
	plaintext, err := gcm.Open(nil, iv, sealed, aad)
	if err != nil {
		return nil, fail("ERR_DECRYPT_FAILED", "Decryption failed: wrong credential or modified data")
	}
	return plaintext, nil
}

// pbkdf2SHA256 implements PBKDF2-HMAC-SHA-256 with a 32-byte output.
func pbkdf2SHA256(password, salt []byte, iterations int) []byte {
	mac := hmac.New(sha256.New, password)
	blockInput := make([]byte, len(salt)+4)
	copy(blockInput, salt)
	binary.BigEndian.PutUint32(blockInput[len(salt):], 1)
	mac.Write(blockInput)
	u := mac.Sum(nil)
	result := append([]byte{}, u...)
	for i := 1; i < iterations; i++ {
		mac.Reset()
		mac.Write(u)
		u = mac.Sum(nil)
		for j := range result {
			result[j] ^= u[j]
		}
	}
	return result
}

func derivePasswordKey(password string, salt []byte, iterations int) ([]byte, error) {
	if password == "" {
		return nil, fail("ERR_INVALID_ARGUMENT", "Password must be a non-empty string")
	}
	if iterations < MinIterations || iterations > MaxIterations {
		return nil, fail("ERR_INVALID_ENVELOPE", "Unsupported or unsafe PBKDF2 parameters")
	}
	return pbkdf2SHA256([]byte(password), salt, iterations), nil
}

func validateEnvelope(envelope Envelope) error {
	if envelope.V != Version || envelope.Alg != Algorithm {
		return fail("ERR_UNSUPPORTED_VERSION", "Unsupported Cryptox envelope version or algorithm")
	}
	if _, err := decodeBase64URL(envelope.Content.IV, 12, "content.iv"); err != nil {
		return err
	}
	if _, err := decodeBase64URL(envelope.Content.Ciphertext, -1, "content.ciphertext"); err != nil {
		return err
	}
	if _, err := decodeBase64URL(envelope.Content.Tag, 16, "content.tag"); err != nil {
		return err
	}
	if len(envelope.KeySlots) < 1 || len(envelope.KeySlots) > MaxKeySlots {
		return fail("ERR_INVALID_ENVELOPE", "keySlots must contain between 1 and 16 entries")
	}
	seen := map[string]bool{}
	for _, slot := range envelope.KeySlots {
		if slot.Type != "password" && slot.Type != "share" {
			return fail("ERR_INVALID_ENVELOPE", "Invalid key slot type")
		}
		if _, err := decodeBase64URL(slot.ID, 16, "keySlots.id"); err != nil {
			return err
		}
		if seen[slot.ID] {
			return fail("ERR_INVALID_ENVELOPE", "Duplicate key slot id")
		}
		seen[slot.ID] = true
		if _, err := decodeBase64URL(slot.Wrap.IV, 12, "keySlots.wrap.iv"); err != nil {
			return err
		}
		if _, err := decodeBase64URL(slot.Wrap.Ciphertext, 32, "keySlots.wrap.ciphertext"); err != nil {
			return err
		}
		if _, err := decodeBase64URL(slot.Wrap.Tag, 16, "keySlots.wrap.tag"); err != nil {
			return err
		}
		if slot.Type == "password" {
			if slot.KDF == nil || slot.KDF.Name != "PBKDF2" || slot.KDF.Hash != "SHA-256" || slot.KDF.Iterations < MinIterations || slot.KDF.Iterations > MaxIterations {
				return fail("ERR_INVALID_ENVELOPE", "Unsupported or unsafe PBKDF2 parameters")
			}
			if _, err := decodeBase64URL(slot.KDF.Salt, 16, "keySlots.kdf.salt"); err != nil {
				return err
			}
		} else if slot.KDF != nil {
			return fail("ERR_INVALID_ENVELOPE", "Raw key slots must not contain KDF parameters")
		}
	}
	return nil
}

func makeSlot(dek []byte, slotType, credential string, iterations int) (KeySlot, error) {
	idBytes, err := randomBytes(16)
	if err != nil {
		return KeySlot{}, err
	}
	slot := KeySlot{ID: encodeBase64URL(idBytes), Type: slotType}
	var kek []byte
	if slotType == "password" {
		if credential == "" {
			return KeySlot{}, fail("ERR_INVALID_ARGUMENT", "Password must be a non-empty string")
		}
		if iterations < MinIterations || iterations > MaxIterations {
			return KeySlot{}, fail("ERR_INVALID_ARGUMENT", "PBKDF2 iterations must be between 600000 and 1000000")
		}
		salt, err := randomBytes(16)
		if err != nil {
			return KeySlot{}, err
		}
		slot.KDF = &KDFParams{Name: "PBKDF2", Hash: "SHA-256", Iterations: iterations, Salt: encodeBase64URL(salt)}
		kek = pbkdf2SHA256([]byte(credential), salt, iterations)
	} else {
		kek, err = decodeBase64URL(credential, 32, slotType+"Key")
		if err != nil {
			return KeySlot{}, err
		}
	}
	slot.Wrap, err = encryptGCM(kek, dek, slotAAD(slot))
	return slot, err
}

func unlockDEK(envelope Envelope, credentials Credentials) ([]byte, error) {
	if err := validateEnvelope(envelope); err != nil {
		return nil, err
	}
	type candidate struct{ typ, slotID, key string }
	var candidates []candidate
	if credentials.ShareKey != nil {
		if credentials.ShareKey.SlotID == "" {
			return nil, fail("ERR_INVALID_ARGUMENT", "Share-key credentials require the matching slotId")
		}
		candidates = append(candidates, candidate{"share", credentials.ShareKey.SlotID, credentials.ShareKey.Key})
	}
	if credentials.Password != nil {
		candidates = append(candidates, candidate{"password", credentials.SlotID, *credentials.Password})
	}
	if len(candidates) == 0 {
		return nil, fail("ERR_INVALID_ARGUMENT", "Provide a password or shareKey credential")
	}
	for _, c := range candidates {
		passwordSlotUsed := false
		for _, slot := range envelope.KeySlots {
			if slot.Type != c.typ || (c.slotID != "" && slot.ID != c.slotID) {
				continue
			}
			if c.typ == "password" && c.slotID == "" && passwordSlotUsed {
				break
			}
			if c.typ == "password" && c.slotID == "" {
				passwordSlotUsed = true
			}
			var kek []byte
			var err error
			if c.typ == "password" {
				salt, decodeErr := decodeBase64URL(slot.KDF.Salt, 16, "salt")
				if decodeErr != nil {
					continue
				}
				kek, err = derivePasswordKey(c.key, salt, slot.KDF.Iterations)
			} else {
				kek, err = decodeBase64URL(c.key, 32, c.typ+"Key")
			}
			if err != nil {
				continue
			}
			dek, err := decryptGCM(kek, slot.Wrap, slotAAD(slot))
			if err == nil {
				return dek, nil
			}
		}
	}
	return nil, fail("ERR_DECRYPT_FAILED", "Decryption failed: wrong credential or modified data")
}

func Encrypt(data []byte, options Options) (EncryptResult, error) {
	return encryptBytes(data, options)
}

func EncryptText(plaintext string, options Options) (EncryptResult, error) {
	if !utf8.ValidString(plaintext) {
		return EncryptResult{}, fail("ERR_INVALID_ARGUMENT", "Plaintext must be valid UTF-8")
	}
	return encryptBytes([]byte(plaintext), options)
}

func encryptBytes(plaintext []byte, options Options) (EncryptResult, error) {
	iterations := options.Iterations
	if iterations == 0 {
		iterations = DefaultIterations
	}
	if iterations < MinIterations || iterations > MaxIterations {
		return EncryptResult{}, fail("ERR_INVALID_ARGUMENT", "PBKDF2 iterations must be between 600000 and 1000000")
	}
	if options.Password != nil && *options.Password == "" {
		return EncryptResult{}, fail("ERR_INVALID_ARGUMENT", "Password must be a non-empty string")
	}
	hasPassword := options.Password != nil
	hasShare := options.CreateShareKey || options.ShareKey != nil
	if !hasPassword && !hasShare {
		return EncryptResult{}, fail("ERR_INVALID_ARGUMENT", "Provide a password or share key")
	}
	if options.CreateShareKey && options.ShareKey != nil {
		return EncryptResult{}, fail("ERR_INVALID_ARGUMENT", "Use CreateShareKey or ShareKey, not both")
	}
	dek, err := randomBytes(32)
	if err != nil {
		return EncryptResult{}, err
	}
	content, err := encryptGCM(dek, plaintext, []byte(contentAAD))
	if err != nil {
		return EncryptResult{}, err
	}
	result := EncryptResult{Envelope: Envelope{V: Version, Alg: Algorithm, Content: content, KeySlots: []KeySlot{}}}
	if hasPassword {
		slot, err := makeSlot(dek, "password", *options.Password, iterations)
		if err != nil {
			return EncryptResult{}, err
		}
		result.Envelope.KeySlots = append(result.Envelope.KeySlots, slot)
		result.PasswordSlotID = slot.ID
	}
	if hasShare {
		key := ""
		if options.ShareKey != nil {
			key = *options.ShareKey
		} else {
			raw, err := randomBytes(32)
			if err != nil {
				return EncryptResult{}, err
			}
			key = encodeBase64URL(raw)
		}
		slot, err := makeSlot(dek, "share", key, iterations)
		if err != nil {
			return EncryptResult{}, err
		}
		result.Envelope.KeySlots = append(result.Envelope.KeySlots, slot)
		result.ShareKey = &ShareKey{SlotID: slot.ID, Key: key}
	}
	return result, nil
}

func Decrypt(envelope Envelope, credentials Credentials) ([]byte, error) {
	dek, err := unlockDEK(envelope, credentials)
	if err != nil {
		return nil, err
	}
	return decryptGCM(dek, envelope.Content, []byte(contentAAD))
}

func DecryptText(envelope Envelope, credentials Credentials) (string, error) {
	plaintext, err := Decrypt(envelope, credentials)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(plaintext) {
		return "", fail("ERR_DECRYPT_FAILED", "Decrypted content is not valid UTF-8")
	}
	return string(plaintext), nil
}

func EncryptJSON(value any, options Options) (EncryptResult, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return EncryptResult{}, fail("ERR_INVALID_ARGUMENT", "Value cannot be represented as JSON")
	}
	return EncryptText(string(data), options)
}

func DecryptJSON(envelope Envelope, credentials Credentials) (any, error) {
	plaintext, err := DecryptText(envelope, credentials)
	if err != nil {
		return nil, err
	}
	var value any
	if err := json.Unmarshal([]byte(plaintext), &value); err != nil {
		return nil, fail("ERR_DECRYPT_FAILED", "Decrypted content is not valid JSON")
	}
	return value, nil
}

func AddPassword(envelope Envelope, credentials Credentials, password string, iterationValues ...int) (Envelope, string, error) {
	iterations := DefaultIterations
	if len(iterationValues) > 0 {
		iterations = iterationValues[0]
	}
	if len(iterationValues) > 1 {
		return Envelope{}, "", fail("ERR_INVALID_ARGUMENT", "Provide at most one iteration value")
	}
	dek, err := unlockDEK(envelope, credentials)
	if err != nil {
		return Envelope{}, "", err
	}
	if len(envelope.KeySlots) >= MaxKeySlots {
		return Envelope{}, "", fail("ERR_LIMIT_EXCEEDED", "Maximum key slot count reached")
	}
	if iterations == 0 {
		iterations = DefaultIterations
	}
	slot, err := makeSlot(dek, "password", password, iterations)
	if err != nil {
		return Envelope{}, "", err
	}
	envelope.KeySlots = append(append([]KeySlot{}, envelope.KeySlots...), slot)
	return envelope, slot.ID, nil
}

func AddShareKey(envelope Envelope, credentials Credentials, suppliedKeys ...string) (Envelope, ShareKey, error) {
	if len(suppliedKeys) > 1 {
		return Envelope{}, ShareKey{}, fail("ERR_INVALID_ARGUMENT", "Provide at most one share key")
	}
	dek, err := unlockDEK(envelope, credentials)
	if err != nil {
		return Envelope{}, ShareKey{}, err
	}
	if len(envelope.KeySlots) >= MaxKeySlots {
		return Envelope{}, ShareKey{}, fail("ERR_LIMIT_EXCEEDED", "Maximum key slot count reached")
	}
	key := ""
	if len(suppliedKeys) == 1 {
		key = suppliedKeys[0]
	} else {
		raw, err := randomBytes(32)
		if err != nil {
			return Envelope{}, ShareKey{}, err
		}
		key = encodeBase64URL(raw)
	}
	slot, err := makeSlot(dek, "share", key, DefaultIterations)
	if err != nil {
		return Envelope{}, ShareKey{}, err
	}
	envelope.KeySlots = append(append([]KeySlot{}, envelope.KeySlots...), slot)
	return envelope, ShareKey{SlotID: slot.ID, Key: key}, nil
}

func RemoveKeySlot(envelope Envelope, credentials Credentials, slotID string) (Envelope, error) {
	if _, err := unlockDEK(envelope, credentials); err != nil {
		return Envelope{}, err
	}
	filtered := make([]KeySlot, 0, len(envelope.KeySlots))
	found := false
	for _, slot := range envelope.KeySlots {
		if slot.ID == slotID {
			found = true
		} else {
			filtered = append(filtered, slot)
		}
	}
	if !found {
		return Envelope{}, fail("ERR_INVALID_ARGUMENT", "Key slot not found")
	}
	if len(filtered) == 0 {
		return Envelope{}, fail("ERR_INVALID_ARGUMENT", "An envelope must retain at least one key slot")
	}
	envelope.KeySlots = filtered
	return envelope, nil
}

func GenerateKey() (string, error) {
	key, err := randomBytes(32)
	if err != nil {
		return "", err
	}
	return encodeBase64URL(key), nil
}

func CreateShareFragment(key ShareKey) (string, error) {
	if _, err := decodeBase64URL(key.SlotID, 16, "shareKey.slotId"); err != nil {
		return "", err
	}
	if _, err := decodeBase64URL(key.Key, 32, "shareKey.key"); err != nil {
		return "", err
	}
	return "#cx2=" + key.SlotID + "." + key.Key, nil
}

func ParseShareFragment(fragment string) (ShareKey, error) {
	fragment = strings.TrimPrefix(fragment, "#")
	if !strings.HasPrefix(fragment, "cx2=") {
		return ShareKey{}, fail("ERR_INVALID_ARGUMENT", "Invalid Cryptox share fragment")
	}
	parts := strings.Split(strings.TrimPrefix(fragment, "cx2="), ".")
	if len(parts) != 2 {
		return ShareKey{}, fail("ERR_INVALID_ARGUMENT", "Invalid Cryptox share fragment")
	}
	key := ShareKey{SlotID: parts[0], Key: parts[1]}
	if _, err := decodeBase64URL(key.SlotID, 16, "shareFragment.slotId"); err != nil {
		return ShareKey{}, err
	}
	if _, err := decodeBase64URL(key.Key, 32, "shareFragment.key"); err != nil {
		return ShareKey{}, err
	}
	return key, nil
}

func BuildShareURL(rawURL string, key ShareKey) (string, error) {
	fragment, err := CreateShareFragment(key)
	if err != nil {
		return "", err
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", fail("ERR_INVALID_ARGUMENT", "Invalid URL")
	}
	parsed.Fragment = strings.TrimPrefix(fragment, "#")
	return parsed.String(), nil
}

func SerializeEnvelope(envelope Envelope, pretty bool) ([]byte, error) {
	if err := validateEnvelope(envelope); err != nil {
		return nil, err
	}
	if pretty {
		return json.MarshalIndent(envelope, "", "  ")
	}
	return json.Marshal(envelope)
}

func ParseEnvelopeJSON(data []byte) (Envelope, error) {
	var envelope Envelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		return Envelope{}, fail("ERR_INVALID_ENVELOPE", "Envelope is not valid JSON")
	}
	if err := validateEnvelope(envelope); err != nil {
		return Envelope{}, err
	}
	return envelope, nil
}
