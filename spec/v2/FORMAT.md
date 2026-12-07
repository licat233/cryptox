# Cryptox v2 Envelope Format

This document is normative. Implementations must use the same field names, byte encodings, validation rules, and authenticated additional data (AAD).

## 1. JSON envelope

```json
{
  "v": 2,
  "alg": "A256GCM",
  "content": {
    "iv": "BASE64URL_12_BYTE_NONCE",
    "ciphertext": "BASE64URL_CIPHERTEXT",
    "tag": "BASE64URL_16_BYTE_TAG"
  },
  "keySlots": [
    {
      "id": "BASE64URL_16_BYTE_ID",
      "type": "password",
      "kdf": {
        "name": "PBKDF2",
        "hash": "SHA-256",
        "iterations": 600000,
        "salt": "BASE64URL_16_BYTE_SALT"
      },
      "wrap": {
        "iv": "BASE64URL_12_BYTE_NONCE",
        "ciphertext": "BASE64URL_32_BYTE_WRAPPED_DEK",
        "tag": "BASE64URL_16_BYTE_TAG"
      }
    },
    {
      "id": "BASE64URL_16_BYTE_ID",
      "type": "share",
      "wrap": {
        "iv": "BASE64URL_12_BYTE_NONCE",
        "ciphertext": "BASE64URL_32_BYTE_WRAPPED_DEK",
        "tag": "BASE64URL_16_BYTE_TAG"
      }
    }
  ]
}
```

The example is structural. Real IVs, salts, IDs, keys, ciphertext, and tags must be generated as specified by `ALGORITHM.md`.

## 2. Fields

- `v`: integer `2`.
- `alg`: exact string `A256GCM`.
- `content`: AES-256-GCM encrypted application data.
- `keySlots`: between 1 and 16 key slots. Slot IDs must be unique.
- `content.iv` and every `wrap.iv`: exactly 12 decoded bytes.
- `content.tag` and every `wrap.tag`: exactly 16 decoded bytes.
- Each `wrap.ciphertext`: exactly 32 decoded bytes, because it contains the wrapped 256-bit DEK.
- `content.ciphertext`: any length, including zero bytes.
- `id`: unpadded Base64URL encoding of exactly 16 random bytes (22 characters).
- `salt`: unpadded Base64URL encoding of exactly 16 random bytes (22 characters).

## 3. Base64URL

All binary fields use RFC 4648 Base64URL alphabet (`A-Z`, `a-z`, `0-9`, `-`, `_`) with no `=` padding. Decoders must reject invalid characters, impossible lengths, and fields whose decoded length does not match the requirements above.

## 4. Password key slot

A password slot has `type: "password"` and a `kdf` object:

- `name`: `PBKDF2`.
- `hash`: `SHA-256`.
- `iterations`: integer from 600,000 through 1,000,000 inclusive; new slots use 600,000.
- `salt`: 16 random bytes encoded as Base64URL.

The password is encoded as UTF-8 exactly as entered. Implementations must not trim it, change case, or silently normalize Unicode. PBKDF2 produces a 32-byte KEK.

## 5. Share key slot

A share slot has `type: "share"` and no `kdf` field. Its KEK is an independent random 32-byte value. That key is returned to the caller and must never be written into the envelope.

## 6. Key-slot limits and validation

Readers must reject unsupported versions, algorithms, slot types, KDF names/hashes, out-of-range iteration counts, duplicate or malformed IDs, missing fields, invalid encodings, and incorrect field lengths before attempting expensive key derivation. Readers must not silently downgrade to v1 or another algorithm.

A maximum of 16 key slots is allowed to bound validation and password-derivation work. Applications may impose a lower limit.

## 7. Authenticated additional data

The content AAD is the exact UTF-8 byte sequence:

```text
cryptox:v2:content:A256GCM
```

For a password slot, key-wrap AAD is the exact UTF-8 byte sequence:

```text
cryptox:v2:keywrap:A256GCM:<slot-id>:password:PBKDF2-SHA256:<iterations>:<salt>
```

For a share slot, key-wrap AAD is the exact UTF-8 byte sequence:

```text
cryptox:v2:keywrap:A256GCM:<slot-id>:share:RAW-256
```

`slot-id` and `salt` are their unpadded Base64URL strings; `iterations` is its base-10 integer representation with no leading zeros. These restricted values make the AAD representation unambiguous. JSON whitespace and property ordering do not participate in AAD.

## 8. Error behavior

An implementation must not return unauthenticated plaintext. Wrong credentials, modified ciphertext, modified tags, or modified authenticated key-slot metadata must fail decryption. Applications may present a single generic message for wrong credentials and corrupted data.
