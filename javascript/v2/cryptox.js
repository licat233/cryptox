const VERSION = 2;
const ALGORITHM = 'A256GCM';
const DEFAULT_ITERATIONS = 600_000;
const MIN_ITERATIONS = 600_000;
const MAX_ITERATIONS = 1_000_000;
const MAX_KEY_SLOTS = 16;
const CONTENT_AAD = 'cryptox:v2:content:A256GCM';
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

export class CryptoxError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'CryptoxError';
    this.code = code;
  }
}

function fail(code, message) { throw new CryptoxError(code, message); }

function webCrypto() {
  const value = globalThis.crypto;
  if (!value?.subtle || !value?.getRandomValues) fail('ERR_CRYPTO_UNAVAILABLE', 'Web Crypto API is unavailable');
  return value;
}

function randomBytes(length) {
  const out = new Uint8Array(length);
  webCrypto().getRandomValues(out);
  return out;
}

function encodeBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function decodeBase64Url(value, expectedLength = null, field = 'value') {
  if (value === '' && expectedLength === null && field.endsWith('ciphertext')) return new Uint8Array();
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value) || value.length % 4 === 1) {
    fail('ERR_INVALID_ENVELOPE', `Invalid Base64URL field: ${field}`);
  }
  let binary;
  try {
    const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4);
    binary = atob(padded);
  } catch { fail('ERR_INVALID_ENVELOPE', `Invalid Base64URL field: ${field}`); }
  const out = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  if (encodeBase64Url(out) !== value || (expectedLength !== null && out.length !== expectedLength)) {
    fail('ERR_INVALID_ENVELOPE', `Invalid length or encoding for ${field}`);
  }
  return out;
}

function concatBytes(...parts) {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
}

function slotAAD(slot) {
  const descriptor = slot.type === 'password'
    ? `PBKDF2-SHA256:${slot.kdf.iterations}:${slot.kdf.salt}`
    : 'RAW-256';
  return encoder.encode(`cryptox:v2:keywrap:A256GCM:${slot.id}:${slot.type}:${descriptor}`);
}

async function encryptGCM(keyBytes, plaintext, aad) {
  const iv = randomBytes(12);
  const key = await webCrypto().subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
  const sealed = new Uint8Array(await webCrypto().subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, key, plaintext,
  ));
  return {
    iv: encodeBase64Url(iv),
    ciphertext: encodeBase64Url(sealed.subarray(0, sealed.length - 16)),
    tag: encodeBase64Url(sealed.subarray(sealed.length - 16)),
  };
}

async function decryptGCM(keyBytes, data, aad) {
  const iv = decodeBase64Url(data.iv, 12, 'iv');
  const ciphertext = decodeBase64Url(data.ciphertext, null, 'ciphertext');
  const tag = decodeBase64Url(data.tag, 16, 'tag');
  const key = await webCrypto().subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
  try {
    return new Uint8Array(await webCrypto().subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, key, concatBytes(ciphertext, tag),
    ));
  } catch { fail('ERR_DECRYPT_FAILED', 'Decryption failed: wrong credential or modified data'); }
}

async function derivePasswordKey(password, salt, iterations) {
  if (typeof password !== 'string' || password.length === 0) fail('ERR_INVALID_ARGUMENT', 'Password must be a non-empty string');
  const material = await webCrypto().subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await webCrypto().subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, material, 256);
  return new Uint8Array(bits);
}

function validateEnvelope(envelope) {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) fail('ERR_INVALID_ENVELOPE', 'Envelope must be an object');
  if (envelope.v !== VERSION || envelope.alg !== ALGORITHM) fail('ERR_UNSUPPORTED_VERSION', 'Unsupported Cryptox envelope version or algorithm');
  if (!envelope.content || !Array.isArray(envelope.keySlots)) fail('ERR_INVALID_ENVELOPE', 'Missing content or keySlots section');
  decodeBase64Url(envelope.content.iv, 12, 'content.iv');
  decodeBase64Url(envelope.content.ciphertext, null, 'content.ciphertext');
  decodeBase64Url(envelope.content.tag, 16, 'content.tag');
  if (envelope.keySlots.length < 1 || envelope.keySlots.length > MAX_KEY_SLOTS) fail('ERR_INVALID_ENVELOPE', `keySlots must contain 1-${MAX_KEY_SLOTS} entries`);
  const seen = new Set();
  for (const slot of envelope.keySlots) {
    if (!slot || typeof slot !== 'object' || !['password', 'share'].includes(slot.type)) fail('ERR_INVALID_ENVELOPE', 'Invalid key slot');
    decodeBase64Url(slot.id, 16, 'keySlots.id');
    if (seen.has(slot.id)) fail('ERR_INVALID_ENVELOPE', 'Duplicate key slot id');
    seen.add(slot.id);
    if (!slot.wrap || typeof slot.wrap !== 'object') fail('ERR_INVALID_ENVELOPE', 'Missing key wrap data');
    decodeBase64Url(slot.wrap.iv, 12, 'keySlots.wrap.iv');
    decodeBase64Url(slot.wrap.ciphertext, 32, 'keySlots.wrap.ciphertext');
    decodeBase64Url(slot.wrap.tag, 16, 'keySlots.wrap.tag');
    if (slot.type === 'password') {
      const kdf = slot.kdf;
      if (!kdf || kdf.name !== 'PBKDF2' || kdf.hash !== 'SHA-256' || !Number.isInteger(kdf.iterations)
        || kdf.iterations < MIN_ITERATIONS || kdf.iterations > MAX_ITERATIONS) fail('ERR_INVALID_ENVELOPE', 'Unsupported or unsafe PBKDF2 parameters');
      decodeBase64Url(kdf.salt, 16, 'keySlots.kdf.salt');
    } else if (slot.kdf !== undefined) fail('ERR_INVALID_ENVELOPE', 'Share slots must not contain KDF parameters');
  }
}

async function makeSlot(dek, type, credential, iterations = DEFAULT_ITERATIONS) {
  const slot = { id: encodeBase64Url(randomBytes(16)), type };
  let kek;
  if (type === 'password') {
    if (typeof credential !== 'string' || credential.length === 0) fail('ERR_INVALID_ARGUMENT', 'Password must be a non-empty string');
    if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) fail('ERR_INVALID_ARGUMENT', `PBKDF2 iterations must be ${MIN_ITERATIONS}-${MAX_ITERATIONS}`);
    const salt = randomBytes(16);
    slot.kdf = { name: 'PBKDF2', hash: 'SHA-256', iterations, salt: encodeBase64Url(salt) };
    kek = await derivePasswordKey(credential, salt, iterations);
  } else {
    kek = decodeBase64Url(credential, 32, 'shareKey');
  }
  slot.wrap = await encryptGCM(kek, dek, slotAAD(slot));
  return slot;
}

function parseEnvelope(input) {
  if (typeof input === 'string') {
    try { return JSON.parse(input); } catch { fail('ERR_INVALID_ENVELOPE', 'Envelope is not valid JSON'); }
  }
  return input;
}

async function unlockDEK(envelope, credentials = {}) {
  validateEnvelope(envelope);
  const candidates = [];
  if (credentials.shareKey) {
    const value = typeof credentials.shareKey === 'string'
      ? { slotId: credentials.slotId || '', key: credentials.shareKey }
      : credentials.shareKey;
    if (!value.slotId) fail('ERR_INVALID_ARGUMENT', 'Share-key credentials require the matching slotId');
    candidates.push({ type: 'share', slotId: value.slotId, key: value.key });
  }
  if (credentials.password !== undefined) candidates.push({ type: 'password', slotId: credentials.slotId || '', key: credentials.password });
  if (candidates.length === 0) fail('ERR_INVALID_ARGUMENT', 'Provide a password or shareKey credential');
  for (const candidate of candidates) {
    let passwordSlotUsed = false;
    for (const slot of envelope.keySlots) {
      if (slot.type !== candidate.type || (candidate.slotId && slot.id !== candidate.slotId)) continue;
      if (candidate.type === 'password' && !candidate.slotId && passwordSlotUsed) break;
      if (candidate.type === 'password' && !candidate.slotId) passwordSlotUsed = true;
      try {
        const kek = candidate.type === 'password'
          ? await derivePasswordKey(candidate.key, decodeBase64Url(slot.kdf.salt, 16, 'salt'), slot.kdf.iterations)
          : decodeBase64Url(candidate.key, 32, 'shareKey');
        return await decryptGCM(kek, slot.wrap, slotAAD(slot));
      } catch (error) {
        if (error instanceof CryptoxError && error.code === 'ERR_INVALID_ARGUMENT') throw error;
      }
    }
  }
  fail('ERR_DECRYPT_FAILED', 'Decryption failed: wrong credential or modified data');
}

export async function encrypt(data, options = {}) {
  const plaintext = data instanceof Uint8Array ? data : data instanceof ArrayBuffer ? new Uint8Array(data) : null;
  if (!plaintext) fail('ERR_INVALID_ARGUMENT', 'Data must be a Uint8Array or ArrayBuffer');
  const iterations = options.iterations ?? DEFAULT_ITERATIONS;
  if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) fail('ERR_INVALID_ARGUMENT', `PBKDF2 iterations must be ${MIN_ITERATIONS}-${MAX_ITERATIONS}`);
  if (options.password !== undefined && (typeof options.password !== 'string' || options.password.length === 0)) fail('ERR_INVALID_ARGUMENT', 'Password must be a non-empty string');
  const hasPassword = options.password !== undefined;
  const hasShare = options.createShareKey === true || options.shareKey !== undefined;
  if (!hasPassword && !hasShare) fail('ERR_INVALID_ARGUMENT', 'Provide a password or share key');
  if (options.createShareKey === true && options.shareKey !== undefined) fail('ERR_INVALID_ARGUMENT', 'Use createShareKey or shareKey, not both');
  const dek = randomBytes(32);
  const content = await encryptGCM(dek, plaintext, encoder.encode(CONTENT_AAD));
  const envelope = { v: VERSION, alg: ALGORITHM, content, keySlots: [] };
  const result = { envelope };
  if (hasPassword) {
    const slot = await makeSlot(dek, 'password', options.password, iterations);
    envelope.keySlots.push(slot);
    result.passwordSlotId = slot.id;
  }
  if (hasShare) {
    const key = options.shareKey ?? encodeBase64Url(randomBytes(32));
    const slot = await makeSlot(dek, 'share', key);
    envelope.keySlots.push(slot);
    result.shareKey = { slotId: slot.id, key };
  }
  return result;
}

export async function decrypt(input, credentials = {}) {
  const envelope = parseEnvelope(input);
  const dek = await unlockDEK(envelope, credentials);
  return decryptGCM(dek, envelope.content, encoder.encode(CONTENT_AAD));
}

export async function encryptText(plaintext, options = {}) {
  if (typeof plaintext !== 'string') fail('ERR_INVALID_ARGUMENT', 'Plaintext must be a string');
  return encrypt(encoder.encode(plaintext), options);
}

export async function decryptText(input, credentials = {}) {
  try { return decoder.decode(await decrypt(input, credentials)); }
  catch (error) {
    if (error instanceof CryptoxError) throw error;
    fail('ERR_DECRYPT_FAILED', 'Decrypted content is not valid UTF-8');
  }
}

export async function encryptJSON(value, options = {}) {
  let plaintext;
  try { plaintext = JSON.stringify(value); } catch { fail('ERR_INVALID_ARGUMENT', 'Value cannot be represented as JSON'); }
  if (plaintext === undefined) fail('ERR_INVALID_ARGUMENT', 'Value cannot be represented as JSON');
  return encryptText(plaintext, options);
}

export async function decryptJSON(input, credentials = {}) {
  const plaintext = await decryptText(input, credentials);
  try { return JSON.parse(plaintext); } catch { fail('ERR_DECRYPT_FAILED', 'Decrypted content is not valid JSON'); }
}

export async function addPassword(input, credentials, password, iterations = DEFAULT_ITERATIONS) {
  const envelope = structuredClone(parseEnvelope(input));
  const dek = await unlockDEK(envelope, credentials);
  if (envelope.keySlots.length >= MAX_KEY_SLOTS) fail('ERR_LIMIT_EXCEEDED', 'Maximum key slot count reached');
  const slot = await makeSlot(dek, 'password', password, iterations);
  envelope.keySlots.push(slot);
  return { envelope, slotId: slot.id };
}

export async function addShareKey(input, credentials, suppliedKey = undefined) {
  const envelope = structuredClone(parseEnvelope(input));
  const dek = await unlockDEK(envelope, credentials);
  if (envelope.keySlots.length >= MAX_KEY_SLOTS) fail('ERR_LIMIT_EXCEEDED', 'Maximum key slot count reached');
  const key = suppliedKey ?? encodeBase64Url(randomBytes(32));
  const slot = await makeSlot(dek, 'share', key);
  envelope.keySlots.push(slot);
  return { envelope, shareKey: { slotId: slot.id, key } };
}

export async function removeKeySlot(input, credentials, slotId) {
  const envelope = structuredClone(parseEnvelope(input));
  await unlockDEK(envelope, credentials);
  const keySlots = envelope.keySlots.filter((slot) => slot.id !== slotId);
  if (keySlots.length === envelope.keySlots.length) fail('ERR_INVALID_ARGUMENT', 'Key slot not found');
  if (keySlots.length === 0) fail('ERR_INVALID_ARGUMENT', 'An envelope must retain at least one key slot');
  envelope.keySlots = keySlots;
  return envelope;
}

export function generateKey() { return encodeBase64Url(randomBytes(32)); }

export function createShareFragment(shareKey) {
  if (!shareKey || typeof shareKey.slotId !== 'string') fail('ERR_INVALID_ARGUMENT', 'A share key with slotId and key is required');
  decodeBase64Url(shareKey.slotId, 16, 'shareKey.slotId');
  decodeBase64Url(shareKey.key, 32, 'shareKey.key');
  return `#cx2=${shareKey.slotId}.${shareKey.key}`;
}

export function parseShareFragment(fragment) {
  if (typeof fragment !== 'string') fail('ERR_INVALID_ARGUMENT', 'Share fragment must be a string');
  const match = fragment.replace(/^#/, '').match(/^cx2=([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/);
  if (!match) fail('ERR_INVALID_ARGUMENT', 'Invalid Cryptox share fragment');
  decodeBase64Url(match[1], 16, 'shareFragment.slotId');
  decodeBase64Url(match[2], 32, 'shareFragment.key');
  return { slotId: match[1], key: match[2] };
}

export function buildShareUrl(url, shareKey) {
  if (typeof url !== 'string' || url.length === 0) fail('ERR_INVALID_ARGUMENT', 'URL must be a non-empty string');
  return `${url.split('#', 1)[0]}${createShareFragment(shareKey)}`;
}

export async function decryptFromLocation(input, options = {}) {
  const location = options.location ?? globalThis.location;
  const history = options.history ?? globalThis.history;
  if (!location || !history?.replaceState) fail('ERR_INVALID_ARGUMENT', 'Browser location and history are required');
  const shareKey = parseShareFragment(location.hash);
  history.replaceState(history.state, '', `${location.pathname}${location.search}`);
  return decryptText(input, { shareKey });
}

export function serializeEnvelope(envelope, pretty = false) {
  validateEnvelope(envelope);
  return JSON.stringify(envelope, null, pretty ? 2 : 0);
}

export function parseEnvelopeJSON(json) { return parseEnvelope(json); }

export const constants = Object.freeze({ VERSION, ALGORITHM, DEFAULT_ITERATIONS, MIN_ITERATIONS, MAX_ITERATIONS, MAX_KEY_SLOTS });

export const Cryptox = Object.freeze({
  version: VERSION,
  constants,
  generateKey,
  encrypt,
  decrypt,
  encryptText,
  decryptText,
  encryptJSON,
  decryptJSON,
  addPassword,
  addShareKey,
  removeKeySlot,
  createShareFragment,
  parseShareFragment,
  buildShareUrl,
  decryptFromLocation,
  serializeEnvelope,
  parseEnvelopeJSON,
});

export default Cryptox;
