export interface CipherData {
  iv: string;
  ciphertext: string;
  tag: string;
}

export interface PasswordKDF {
  name: "PBKDF2";
  hash: "SHA-256";
  iterations: number;
  salt: string;
}

export interface PasswordKeySlot {
  id: string;
  type: "password";
  kdf: PasswordKDF;
  wrap: CipherData;
}

export interface ShareKeySlot {
  id: string;
  type: "share";
  wrap: CipherData;
}

export type KeySlot = PasswordKeySlot | ShareKeySlot;

export interface Envelope {
  v: 2;
  alg: "A256GCM";
  content: CipherData;
  keySlots: KeySlot[];
}

export interface ShareKey {
  slotId: string;
  key: string;
}

export interface EncryptOptions {
  password?: string;
  /** Caller-supplied cryptographically random 32-byte Base64URL key. */
  shareKey?: string;
  /** Generate a new random share key and return it separately. */
  createShareKey?: boolean;
  /** Advanced: PBKDF2 iteration count, bounded to 600,000–1,000,000. */
  iterations?: number;
}

export interface Credentials {
  password?: string;
  shareKey?: ShareKey | string;
  /** Required when shareKey is supplied as a string. */
  slotId?: string;
}

export interface EncryptResult {
  envelope: Envelope;
  passwordSlotId?: string;
  shareKey?: ShareKey;
}

export class CryptoxError extends Error {
  code: string;
  constructor(code: string, message: string);
}

export const constants: Readonly<{
  VERSION: 2;
  ALGORITHM: "A256GCM";
  DEFAULT_ITERATIONS: 600000;
  MIN_ITERATIONS: 600000;
  MAX_ITERATIONS: 1000000;
  MAX_KEY_SLOTS: 16;
}>;

export function encrypt(data: Uint8Array | ArrayBuffer, options?: EncryptOptions): Promise<EncryptResult>;
export function decrypt(envelope: Envelope | string, credentials?: Credentials): Promise<Uint8Array>;
export function encryptText(text: string, options?: EncryptOptions): Promise<EncryptResult>;
export function decryptText(envelope: Envelope | string, credentials?: Credentials): Promise<string>;
export function encryptJSON(value: unknown, options?: EncryptOptions): Promise<EncryptResult>;
export function decryptJSON<T = unknown>(envelope: Envelope | string, credentials?: Credentials): Promise<T>;
export function addPassword(envelope: Envelope | string, credentials: Credentials, password: string, iterations?: number): Promise<{ envelope: Envelope; slotId: string }>;
export function addShareKey(envelope: Envelope | string, credentials: Credentials, key?: string): Promise<{ envelope: Envelope; shareKey: ShareKey }>;
export function removeKeySlot(envelope: Envelope | string, credentials: Credentials, slotId: string): Promise<Envelope>;
export function generateKey(): string;
export function createShareFragment(shareKey: ShareKey): string;
export function parseShareFragment(fragment: string): ShareKey;
export function buildShareUrl(url: string, shareKey: ShareKey): string;
export function decryptFromLocation(envelope: Envelope | string, options?: { location?: Location; history?: History }): Promise<string>;
export function serializeEnvelope(envelope: Envelope, pretty?: boolean): string;
export function parseEnvelopeJSON(json: string): Envelope;

export const Cryptox: {
  readonly version: 2;
  readonly constants: typeof constants;
  generateKey: typeof generateKey;
  encrypt: typeof encrypt;
  decrypt: typeof decrypt;
  encryptText: typeof encryptText;
  decryptText: typeof decryptText;
  encryptJSON: typeof encryptJSON;
  decryptJSON: typeof decryptJSON;
  addPassword: typeof addPassword;
  addShareKey: typeof addShareKey;
  removeKeySlot: typeof removeKeySlot;
  createShareFragment: typeof createShareFragment;
  parseShareFragment: typeof parseShareFragment;
  buildShareUrl: typeof buildShareUrl;
  decryptFromLocation: typeof decryptFromLocation;
  serializeEnvelope: typeof serializeEnvelope;
  parseEnvelopeJSON: typeof parseEnvelopeJSON;
};

export default Cryptox;
