import { Cryptox as Core, CryptoxError } from "../../javascript/v2/cryptox.js";
import type {
  Credentials,
  EncryptOptions,
  EncryptResult,
  Envelope,
  KeySlot,
  PasswordKeySlot,
  ShareKey,
  ShareKeySlot,
} from "../../javascript/v2/cryptox.js";

export { CryptoxError };
export type { Credentials, EncryptOptions, EncryptResult, Envelope, KeySlot, PasswordKeySlot, ShareKey, ShareKeySlot };

/** Typed TypeScript entry point backed by the same Web Crypto implementation as JavaScript. */
export const Cryptox = Core;
export default Cryptox;
