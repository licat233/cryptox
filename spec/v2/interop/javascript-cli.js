import { readFileSync } from 'node:fs';
import { Cryptox } from '../../../javascript/v2/cryptox.js';

const mode = process.argv[2];
const password = 'cryptox-v2-cross-language-test-passphrase';
const plaintext = 'Cryptox v2 interoperability — 你好 🔐';

if (mode === 'emit') {
  const result = await Cryptox.encryptText(plaintext, { password, createShareKey: true });
  process.stdout.write(JSON.stringify({ envelope: result.envelope, plaintext, password, shareKey: result.shareKey }));
} else if (mode === 'decrypt') {
  const input = JSON.parse(readFileSync(0, 'utf8'));
  const byPassword = await Cryptox.decryptText(input.envelope, { password: input.password });
  const byShare = await Cryptox.decryptText(input.envelope, { shareKey: input.shareKey });
  if (byPassword !== input.plaintext || byShare !== input.plaintext) throw new Error('JavaScript interoperability mismatch');
} else {
  throw new Error('Expected emit or decrypt');
}
