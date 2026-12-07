import { Cryptox, type Envelope, type ShareKey } from "./cryptox.js";

async function example(envelope: Envelope, shareKey: ShareKey): Promise<string> {
  return Cryptox.decryptText(envelope, { shareKey });
}

void example;
