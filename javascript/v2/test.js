import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { Cryptox } from "./cryptox.js";

const vector = JSON.parse(await readFile(new URL("../../spec/v2/TEST-VECTORS.json", import.meta.url), "utf8"));

test("decrypts the shared password interoperability vector", async () => {
  const text = await Cryptox.decryptText(vector.envelope, { password: vector.password });
  assert.equal(text, vector.plaintextUtf8);
});

test("decrypts the shared URL-key interoperability vector", async () => {
  const slot = vector.envelope.keySlots.find((item) => item.type === "share");
  const text = await Cryptox.decryptText(vector.envelope, {
    shareKey: { slotId: slot.id, key: vector.shareKey },
  });
  assert.equal(text, vector.plaintextUtf8);
});

test("round-trips text and JSON with both credential types", async () => {
  const result = await Cryptox.encryptText("Licat 加密测试 🔐", { password: "a long test passphrase", createShareKey: true });
  assert.equal(await Cryptox.decryptText(result.envelope, { password: "a long test passphrase" }), "Licat 加密测试 🔐");
  assert.equal(await Cryptox.decryptText(result.envelope, { shareKey: result.shareKey }), "Licat 加密测试 🔐");
  const json = await Cryptox.encryptJSON({ hello: "世界", count: 2 }, { password: "json-passphrase" });
  assert.deepEqual(await Cryptox.decryptJSON(json.envelope, { password: "json-passphrase" }), { hello: "世界", count: 2 });
});

test("rejects wrong passwords and modified ciphertext", async () => {
  await assert.rejects(() => Cryptox.decryptText(vector.envelope, { password: "wrong password" }), { code: "ERR_DECRYPT_FAILED" });
  const changed = structuredClone(vector.envelope);
  changed.content.ciphertext = `${changed.content.ciphertext.slice(0, -1)}A`;
  await assert.rejects(() => Cryptox.decryptText(changed, { password: vector.password }), { code: "ERR_DECRYPT_FAILED" });
});

test("adds and removes key slots without re-encrypting content", async () => {
  const initial = await Cryptox.encryptText("key rotation", { password: "first-password" });
  const added = await Cryptox.addShareKey(initial.envelope, { password: "first-password" });
  assert.equal(await Cryptox.decryptText(added.envelope, { shareKey: added.shareKey }), "key rotation");
  const removed = await Cryptox.removeKeySlot(added.envelope, { password: "first-password" }, added.shareKey.slotId);
  await assert.rejects(() => Cryptox.decryptText(removed, { shareKey: added.shareKey }), { code: "ERR_DECRYPT_FAILED" });
  assert.equal(await Cryptox.decryptText(removed, { password: "first-password" }), "key rotation");
});

test("supports caller-generated custom keys", async () => {
  const key = Cryptox.generateKey();
  const result = await Cryptox.encryptText("custom key", { shareKey: key });
  assert.equal(await Cryptox.decryptText(result.envelope, { shareKey: result.shareKey }), "custom key");
  const updated = await Cryptox.addPassword(result.envelope, { shareKey: result.shareKey }, "new-password");
  assert.equal(await Cryptox.decryptText(updated.envelope, { password: "new-password" }), "custom key");
});

test("round-trips share fragments", () => {
  const share = { slotId: vector.envelope.keySlots[1].id, key: vector.shareKey };
  assert.deepEqual(Cryptox.parseShareFragment(Cryptox.createShareFragment(share)), share);
});

test("supports binary and empty-string payloads", async () => {
  const password = "binary-and-empty";
  const bytes = new Uint8Array([0, 1, 2, 127, 128, 255]);
  const binary = await Cryptox.encrypt(bytes, { password });
  assert.deepEqual(await Cryptox.decrypt(binary.envelope, { password }), bytes);
  const empty = await Cryptox.encryptText("", { password });
  assert.equal(empty.envelope.content.ciphertext, "");
  assert.equal(await Cryptox.decryptText(empty.envelope, { password }), "");
});

test("rejects unsafe KDF metadata and requires a share slot id", async () => {
  const changedKdf = structuredClone(vector.envelope);
  changedKdf.keySlots[0].kdf.iterations = 1000;
  await assert.rejects(() => Cryptox.decryptText(changedKdf, { password: vector.password }), { code: "ERR_INVALID_ENVELOPE" });
  await assert.rejects(() => Cryptox.decryptText(vector.envelope, { shareKey: vector.shareKey }), { code: "ERR_INVALID_ARGUMENT" });
});

test("clears a share fragment before returning decrypted content", async () => {
  const result = await Cryptox.encryptText("fragment access", { createShareKey: true });
  const location = { hash: Cryptox.createShareFragment(result.shareKey), pathname: "/private", search: "?view=1" };
  let replaced = "";
  const history = { state: null, replaceState(_state, _title, url) { replaced = url; location.hash = ""; } };
  assert.equal(await Cryptox.decryptFromLocation(result.envelope, { location, history }), "fragment access");
  assert.equal(replaced, "/private?view=1");
  assert.equal(location.hash, "");
});
