#!/usr/bin/env node
// Independent TypeScript HQC implementation. Only synthetic test data touches disk.
import { createHqc1Encapsulator, deriveHqc1KeyPair } from "@webpqc/hqc";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { randomBytes, createCipheriv, createDecipheriv, timingSafeEqual } from "node:crypto";
import { join } from "node:path";
import assert from "node:assert/strict";

const [mode, dir] = process.argv.slice(2);
const read = name => readFileSync(join(dir, name));
const write = (name, bytes) => writeFileSync(join(dir, name), bytes, { mode: 0o600 });
if (mode === "customer-public" && process.argv[4] === "hqc-1-v5.1") {
  const [publicKey] = await deriveHqc1KeyPair(read("raw-seed"));
  write("public", publicKey);
} else if (mode === "hqc-1-v5.1") {
  const sender = await createHqc1Encapsulator(read("public"));
  const [ct, ss] = await sender.encap();
  const nonce = randomBytes(12);
  const message = randomBytes(128);
  const cipher = createCipheriv("aes-256-gcm", ss, nonce);
  const sealed = Buffer.concat([nonce, cipher.update(message), cipher.final(), cipher.getAuthTag()]);
  write("sealed", sealed);
  // Managed import keeps a single verification record with its expected test message.
  write("record", Buffer.concat([message, sealed]));
  write("message", message);
  write("sender-secret", ss);
  write("ciphertext", ct);
} else if (mode === "open") {
  const key = read("recipient-secret");
  assert(timingSafeEqual(key, read("sender-secret")));
  const fixture = existsSync(join(dir, "sealed"))
    ? Buffer.concat([read("message"), read("sealed")])
    : read("record");
  assert.equal(fixture.length, 128 + 12 + 128 + 16);
  const sealed = fixture.subarray(128);
  const cipher = createDecipheriv("aes-256-gcm", key, sealed.subarray(0, 12));
  cipher.setAuthTag(sealed.subarray(-16));
  assert.deepEqual(Buffer.concat([cipher.update(sealed.subarray(12,-16)), cipher.final()]), fixture.subarray(0,128));
} else {
  throw new Error("unexpected test mode");
}
