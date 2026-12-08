#!/usr/bin/env node
// Independent TypeScript HQC implementation. Only synthetic test data touches disk.
import { createHqc1Encapsulator } from "@webpqc/hqc";
import { readFileSync, writeFileSync } from "node:fs";
import { randomBytes, createCipheriv, createDecipheriv, timingSafeEqual } from "node:crypto";
import { join } from "node:path";
import assert from "node:assert/strict";

const [mode, dir] = process.argv.slice(2);
const read = name => readFileSync(join(dir, name));
const write = (name, bytes) => writeFileSync(join(dir, name), bytes, { mode: 0o600 });
if (mode === "hqc-1-v5.1") {
  const sender = await createHqc1Encapsulator(read("public"));
  const [ct, ss] = await sender.encap();
  const nonce = randomBytes(12);
  const message = randomBytes(128);
  const cipher = createCipheriv("aes-256-gcm", ss, nonce);
  write("sealed", Buffer.concat([nonce, cipher.update(message), cipher.final(), cipher.getAuthTag()]));
  write("message", message);
  write("sender-secret", ss);
  write("ciphertext", ct);
} else if (mode === "open") {
  const key = read("recipient-secret");
  assert(timingSafeEqual(key, read("sender-secret")));
  const sealed = read("sealed");
  const cipher = createDecipheriv("aes-256-gcm", key, sealed.subarray(0, 12));
  cipher.setAuthTag(sealed.subarray(-16));
  assert.deepEqual(Buffer.concat([cipher.update(sealed.subarray(12,-16)), cipher.final()]), read("message"));
} else {
  throw new Error("unexpected test mode");
}
