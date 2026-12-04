import { createCipheriv, createHash } from "node:crypto";

export function digest(data) {
  return createHash("sha256").update(data).digest("hex");
}

export function cipher(key, nonce) {
  return createCipheriv("aes-256-gcm", key, nonce);
}
