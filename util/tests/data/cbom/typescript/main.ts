import { createCipheriv, createHash } from "node:crypto";

export function digest(data: string): string {
  return createHash("sha256").update(data).digest("hex");
}

export function cipher(key: Buffer, nonce: Buffer) {
  return createCipheriv("aes-256-gcm", key, nonce);
}
