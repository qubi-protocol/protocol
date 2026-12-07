import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes } from 'node:crypto';

const wrapIv = Buffer.alloc(8, 0xa6);

export function digest(bytes) {
  return createHash('sha3-384').update(bytes).digest();
}

export function wrapKey(wrappingKey, key) {
  const cipher = createCipheriv('id-aes256-wrap', wrappingKey, wrapIv);
  return Buffer.concat([cipher.update(key), cipher.final()]);
}

export function unwrapKey(wrappingKey, wrappedKey) {
  const decipher = createDecipheriv('id-aes256-wrap', wrappingKey, wrapIv);
  return Buffer.concat([decipher.update(wrappedKey), decipher.final()]);
}

export function deriveWrappingKey(sharedKey, artifactId, policyDigest, index, kemCiphertext) {
  const recipientIndex = Buffer.alloc(4);
  recipientIndex.writeUInt32BE(index);
  // A fixed-length commitment keeps the entire encapsulation bound within HKDF's context limit.
  const info = Buffer.concat([
    Buffer.from('qubi/wrap/v1\0'),
    policyDigest,
    recipientIndex,
    digest(kemCiphertext),
  ]);
  return Buffer.from(hkdfSync('sha384', sharedKey, artifactId, info, 32));
}

export function sealBody(fileKey, plaintext, aad) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', fileKey, nonce);
  cipher.setAAD(aad);
  return Buffer.concat([nonce, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

export function openBody(fileKey, body, aad) {
  try {
    const decipher = createDecipheriv('aes-256-gcm', fileKey, body.subarray(0, 12));
    decipher.setAAD(aad);
    decipher.setAuthTag(body.subarray(-16));
    return Buffer.concat([decipher.update(body.subarray(12, -16)), decipher.final()]);
  } catch {
    throw new Error('Payload authentication failed');
  }
}
