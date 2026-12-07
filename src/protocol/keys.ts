import { generateKeyPairSync, type KeyObject } from 'node:crypto';

export const keyAlgorithms = Object.freeze({ authority: 'ml-dsa-65', recipient: 'ml-kem-768' } as const);
export type KeyRole = keyof typeof keyAlgorithms;
export interface GeneratedKeyPair {
  publicKey: KeyObject;
  privateKey: KeyObject;
}

const generate = {
  authority: () => generateKeyPairSync(keyAlgorithms.authority),
  recipient: () => generateKeyPairSync(keyAlgorithms.recipient),
};

export function keygen(role: KeyRole): GeneratedKeyPair {
  if (!Object.hasOwn(generate, role)) throw new Error('keygen role must be authority or recipient');
  return generate[role]();
}
