import { generateKeyPairSync } from 'node:crypto';

export const keyAlgorithms = Object.freeze({ authority: 'ml-dsa-65', recipient: 'ml-kem-768' });

export function keygen(role) {
  if (!Object.hasOwn(keyAlgorithms, role)) throw new Error('keygen role must be authority or recipient');
  return generateKeyPairSync(keyAlgorithms[role]);
}
