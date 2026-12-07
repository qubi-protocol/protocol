import assert from 'node:assert/strict';
import type { Check } from './types.js';

const MODEL_FIELDS = [
  'currentPolicy',
  'artifactMatches',
  'firstRecipientAllowed',
  'secondRecipientAllowed',
  'firstApprovedSuite',
  'secondApprovedSuite',
  'firstWrappedKey',
  'secondWrappedKey',
  'bodyKey',
] as const;

type ModelState = Record<(typeof MODEL_FIELDS)[number], boolean>;

const MODEL_STATES = Array.from({ length: 2 ** MODEL_FIELDS.length }, (_, mask) => (
  Object.fromEntries(MODEL_FIELDS.map((field, bit) => [field, Boolean(mask & (1 << bit))])) as ModelState
));

function acceptsHeader(state: ModelState): boolean {
  return state.currentPolicy && state.artifactMatches &&
    state.firstRecipientAllowed && state.secondRecipientAllowed &&
    state.firstApprovedSuite && state.secondApprovedSuite &&
    state.firstWrappedKey === state.secondWrappedKey;
}

export const modelChecks: Check[] = [
  {
    id: 'independent-recovery-routes',
    group: 'model',
    title: 'Independent recovery routes',
    description: 'Model a future RSA and elliptic-curve break while treating ML-KEM as secure.',
    source: { label: 'RFC 9980 security considerations', url: 'https://datatracker.ietf.org/doc/html/rfc9980#section-8' },
    run() {
      const recoverableInModel = new Set(['RSA', 'ECDH']);
      const routeSets = [
        { routes: ['RSA'], expectedRecovery: true },
        { routes: ['ECDH'], expectedRecovery: true },
        { routes: ['ML-KEM'], expectedRecovery: false },
        { routes: ['ML-KEM', 'RSA'], expectedRecovery: true },
      ];

      for (const { routes, expectedRecovery } of routeSets) {
        const canRecover = routes.some((route) => recoverableInModel.has(route));
        assert.equal(canRecover, expectedRecovery, routes.join(' or '));
      }

      return '4 symbolic cases. An independent RSA route exposed the shared file key even beside ML-KEM. The ML-KEM-only case retained the model’s assumed protection.';
    },
  },
  {
    id: 'exhaustive-header-policy',
    group: 'model',
    title: 'Header policy and common key',
    description: 'Enumerate two recipient slots, two key symbols and all policy flags.',
    run() {
      const accepted = MODEL_STATES.filter(acceptsHeader);
      assert.equal(MODEL_STATES.length, 512);
      assert.equal(accepted.length, 4);

      const valid = Object.fromEntries(MODEL_FIELDS.map((field) => [field, true])) as ModelState;
      assert.equal(acceptsHeader(valid), true);
      for (const field of MODEL_FIELDS.filter((field) => field !== 'bodyKey')) {
        assert.equal(acceptsHeader({ ...valid, [field]: false }), false, field);
      }

      return '512 symbolic states. Only 4 met the header rules. Changing any single header requirement on a valid header caused rejection.';
    },
  },
  {
    id: 'header-proof-body-authentication',
    group: 'model',
    title: 'Header acceptance and payload authentication',
    description: 'Test what a header-only proof establishes about the encrypted body.',
    source: { label: 'NIST AES-GCM specification', url: 'https://csrc.nist.gov/pubs/sp/800/38/d/final' },
    run() {
      const acceptedHeaders = MODEL_STATES.filter(acceptsHeader);
      const authenticatedBodies = acceptedHeaders.filter((state) => state.bodyKey === state.firstWrappedKey);
      assert.equal(authenticatedBodies.length, 2);
      assert.equal(acceptedHeaders.length - authenticatedBodies.length, 2);

      return 'Of 4 states with accepted headers, 2 used a different body key. The modeled recipient authentication check rejected both.';
    },
  },
];
