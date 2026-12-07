const publicKeyThreat = {
  label: 'RFC 9958 §3.2',
  url: 'https://www.rfc-editor.org/rfc/rfc9958.html#section-3.2',
};

const symmetricThreat = {
  label: 'RFC 9958 §3.1',
  url: 'https://www.rfc-editor.org/rfc/rfc9958.html#section-3.1',
};

export const threats = [
  {
    category: 'Public-key',
    algorithms: 'RSA-OAEP · RSA-PSS · PKCS #1 v1.5',
    exposure: 'Shor’s algorithm can factor the RSA modulus on a sufficiently capable quantum computer, exposing decryption and signing keys.',
    qubi: 'The proposal uses ML-KEM for file-key recovery and ML-DSA for policy signatures.',
    source: publicKeyThreat,
  },
  {
    category: 'Public-key',
    algorithms: 'Finite-field DH · DHE · DSA · ElGamal',
    exposure: 'Shor’s algorithm can solve the discrete logarithms that protect these key exchanges, signatures and ciphertexts.',
    qubi: 'File-key recovery would rely on ML-KEM. Digital signatures need their own migration.',
    source: publicKeyThreat,
  },
  {
    category: 'Public-key',
    algorithms: 'ECDH · X25519 · P-256 and P-384 key exchange',
    exposure: 'Shor’s algorithm can recover an elliptic-curve secret from a recorded public share. Ephemeral keys alone cannot protect recordings against that future capability.',
    qubi: 'Each recipient’s file-key wrap would use its own ML-KEM shared secret. Hybrid transport is a separate protection.',
    source: publicKeyThreat,
  },
  {
    category: 'Public-key',
    algorithms: 'ECDSA · Ed25519 · Schnorr',
    exposure: 'Shor threatens elliptic-curve signatures. For Bitcoin’s secp256k1 curve, published research estimates the resources a future quantum computer would need.',
    qubi: 'The candidate uses ML-DSA to authenticate its recipient policy. Certificates and transaction signatures require their own migrations.',
    source: { label: 'Published secp256k1 resource estimates', url: 'https://journals.aps.org/prxquantum/abstract/10.1103/j3xf-bw18' },
  },
  {
    category: 'Symmetric',
    algorithms: 'AES-128 / 192 / 256 · GCM · XTS · AES Key Wrap',
    exposure: 'Grover’s algorithm offers a theoretical speedup for key search. Practical security also depends on the mode, tags and key handling.',
    qubi: 'The candidate uses AES-256-GCM for file contents and AES-256 Key Wrap for distributing the file key.',
    source: symmetricThreat,
  },
  {
    category: 'Symmetric',
    algorithms: 'ChaCha20-Poly1305',
    exposure: 'Its 256-bit key faces generic quantum search. Safe use depends on nonce and tag handling.',
    qubi: 'It is an existing authenticated cipher for transport. The file prototype uses AES-GCM.',
    source: { label: 'RFC 9771 §4.3.8', url: 'https://www.rfc-editor.org/rfc/rfc9771.html#section-4.3.8' },
  },
  {
    category: 'Hashes and authentication',
    algorithms: 'SHA-2 · SHA-3 · HMAC · HKDF',
    exposure: 'Quantum search changes generic bounds on finding hash inputs and secret keys. Security depends on the property and parameters.',
    qubi: 'SHA3-384 binds the header and HKDF-SHA384 derives wrap keys in the prototype. Proof parameters require separate analysis.',
    source: symmetricThreat,
  },
  {
    category: 'Proofs',
    algorithms: 'Pairing-based ZK · Groth16 · KZG commitments',
    exposure: 'A quantum computer could solve discrete logarithms in the elliptic-curve groups behind these designs. Zero knowledge alone says nothing about quantum resistance.',
    qubi: 'The proposed proof needs a backend with both quantum soundness and quantum zero knowledge. Selection remains open.',
    source: { label: 'Post-quantum proof research', url: 'https://eprint.iacr.org/2019/834' },
  },
  {
    category: 'Legacy',
    algorithms: 'DES · Triple DES · RC4',
    exposure: 'Classical security limits already make these poor choices for new encryption.',
    qubi: 'The proposed fixed suite uses AES-256-GCM for the file body and excludes legacy recovery entries.',
    source: { label: 'RFC 9325 §4.1', url: 'https://www.rfc-editor.org/rfc/rfc9325.html#section-4.1' },
  },
  {
    category: 'Legacy',
    algorithms: 'MD5 · SHA-1',
    exposure: 'Classical collision attacks already undermine their use in digital signatures.',
    qubi: 'The prototype uses SHA3-384 for its header digest and ML-DSA for signed policy.',
    source: { label: 'RFC 9155', url: 'https://www.rfc-editor.org/rfc/rfc9155.html' },
  },
  {
    category: 'Post-quantum',
    algorithms: 'ML-KEM-512 / 768 / 1024',
    exposure: 'No efficient quantum attack is known against the underlying Module Learning with Errors problem.',
    qubi: 'The prototype uses standardized ML-KEM-768 to establish a secret for each recipient’s file-key wrap.',
    source: { label: 'NIST FIPS 203', url: 'https://csrc.nist.gov/pubs/fips/203/final' },
  },
  {
    category: 'Post-quantum',
    algorithms: 'ML-DSA · SLH-DSA',
    exposure: 'NIST standardized lattice-based ML-DSA and hash-based SLH-DSA for post-quantum signatures.',
    qubi: 'The signed policy fixture uses ML-DSA-65 to verify authorization data.',
    source: { label: 'RFC 9958 §10.2', url: 'https://www.rfc-editor.org/rfc/rfc9958.html#section-10.2' },
  },
  {
    category: 'Infrastructure',
    algorithms: 'Web2 checkout · TLS · SSH · IPsec VPNs',
    exposure: 'Classical-only key exchange is the future decryption risk. Certificate and host signatures have a separate quantum exposure.',
    qubi: 'Hybrid key exchange protects the connection. The proposed envelope protects an exported file after delivery.',
    source: { label: 'TLS hybrid key agreement', url: 'https://www.rfc-editor.org/rfc/rfc10024.html' },
  },
  {
    category: 'Infrastructure',
    algorithms: 'EMV card terminals · online cryptograms · PINs',
    exposure: 'Offline EMV authentication can use RSA or ECC. Online issuer cryptograms use symmetric cryptography. PIN systems have their own migration path.',
    qubi: 'The prototype tests an encrypted reconciliation export. Card, terminal and PIN protocols require payment-network changes.',
    source: { label: 'EMVCo quantum threat assessment', url: 'https://www.emvco.com/news-publications/quantum-computing-and-emv-chip-whats-the-threat/' },
  },
  {
    category: 'Infrastructure',
    algorithms: 'Bank-to-bank payments · settlement exports',
    exposure: 'Confidential messages and signed payment instructions depend on different public-key protections. BIS Project Leap tested post-quantum upgrades to both.',
    qubi: 'A future verifier would check recovery-policy evidence for a settlement file while the recipient keys stay hidden.',
    source: { label: 'BIS Project Leap', url: 'https://www.bis.org/project/leap' },
  },
];
