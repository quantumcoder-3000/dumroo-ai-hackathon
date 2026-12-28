const crypto = require('crypto');

function generateEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const der = crypto.createPublicKey(publicKey).export({ type: 'spki', format: 'der' });
  const fingerprint = crypto.createHash('sha256').update(der).digest('hex').slice(0, 16);
  return { publicKey, privateKey, fingerprint };
}

function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalStringify).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalStringify(value[k])).join(',') + '}';
}

function sha256Hex(data) {
  const input = typeof data === 'string' ? data : canonicalStringify(data);
  return crypto.createHash('sha256').update(input).digest('hex');
}

function signPayload(privateKeyPem, payload) {
  const data = Buffer.from(canonicalStringify(payload), 'utf8');
  return crypto.sign(null, data, privateKeyPem).toString('base64');
}

function verifySignature(publicKeyPem, payload, signatureBase64) {
  try {
    const data = Buffer.from(canonicalStringify(payload), 'utf8');
    const sig = Buffer.from(signatureBase64, 'base64');
    return crypto.verify(null, data, publicKeyPem, sig);
  } catch {
    return false;
  }
}

function randomId(prefix) {
  return `${prefix}_${crypto.randomBytes(4).toString('hex')}`;
}

module.exports = {
  generateEd25519Keypair,
  canonicalStringify,
  sha256Hex,
  signPayload,
  verifySignature,
  randomId,
};
