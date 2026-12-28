const { sha256Hex, signPayload, randomId } = require('./crypto');

class AuditLedger {
  constructor() {
    this.entries = [];
  }

  reset() {
    this.entries = [];
  }

  append({ type, actorId, targetId = null, severity = 'info', summary, reason, payload = {}, signer = null }) {
    const index = this.entries.length;
    const prevHash = index === 0 ? '0'.repeat(64) : this.entries[index - 1].hash;
    const timestamp = new Date().toISOString();
    const id = randomId('evt');

    const body = { id, index, timestamp, type, actorId, targetId, severity, summary, reason, payload, prevHash };
    const hash = sha256Hex(body);
    const signature = signer ? signPayload(signer.privateKey, { hash, id, type, actorId }) : null;

    const entry = { ...body, hash, signature };
    this.entries.push(entry);
    return entry;
  }

  verifyIntegrity() {
    for (let i = 0; i < this.entries.length; i++) {
      const e = this.entries[i];
      const expectedPrev = i === 0 ? '0'.repeat(64) : this.entries[i - 1].hash;
      if (e.prevHash !== expectedPrev) {
        return { valid: false, brokenAt: i, reason: `prevHash mismatch at entry #${i}` };
      }
      const { hash, signature, ...body } = e;
      const recomputed = sha256Hex(body);
      if (hash !== recomputed) {
        return { valid: false, brokenAt: i, reason: `content hash mismatch at entry #${i}` };
      }
    }
    return { valid: true, count: this.entries.length, tipHash: this.entries.length ? this.entries[this.entries.length - 1].hash : '0'.repeat(64) };
  }

  list(limit = 100) {
    return this.entries.slice(-limit).reverse();
  }
}

module.exports = { AuditLedger };
