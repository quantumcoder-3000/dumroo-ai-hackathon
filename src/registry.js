const { generateEd25519Keypair, signPayload, verifySignature, randomId } = require('./crypto');

/**
 * Bayesian-smoothed, Sybil-resistant trust scoring engine.
 * Prior: Beta(alpha=3.0, beta=3.0) -> fresh unverified agents start neutral (50.0)
 * and earn upward via verified tasks, while retaining smooth math:
 * score = ((priorPos + weightedPos) / (priorPos + priorNeg + weightedPos + weightedNeg)) * 100
 */
const PRIOR_POS = 3.0;
const PRIOR_NEG = 3.0;

function computeTrustScore(agent) {
  const pos = agent.weightedPos || 0;
  const neg = agent.weightedNeg || 0;
  const raw = ((PRIOR_POS + pos) / (PRIOR_POS + PRIOR_NEG + pos + neg)) * 100;
  const penalized = raw - (agent.penaltyPoints || 0);
  return Number(Math.max(0, Math.min(100, penalized)).toFixed(1));
}

class AgentRegistry {
  constructor() {
    this.agents = new Map();       // id -> public profile + stats
    this.keyVault = new Map();     // id -> privateKey (sandboxed per-agent enclave simulation)
    this.usedNonces = new Set();   // replay protection
    this.reviewTokens = new Map(); // tokenId -> { taskId, reviewerId, subjectId, issuedAt, used, signature }
    this.reviews = [];             // full transparent review log (accepted & dampened/rejected)
    this.trustReceipts = [];       // portable signed TrustReceipt v1 records
    this.leases = [];              // ephemeral Ed25519-signed Capability Leases (zero standing privilege)
    this.ownerClusters = new Map();// ownerOrg -> Set(agentIds)
  }

  reset() {
    this.agents.clear();
    this.keyVault.clear();
    this.usedNonces.clear();
    this.reviewTokens.clear();
    this.reviews = [];
    this.trustReceipts = [];
    this.leases = [];
    this.ownerClusters.clear();
  }

  registerAgent({
    id,
    name,
    role,
    owner,
    ownerOrg,
    capabilities = [],
    permissions = [],
    maxRiskTier = 'standard',
    description = '',
    initialWeightedPos = 0,
    initialWeightedNeg = 0,
    tasksCompleted = 0,
    tasksFailed = 0,
    accountAgeDays = 1,
    isAdversarial = false,
  }) {
    if (this.agents.has(id)) {
      throw new Error(`Agent ${id} already registered`);
    }
    const keys = generateEd25519Keypair();
    const agent = {
      id,
      name,
      role,
      owner,
      ownerOrg,
      capabilities,
      permissions,
      maxRiskTier,
      description,
      publicKey: keys.publicKey,
      fingerprint: keys.fingerprint,
      status: 'active', // active | frozen | revoked | quarantined
      statusReason: null,
      registeredAt: new Date().toISOString(),
      accountAgeDays,
      tasksCompleted,
      tasksFailed,
      weightedPos: initialWeightedPos,
      weightedNeg: initialWeightedNeg,
      penaltyPoints: 0,
      trustHistory: [],
      isAdversarial,
      lastActiveAt: null,
    };
    agent.trustScore = computeTrustScore(agent);
    agent.trustHistory.push({ ts: agent.registeredAt, score: agent.trustScore, event: 'registered' });

    this.agents.set(id, agent);
    this.keyVault.set(id, keys.privateKey);

    if (!this.ownerClusters.has(ownerOrg)) this.ownerClusters.set(ownerOrg, new Set());
    this.ownerClusters.get(ownerOrg).add(id);

    return this.getPublicAgent(id);
  }

  getPublicAgent(id) {
    const a = this.agents.get(id);
    if (!a) return null;
    const pos = Number((a.weightedPos || 0).toFixed(2));
    const neg = Number((a.weightedNeg || 0).toFixed(2));
    const pen = Number((a.penaltyPoints || 0).toFixed(2));
    const baseScore = Number((((PRIOR_POS + pos) / (PRIOR_POS + PRIOR_NEG + pos + neg)) * 100).toFixed(1));
    return {
      ...a,
      trustHistory: [...a.trustHistory],
      scoreBreakdown: {
        priorPos: PRIOR_POS,
        priorNeg: PRIOR_NEG,
        weightedPos: pos,
        weightedNeg: neg,
        baseScore,
        penaltyPoints: pen,
        finalScore: a.trustScore,
      },
    };
  }

  listAgents({ includeAdversarial = true } = {}) {
    return Array.from(this.agents.values())
      .filter((a) => includeAdversarial || !a.isAdversarial)
      .map((a) => this.getPublicAgent(a.id));
  }

  getPrivateKey(id) {
    return this.keyVault.get(id) || null;
  }

  signEnvelope(agentId, action, body, nonce = null) {
    const privateKey = this.keyVault.get(agentId);
    if (!privateKey) throw new Error(`No enclave key for ${agentId}`);
    const payload = {
      agentId,
      action,
      body,
      nonce: nonce || randomId('nc'),
      issuedAt: new Date().toISOString(),
    };
    const signature = signPayload(privateKey, payload);
    return { payload, signature };
  }

  verifyEnvelope(envelope, { allowReplay = false } = {}) {
    if (!envelope || !envelope.payload || !envelope.signature) {
      return { valid: false, code: 'MALFORMED_ENVELOPE', reason: 'Missing payload or Ed25519 signature.' };
    }
    const { payload, signature } = envelope;
    const agent = this.agents.get(payload.agentId);
    if (!agent) {
      return { valid: false, code: 'UNKNOWN_IDENTITY', reason: `Agent "${payload.agentId}" is not registered in the directory.` };
    }
    if (agent.status === 'revoked') {
      return { valid: false, code: 'AGENT_REVOKED', reason: `Agent "${agent.id}" has been permanently revoked by human operator.` };
    }
    if (agent.status === 'frozen') {
      return { valid: false, code: 'AGENT_FROZEN', reason: `Agent "${agent.id}" is currently frozen by human operator.` };
    }
    if (agent.status === 'quarantined') {
      return { valid: false, code: 'AGENT_QUARANTINED', reason: `Agent "${agent.id}" is quarantined due to a prior security violation.` };
    }
    if (!allowReplay && payload.nonce && this.usedNonces.has(payload.nonce)) {
      return { valid: false, code: 'REPLAY_DETECTED', reason: `Nonce "${payload.nonce}" was already consumed. Possible replay attack.` };
    }
    const sigOk = verifySignature(agent.publicKey, payload, signature);
    if (!sigOk) {
      return { valid: false, code: 'INVALID_SIGNATURE', reason: `Ed25519 signature failed verification against ${agent.id}'s pinned public key (${agent.fingerprint}).` };
    }
    if (payload.nonce) this.usedNonces.add(payload.nonce);
    agent.lastActiveAt = new Date().toISOString();
    return { valid: true, code: 'VERIFIED', reason: `Verified Ed25519 signature from ${agent.id} (${agent.fingerprint}).`, agent };
  }

  setAgentStatus(id, status, reason = '') {
    const agent = this.agents.get(id);
    if (!agent) {
      const err = new Error(`Unknown agent: ${id}`);
      err.statusCode = 404;
      throw err;
    }
    agent.status = status;
    agent.statusReason = reason || null;
    agent.lastActiveAt = new Date().toISOString();
    return this.getPublicAgent(id);
  }

  updateTrust(id, { posDelta = 0, negDelta = 0, penaltyDelta = 0, event = 'update' }) {
    const agent = this.agents.get(id);
    if (!agent) return null;
    const before = agent.trustScore;
    agent.weightedPos = Number(((agent.weightedPos || 0) + posDelta).toFixed(4));
    agent.weightedNeg = Number(((agent.weightedNeg || 0) + negDelta).toFixed(4));
    agent.penaltyPoints = Number(((agent.penaltyPoints || 0) + penaltyDelta).toFixed(4));
    agent.trustScore = computeTrustScore(agent);
    agent.trustHistory.push({ ts: new Date().toISOString(), score: agent.trustScore, delta: Number((agent.trustScore - before).toFixed(1)), event });
    if (agent.trustHistory.length > 30) agent.trustHistory.shift();
    return { before, after: agent.trustScore, delta: Number((agent.trustScore - before).toFixed(1)) };
  }

  issueReviewToken({ taskId, reviewerId, subjectId, issuerAgentId }) {
    const tokenId = randomId('rtk');
    const issuerKey = this.keyVault.get(issuerAgentId);
    const body = { tokenId, taskId, reviewerId, subjectId, issuedAt: new Date().toISOString() };
    const signature = signPayload(issuerKey, body);
    const token = { ...body, issuerAgentId, used: false, signature };
    this.reviewTokens.set(tokenId, token);
    return token;
  }

  /**
   * Computes anti-Sybil effective review weight based on:
   * 1. Reviewer trust score (untrusted accounts have low voice)
   * 2. Account tenure (fresh accounts < 14 days are severely dampened)
   * 3. Same-org / cluster collusion damping (reviews within same ownerOrg or repeat pair burst)
   * 4. Valid single-use proof-of-task token (required unless evaluating soft-signal attack)
   */
  evaluateReviewWeight(reviewer, subject, tokenId, isRepeatPairCount) {
    const trustFactor = Math.pow(Math.max(0, reviewer.trustScore) / 100, 1.5);
    const tenureFactor = Math.min(1, reviewer.accountAgeDays / 30);
    const sameOrgFactor = reviewer.ownerOrg === subject.ownerOrg ? 0.05 : 1.0;
    const burstFactor = 1 / (1 + isRepeatPairCount * 2.5);
    const token = tokenId ? this.reviewTokens.get(tokenId) : null;
    const tokenValid = Boolean(
      token &&
      !token.used &&
      token.reviewerId === reviewer.id &&
      token.subjectId === subject.id
    );
    const rawWeight = tokenValid ? trustFactor * tenureFactor * sameOrgFactor * burstFactor : 0;
    return {
      effectiveWeight: Number(Math.max(0, Math.min(1, rawWeight)).toFixed(4)),
      factors: {
        tokenValid,
        trustFactor: Number(trustFactor.toFixed(3)),
        tenureFactor: Number(tenureFactor.toFixed(3)),
        sameOrgFactor,
        burstFactor: Number(burstFactor.toFixed(3)),
      },
    };
  }

  submitReview({ reviewerId, subjectId, rating, comment, tokenId = null }) {
    const reviewer = this.agents.get(reviewerId);
    const subject = this.agents.get(subjectId);
    if (!reviewer || !subject) {
      return { status: 'rejected', code: 'UNKNOWN_AGENT', reason: 'Reviewer or subject not found.', effectiveWeight: 0, trustDelta: { before: 0, after: 0, delta: 0 } };
    }
    if (reviewerId === subjectId) {
      return { status: 'rejected', code: 'SELF_REVIEW', reason: 'Agents cannot review themselves.', effectiveWeight: 0, trustDelta: { before: subject.trustScore, after: subject.trustScore, delta: 0 } };
    }

    const repeatCount = this.reviews.filter((r) => r.reviewerId === reviewerId && r.subjectId === subjectId).length;
    const weightInfo = this.evaluateReviewWeight(reviewer, subject, tokenId, repeatCount);

    let status = 'accepted';
    let code = 'VERIFIED_REVIEW';
    let reason = 'Signed proof-of-task review accepted with trust-weighted influence.';

    if (!weightInfo.factors.tokenValid) {
      status = 'rejected';
      code = 'MISSING_TASK_PROOF';
      reason = 'Review rejected: no valid unused Proof-of-Task review token binding reviewer to subject.';
    } else if (reviewer.ownerOrg === subject.ownerOrg) {
      status = 'dampened';
      code = 'SYBIL_SAME_ORG';
      reason = `Severe damping applied (${weightInfo.effectiveWeight}x): reviewer and subject belong to the same owner org "${reviewer.ownerOrg}".`;
    } else if (weightInfo.effectiveWeight < 0.15) {
      status = 'dampened';
      code = 'LOW_TRUST_OR_TENURE';
      reason = `Dampened (${weightInfo.effectiveWeight}x): reviewer has low tenure (${reviewer.accountAgeDays}d), low trust (${reviewer.trustScore}), or repeat review burst.`;
    }

    if (weightInfo.factors.tokenValid) {
      this.reviewTokens.get(tokenId).used = true;
    }

    // Apply rating only by effective weight
    let trustDelta = { before: subject.trustScore, after: subject.trustScore, delta: 0 };
    if (status !== 'rejected' && weightInfo.effectiveWeight > 0) {
      const normalized = (rating - 3) / 2; // -1..+1
      if (normalized >= 0) {
        trustDelta = this.updateTrust(subjectId, {
          posDelta: normalized * weightInfo.effectiveWeight * 1.8,
          event: `review_from_${reviewerId}`,
        });
      } else {
        // Asymmetric slash: bad verified reviews hurt 2.2x faster than good ones help
        trustDelta = this.updateTrust(subjectId, {
          negDelta: Math.abs(normalized) * weightInfo.effectiveWeight * 3.9,
          event: `negative_review_from_${reviewerId}`,
        });
      }
    }

    const record = {
      id: randomId('rev'),
      timestamp: new Date().toISOString(),
      reviewerId,
      subjectId,
      rating,
      comment,
      tokenId,
      status,
      code,
      reason,
      effectiveWeight: weightInfo.effectiveWeight,
      factors: weightInfo.factors,
      trustDelta,
    };
    this.reviews.push(record);
    return record;
  }

  issueCapabilityLease({ agentId, taskId, specHash, scopes = [], issuerId = 'scout-01', ttlSeconds = 60 }) {
    const issuerKey = this.keyVault.get(issuerId);
    const issuedAt = new Date();
    const expiresAt = new Date(issuedAt.getTime() + ttlSeconds * 1000);
    const body = {
      leaseVersion: 'CapabilityLease/v1',
      leaseId: randomId('lse'),
      agentId,
      issuerId,
      taskId,
      specHash,
      scopes,
      issuedAt: issuedAt.toISOString(),
      expiresAt: expiresAt.toISOString(),
      ttlSeconds,
    };
    const signature = signPayload(issuerKey, body);
    const lease = { ...body, signature, status: 'active', consumedAt: null };
    this.leases.unshift(lease);
    if (this.leases.length > 60) this.leases.pop();
    return lease;
  }

  verifyCapabilityLease(leaseId, { agentId, taskId, specHash, requiredScope }) {
    const lease = this.leases.find((l) => l.leaseId === leaseId);
    if (!lease) return { valid: false, code: 'LEASE_NOT_FOUND', reason: `Capability lease ${leaseId} does not exist.` };
    const { signature, status, consumedAt, ...body } = lease;
    const issuer = this.agents.get(lease.issuerId);
    if (!issuer || !verifySignature(issuer.publicKey, body, signature)) {
      return { valid: false, code: 'LEASE_INVALID_SIG', reason: 'Capability lease Ed25519 signature failed verification.' };
    }
    if (status === 'consumed' || status === 'revoked') {
      return { valid: false, code: 'LEASE_CONSUMED', reason: `Zero-standing-privilege enforced: lease ${leaseId} was already ${status} at ${consumedAt}.` };
    }
    if (Date.now() > new Date(lease.expiresAt).getTime()) {
      lease.status = 'expired';
      return { valid: false, code: 'LEASE_EXPIRED', reason: `Lease ${leaseId} expired after ${lease.ttlSeconds}s TTL.` };
    }
    if (lease.agentId !== agentId) {
      return { valid: false, code: 'LEASE_WRONG_AGENT', reason: `Lease ${leaseId} is bound to ${lease.agentId}, not ${agentId}.` };
    }
    if (lease.taskId !== taskId || lease.specHash !== specHash) {
      return { valid: false, code: 'LEASE_SCOPE_MISMATCH', reason: `Lease ${leaseId} is locked to task ${lease.taskId} — cannot be reused on ${taskId} or modified data.` };
    }
    if (requiredScope && !lease.scopes.includes(requiredScope)) {
      return { valid: false, code: 'LEASE_MISSING_SCOPE', reason: `Lease ${leaseId} does not grant scope "${requiredScope}".` };
    }
    return { valid: true, code: 'LEASE_VALID', reason: `Verified ephemeral lease ${leaseId} (${lease.scopes.join(', ')}).`, lease };
  }

  consumeCapabilityLease(leaseId) {
    const lease = this.leases.find((l) => l.leaseId === leaseId);
    if (!lease) return null;
    lease.status = 'consumed';
    lease.consumedAt = new Date().toISOString();
    return lease;
  }

  listLeases(limit = 30) {
    return this.leases.slice(0, limit);
  }

  recordTrustReceipt(receipt) {
    this.trustReceipts.unshift(receipt);
    if (this.trustReceipts.length > 50) this.trustReceipts.pop();
    return receipt;
  }

  listTrustReceipts() {
    return this.trustReceipts;
  }

  listReviews(limit = 50) {
    return this.reviews.slice(-limit).reverse();
  }
}

module.exports = { AgentRegistry, computeTrustScore };
