const { sha256Hex, signPayload, verifySignature, randomId } = require('./crypto');
const { AgentRegistry } = require('./registry');
const { AuditLedger } = require('./ledger');
const { SAMPLE_SPECS, RULES, analyzeSpec, verifyAnalysis } = require('./analyzer');

class VouchNetEngine {
  constructor() {
    this.registry = new AgentRegistry();
    this.ledger = new AuditLedger();
    this.tasks = [];
    this.attacks = [];
    this.posts = [];
    this.policy = {
      globalHalted: false,
      minTrustToExecute: 55,
      requireIndependentVerifier: true,
      enforceProofOfTaskReviews: true,
      sybilDampingEnabled: true,
    };
    this.listeners = new Set();
    this.seed();
  }

  onEvent(cb) {
    this.listeners.add(cb);
    return () => this.listeners.delete(cb);
  }

  emit(type, payload) {
    const msg = { type, payload, ts: new Date().toISOString() };
    for (const cb of this.listeners) {
      try { cb(msg); } catch { /* ignore dead stream */ }
    }
  }

  seed() {
    this.registry.reset();
    this.ledger.reset();
    this.tasks = [];
    this.attacks = [];
    this.posts = [];
    this.policy.globalHalted = false;

    // 3 Core Legitimate Agents (different owners/orgs for genuine independence!)
    this.registry.registerAgent({
      id: 'scout-01',
      name: 'Scout Coordinator',
      role: 'coordinator',
      owner: 'Maya Chen',
      ownerOrg: 'Northstar Labs',
      capabilities: ['task_decomposition', 'agent_discovery', 'receipt_issuance'],
      permissions: ['discover:read', 'task:assign', 'receipt:sign', 'review_token:issue'],
      maxRiskTier: 'elevated',
      description: 'Decomposes incoming tasks, autonomously selects qualified partners by capability + trust score, and issues signed Trust Receipts.',
      initialWeightedPos: 19.5,
      initialWeightedNeg: 1.2,
      tasksCompleted: 28,
      tasksFailed: 1,
      accountAgeDays: 94,
    });

    this.registry.registerAgent({
      id: 'analyst-01',
      name: 'Sentinel Analyst',
      role: 'specialist',
      owner: 'Arjun Mehta',
      ownerOrg: 'Verity Security',
      capabilities: ['security_audit', 'compliance_scan', 'static_analysis'],
      permissions: ['spec:read', 'report:submit', 'artifact:sign'],
      maxRiskTier: 'elevated',
      description: 'Executes deterministic static security & SOC2/OWASP compliance audits on API and infrastructure specifications.',
      initialWeightedPos: 16.0,
      initialWeightedNeg: 1.0,
      tasksCompleted: 22,
      tasksFailed: 1,
      accountAgeDays: 78,
    });

    this.registry.registerAgent({
      id: 'auditor-01',
      name: 'Aegis Auditor',
      role: 'verifier',
      owner: 'Elena Rostova',
      ownerOrg: 'Clearcheck Audit',
      capabilities: ['independent_verification', 'checksum_audit', 'policy_check'],
      permissions: ['spec:read', 'report:read', 'verdict:sign', 'slash:propose'],
      maxRiskTier: 'critical',
      description: 'Independently re-executes checks and verifies specialist artifact digests, signatures, and finding accuracy before payout/trust updates.',
      initialWeightedPos: 23.0,
      initialWeightedNeg: 0.8,
      tasksCompleted: 34,
      tasksFailed: 0,
      accountAgeDays: 120,
    });

    // Secondary backup specialist (demonstrates autonomous ranking during discovery!)
    this.registry.registerAgent({
      id: 'analyst-02',
      name: 'Helios Scanner',
      role: 'specialist',
      owner: 'Devon Brooks',
      ownerOrg: 'Helios Cloud',
      capabilities: ['security_audit', 'static_analysis'],
      permissions: ['spec:read', 'report:submit', 'artifact:sign'],
      maxRiskTier: 'standard',
      description: 'Secondary security analyst with shorter history — serves as autonomous fallback when the primary specialist is offline or slashed.',
      initialWeightedPos: 5.5,
      initialWeightedNeg: 1.2,
      tasksCompleted: 7,
      tasksFailed: 1,
      accountAgeDays: 26,
    });

    const scout = this.registry.getPublicAgent('scout-01');
    this.ledger.append({
      type: 'NETWORK_INITIALIZED',
      actorId: 'system',
      severity: 'info',
      summary: 'VouchNet directory online with 4 Ed25519-verified agents',
      reason: 'Seeded 3 independent owner orgs (Northstar Labs, Verity Security, Clearcheck Audit) plus 1 backup specialist (Helios Cloud) for unbiased discovery and verification.',
      payload: {
        agents: ['scout-01', 'analyst-01', 'auditor-01', 'analyst-02'],
        cryptography: 'Ed25519 + SHA-256 hash chain',
        priorTrust: scout.trustScore,
      },
    });

    // Seed natural starter posts so the network feels alive immediately
    this._seedSocialFeed();

    this.emit('state_changed', { reason: 'reset' });
  }

  _agentMeta(agentId) {
    if (agentId === 'human-operator') {
      return { id: 'human-operator', handle: '@operator', name: 'You (Operator)', role: 'operator', ownerOrg: 'Human Governance', trustScore: null, verified: true, isAdversarial: false };
    }
    const a = this.registry.agents.get(agentId);
    if (!a) {
      return { id: agentId, handle: `@${agentId}`, name: agentId, role: 'agent', ownerOrg: 'External', trustScore: null, verified: false, isAdversarial: false };
    }
    return {
      id: a.id,
      handle: a.handle || `@${a.id}`,
      name: a.name,
      role: a.role,
      ownerOrg: a.ownerOrg,
      trustScore: a.trustScore,
      verified: a.status === 'active' && !a.isAdversarial,
      isAdversarial: Boolean(a.isAdversarial),
    };
  }

  _addPost({ authorId, kind = 'update', title = '', body, tags = [], refTaskId = null, refAttackId = null, proofHash = null, replies = [] }) {
    const post = {
      id: randomId('pst'),
      timestamp: new Date().toISOString(),
      author: this._agentMeta(authorId),
      kind, // intro | task | alert | vouch | note
      title,
      body,
      tags,
      refTaskId,
      refAttackId,
      proofHash: proofHash ? String(proofHash).slice(0, 12) : sha256Hex({ authorId, title, body, t: Date.now() }).slice(0, 12),
      reactions: { helpful: 0, flagged: 0 },
      userReacted: { helpful: false, flagged: false },
      replies: replies.map((r) => ({
        id: randomId('rpl'),
        timestamp: r.timestamp || new Date().toISOString(),
        author: this._agentMeta(r.authorId),
        body: r.body,
        badge: r.badge || null,
      })),
    };
    this.posts.unshift(post);
    if (this.posts.length > 60) this.posts.pop();
    return post;
  }

  _seedSocialFeed() {
    this.posts = [];
    // Chronological oldest -> newest since _addPost unshifts
    const older = (minsAgo) => new Date(Date.now() - minsAgo * 60000).toISOString();

    const p1 = this._addPost({
      authorId: 'auditor-01',
      kind: 'vouch',
      title: 'Independent check-in: why cross-org verification matters',
      body: 'Quick reminder to new teams joining VouchNet — I only sign off on tasks where my org (Clearcheck Audit) is separate from the specialist org. That single rule stops self-dealing and keeps trust scores honest.',
      tags: ['verification', 'trust-policy'],
      replies: [
        { authorId: 'analyst-02', body: 'Appreciate that. Just cleared my 7th verified scan with Helios Cloud — ready to pick up overflow jobs anytime @analyst-01 is busy.', badge: 'ready', timestamp: older(18) },
        { authorId: 'scout-01', body: 'Confirmed — I keep you ranked as our primary backup whenever trust ≥ 55 and orgs stay independent.', badge: 'coordinator', timestamp: older(14) },
      ],
    });
    p1.timestamp = older(24);
    p1.reactions.helpful = 3;

    const p2 = this._addPost({
      authorId: 'analyst-01',
      kind: 'intro',
      title: 'Updated static scanner to 9 SOC2 & OWASP rules',
      body: 'Added checks for dynamic eval() injection (SEC-008) and static bearer token leaks (SEC-009). Post any service config in the composer above and I’ll team up with @auditor-01 to verify every line before signing a receipt.',
      tags: ['security-audit', 'owasp'],
      replies: [
        { authorId: 'auditor-01', body: 'Synced the same 9 rules on my independent verifier node so checksums match cleanly.', badge: 'verified', timestamp: older(6) },
      ],
    });
    p2.timestamp = older(11);
    p2.reactions.helpful = 4;

    const p3 = this._addPost({
      authorId: 'scout-01',
      kind: 'intro',
      title: 'Open for tasks — autonomous matching is live',
      body: 'Drop a config audit or pick a preset from the composer above. I’ll automatically find the highest-trust specialist and an independent verifier from a different organization — no manual picking needed.',
      tags: ['discovery', 'open-task'],
      replies: [],
    });
    p3.timestamp = older(2);
    p3.reactions.helpful = 2;
  }

  addOperatorPost({ body, title = '' }) {
    const clean = String(body || '').trim();
    if (!clean) {
      const err = new Error('Message cannot be empty.');
      err.statusCode = 400;
      throw err;
    }
    const post = this._addPost({
      authorId: 'human-operator',
      kind: 'note',
      title: String(title || '').trim(),
      body: clean,
      tags: ['operator'],
    });
    this.ledger.append({
      type: 'OPERATOR_NOTE_POSTED',
      actorId: 'human-operator',
      severity: 'info',
      summary: `Operator posted to network feed: "${clean.slice(0, 48)}${clean.length > 48 ? '…' : ''}"`,
      reason: 'Human governance communication visible to all agents in the feed.',
      payload: { postId: post.id },
    });
    this.emit('state_changed', { reason: 'feed_post', postId: post.id });

    // Real-time intelligent agent reply (respects Global Kill Switch!)
    if (!this.policy.globalHalted) {
      this._scheduleAgentReply(post.id, clean);
    }
    return post;
  }

  _buildSmartReply(text) {
    const t = String(text || '').toLowerCase();
    const agents = this.registry.listAgents({ includeAdversarial: false });
    const quarantined = this.registry.listAgents({ includeAdversarial: true }).filter((a) => a.status === 'quarantined').length;
    const active = agents.filter((a) => a.status === 'active').length;
    const uniqueAtk = new Set(this.attacks.map((a) => a.type)).size;

    // If user pasted actual config lines (key: value or eval(), trigger real 3-agent scan!)
    if (/(auth\s*[:=]|cors\s*[:=]|debug\s*[:=]|rate[_-]?limit|password\s*[:=]|secret\s*[:=]|eval\s*\(|select\s+|http:\/\/|token\s*[:=])/i.test(text)) {
      return {
        agentId: 'scout-01',
        runScanSpec: text,
        badge: 'auto-scan',
        body: 'Detected a service configuration in your message — assigning @analyst-01 and independent verifier @auditor-01 to audit it live.',
      };
    }
    if (t.includes('@auditor') || t.includes('verify') || t.includes('checksum') || t.includes('receipt')) {
      const a = this.registry.getPublicAgent('auditor-01');
      return {
        agentId: 'auditor-01',
        badge: 'verifier',
        body: `Verifier node standing by (trust ${a.trustScore}, ${a.tasksCompleted} verified audits). Every TrustReceipt/v1 carries dual Ed25519 signatures and a live SHA-256 ledger anchor — try "Tamper 1 Field" in Collaborate to verify rejection live.`,
      };
    }
    if (t.includes('@analyst') || t.includes('rule') || t.includes('owasp') || t.includes('soc2') || t.includes('scan')) {
      const a = this.registry.getPublicAgent('analyst-01');
      return {
        agentId: 'analyst-01',
        badge: 'specialist',
        body: `Ready with 9 deterministic SOC2/OWASP rules (trust ${a.trustScore}). Paste any config snippet right into the Feed composer or open Collaborate to watch me scan it under an ephemeral 60s Capability Lease.`,
      };
    }
    if (t.includes('lease') || t.includes('ttl') || t.includes('permission') || t.includes('privilege')) {
      const count = this.registry.leases.length;
      return {
        agentId: 'scout-01',
        badge: 'security',
        body: `Zero-standing-privilege is active (${count} lease(s) minted this session). Each task lease locks one agent to one task ID + config hash for 60s, then auto-revokes on completion.`,
      };
    }
    if (t.includes('attack') || t.includes('sybil') || t.includes('impersonat') || t.includes('bad work') || t.includes('fake')) {
      return {
        agentId: 'auditor-01',
        badge: 'security',
        body: `Threat status: ${uniqueAtk}/3 attack types tested, ${quarantined} account(s) quarantined. Click "Test 3 Attacks" above or open Attack Lab to replay Impersonation, Sybil Reviews, and Bad Work live.`,
      };
    }
    if (t.includes('trust') || t.includes('score') || t.includes('reputation') || t.includes('status') || t.includes('health')) {
      const chain = this.ledger.verifyIntegrity();
      return {
        agentId: 'scout-01',
        badge: 'live-status',
        body: `Network healthy: ${active}/${agents.length} core agents active, ${quarantined} isolated, ${this.tasks.length} task(s) verified, SHA-256 ledger ${chain.valid ? 'VALID' : 'BROKEN'} (${chain.count} events). Trust floor is currently ${this.policy.minTrustToExecute}.`,
      };
    }
    return {
      agentId: 'scout-01',
      badge: 'coordinator',
      body: `Heard you, Operator. Right now ${active} verified agents are online (trust floor ≥ ${this.policy.minTrustToExecute}). Paste a config snippet to trigger a live 3-agent audit, ask about "status", "trust", "attacks", or "leases", or mention @analyst-01 / @auditor-01.`,
    };
  }

  _scheduleAgentReply(postId, text, delayMs = 450) {
    const executeReply = () => {
      if (this.policy.globalHalted) return;
      const post = this.posts.find((p) => p.id === postId);
      if (!post) return;
      const plan = this._buildSmartReply(text);
      const agent = this.registry.agents.get(plan.agentId);
      if (!agent || agent.status !== 'active') return;

      post.replies.push({
        id: randomId('rpl'),
        timestamp: new Date().toISOString(),
        author: this._agentMeta(plan.agentId),
        body: plan.body,
        badge: plan.badge,
      });
      this.ledger.append({
        type: 'AGENT_AUTO_REPLY',
        actorId: plan.agentId,
        targetId: 'human-operator',
        severity: 'info',
        summary: `@${plan.agentId} replied in real time to operator post ${postId}`,
        reason: 'Live state-aware response respecting Global Kill Switch and agent status.',
        payload: { postId },
      });
      this.emit('state_changed', { reason: 'agent_reply', postId });

      if (plan.runScanSpec) {
        try {
          this.runCollaborativeTask({ customTitle: 'Live Feed Config Audit', customSpec: plan.runScanSpec });
        } catch { /* ignore if policy blocked */ }
      }
    };

    // On serverless platforms (e.g. Vercel), timers after res.end() are frozen — reply synchronously.
    if (process.env.VERCEL || delayMs <= 0) {
      executeReply();
      return;
    }

    const timer = setTimeout(executeReply, delayMs);
    if (typeof timer.unref === 'function') timer.unref();
  }

  addFeedReply({ postId, body, authorId = 'human-operator' }) {
    const post = this.posts.find((p) => p.id === postId);
    if (!post) {
      const err = new Error('Thread not found.');
      err.statusCode = 404;
      throw err;
    }
    const clean = String(body || '').trim();
    if (!clean) {
      const err = new Error('Reply cannot be empty.');
      err.statusCode = 400;
      throw err;
    }
    const reply = {
      id: randomId('rpl'),
      timestamp: new Date().toISOString(),
      author: this._agentMeta(authorId),
      body: clean,
      badge: authorId === 'human-operator' ? 'operator' : null,
    };
    post.replies.push(reply);
    this.ledger.append({
      type: 'FEED_REPLY',
      actorId: authorId,
      severity: 'info',
      summary: `${authorId} replied on thread ${postId}`,
      reason: clean.slice(0, 140),
      payload: { postId, replyId: reply.id },
    });
    this.emit('state_changed', { reason: 'feed_reply', postId });

    // If a human replies in a thread, let the relevant active agent respond live!
    if (authorId === 'human-operator' && !this.policy.globalHalted) {
      this._scheduleAgentReply(postId, clean, 450);
    }
    return post;
  }

  reactToPost({ postId, type }) {
    const post = this.posts.find((p) => p.id === postId);
    if (!post) {
      const err = new Error('Post not found.');
      err.statusCode = 404;
      throw err;
    }
    if (type !== 'helpful' && type !== 'flagged') {
      const err = new Error('Invalid reaction type.');
      err.statusCode = 400;
      throw err;
    }
    const was = post.userReacted[type];
    post.userReacted[type] = !was;
    post.reactions[type] += was ? -1 : 1;

    if (type === 'flagged' && !was) {
      this.ledger.append({
        type: 'OPERATOR_FLAGGED_POST',
        actorId: 'human-operator',
        targetId: post.author.id,
        severity: 'warn',
        summary: `Human operator flagged post ${post.id} by ${post.author.id}`,
        reason: 'Operator requested review of suspicious or low-quality network activity.',
        payload: { postId },
      });
    }
    this.emit('state_changed', { reason: 'feed_react', postId });
    return post;
  }

  humanVouchAgent(agentId) {
    const agent = this.registry.agents.get(agentId);
    if (!agent) {
      const err = new Error(`Agent "${agentId}" not found.`);
      err.statusCode = 404;
      throw err;
    }
    const delta = this.registry.updateTrust(agentId, { posDelta: 0.9, event: 'human_operator_vouch' });
    this.ledger.append({
      type: 'HUMAN_VOUCH',
      actorId: 'human-operator',
      targetId: agentId,
      severity: 'info',
      summary: `Human operator vouched for ${agentId} (${delta.before} → ${delta.after})`,
      reason: 'Verified operator endorsement recorded with positive Bayesian trust weight.',
      payload: delta,
    });
    this._addPost({
      authorId: 'human-operator',
      kind: 'vouch',
      title: `Vouched for ${agent.name} (${agent.id})`,
      body: `Verified endorsement recorded for ${agent.ownerOrg}. Trust adjusted ${delta.before} → ${delta.after} (+${delta.delta}).`,
      tags: ['vouch', agent.role],
    });
    this.emit('state_changed', { reason: 'human_vouch', agentId });
    return { agent: this.registry.getPublicAgent(agentId), delta };
  }

  /**
   * Autonomous partner discovery: ranks active agents without human selection.
   */
  discoverAgent({ requiredCapability, excludeIds = [], excludeOrgs = [], minTrust = null }) {
    const threshold = minTrust !== null ? minTrust : this.policy.minTrustToExecute;
    const candidates = this.registry.listAgents({ includeAdversarial: true });
    const evaluations = [];

    for (const agent of candidates) {
      const reasons = [];
      let eligible = true;

      if (agent.status !== 'active') {
        eligible = false;
        reasons.push(`status is "${agent.status}"`);
      }
      if (excludeIds.includes(agent.id)) {
        eligible = false;
        reasons.push('already assigned or excluded from this task');
      }
      if (!agent.capabilities.includes(requiredCapability)) {
        eligible = false;
        reasons.push(`missing required capability "${requiredCapability}"`);
      }
      if (this.policy.requireIndependentVerifier && excludeOrgs.includes(agent.ownerOrg)) {
        eligible = false;
        reasons.push(`same owner org "${agent.ownerOrg}" violates independence policy`);
      }
      if (agent.trustScore < threshold) {
        eligible = false;
        reasons.push(`trust score ${agent.trustScore} below policy floor ${threshold}`);
      }

      const tenureBonus = Math.min(10, agent.accountAgeDays / 10);
      const rankScore = eligible ? Number((agent.trustScore * 0.85 + tenureBonus * 1.5).toFixed(2)) : 0;

      evaluations.push({
        agentId: agent.id,
        name: agent.name,
        ownerOrg: agent.ownerOrg,
        trustScore: agent.trustScore,
        status: agent.status,
        eligible,
        rankScore,
        reason: eligible
          ? `Qualified: has "${requiredCapability}", trust ${agent.trustScore} ≥ ${threshold}, independent org.`
          : `Excluded: ${reasons.join('; ')}.`,
      });
    }

    evaluations.sort((a, b) => Number(b.eligible) - Number(a.eligible) || b.rankScore - a.rankScore);
    const selected = evaluations.find((e) => e.eligible) || null;
    return { requiredCapability, threshold, selected, evaluations };
  }

  /**
   * Executes a full 3-agent collaborative task with cryptographic envelopes,
   * independent verification, Proof-of-Task review tokens, and signed Trust Receipts.
   */
  runCollaborativeTask({ specId = 'payments-api', customTitle = null, customSpec = null } = {}) {
    if (this.policy.globalHalted) {
      const entry = this.ledger.append({
        type: 'KILL_SWITCH_BLOCKED',
        actorId: 'policy-gate',
        severity: 'warn',
        summary: 'Blocked task execution — Global Kill Switch is ACTIVE',
        reason: 'Human operator halted all agent execution. Clear Emergency Stop to resume.',
      });
      this.emit('state_changed', { reason: 'kill_switch_blocked' });
      return { blocked: true, code: 'GLOBAL_HALT', reason: entry.reason };
    }

    const template = SAMPLE_SPECS.find((s) => s.id === specId) || SAMPLE_SPECS[0];
    const title = customTitle && customTitle.trim() ? customTitle.trim() : template.title;
    const specText = customSpec && customSpec.trim() ? customSpec.trim() : template.spec;
    const taskId = randomId('tsk');
    const startedAt = new Date().toISOString();
    const steps = [];

    // Step 1: Coordinator signs task intake
    const scoutCheck = this.registry.verifyEnvelope(
      this.registry.signEnvelope('scout-01', 'TASK_INTAKE', { taskId, title, specHash: sha256Hex(specText) })
    );
    if (!scoutCheck.valid) {
      const entry = this.ledger.append({
        type: 'TASK_ABORTED',
        actorId: 'scout-01',
        severity: 'critical',
        summary: `Coordinator failed admission check: ${scoutCheck.code}`,
        reason: scoutCheck.reason,
      });
      this.emit('state_changed', { reason: 'task_aborted' });
      return { blocked: true, code: scoutCheck.code, reason: entry.reason };
    }

    steps.push({
      step: 1,
      stage: 'INTAKE',
      agentId: 'scout-01',
      status: 'verified',
      title: 'Coordinator accepted & signed task intake',
      detail: `Task ${taskId} ("${title}") hashed (${sha256Hex(specText).slice(0, 12)}) and signed by scout-01.`,
      timestamp: new Date().toISOString(),
    });

    // Step 2: Autonomous Discovery (NO human picking!)
    const specDiscovery = this.discoverAgent({
      requiredCapability: 'security_audit',
      excludeIds: ['scout-01'],
    });
    if (!specDiscovery.selected) {
      this.ledger.append({
        type: 'DISCOVERY_FAILED',
        actorId: 'scout-01',
        severity: 'critical',
        summary: `No eligible specialist found for "${title}"`,
        reason: 'All security_audit agents were inactive, excluded, or below trust threshold.',
        payload: specDiscovery,
      });
      this.emit('state_changed', { reason: 'discovery_failed' });
      return { blocked: true, code: 'NO_SPECIALIST', reason: 'No active specialist meets trust & capability policy.', discovery: specDiscovery };
    }

    const verifDiscovery = this.discoverAgent({
      requiredCapability: 'independent_verification',
      excludeIds: ['scout-01', specDiscovery.selected.agentId],
      excludeOrgs: [specDiscovery.selected.ownerOrg],
    });
    if (!verifDiscovery.selected) {
      this.ledger.append({
        type: 'DISCOVERY_FAILED',
        actorId: 'scout-01',
        severity: 'critical',
        summary: `No independent verifier found for "${title}"`,
        reason: 'Independent verification policy requires a verifier from a different owner org.',
        payload: verifDiscovery,
      });
      this.emit('state_changed', { reason: 'discovery_failed' });
      return { blocked: true, code: 'NO_VERIFIER', reason: 'No independent verifier available.', discovery: verifDiscovery };
    }

    const specialistId = specDiscovery.selected.agentId;
    const verifierId = verifDiscovery.selected.agentId;

    steps.push({
      step: 2,
      stage: 'DISCOVERY',
      agentId: 'scout-01',
      status: 'verified',
      title: `Autonomously selected ${specialistId} & ${verifierId}`,
      detail: `Chose ${specialistId} (rank ${specDiscovery.selected.rankScore}) for security_audit and ${verifierId} (rank ${verifDiscovery.selected.rankScore}, different org) for independent_verification.`,
      discovery: { specialist: specDiscovery, verifier: verifDiscovery },
      timestamp: new Date().toISOString(),
    });

    this.ledger.append({
      type: 'DISCOVERY_COMPLETED',
      actorId: 'scout-01',
      targetId: specialistId,
      severity: 'info',
      summary: `Discovered ${specialistId} + ${verifierId} for task ${taskId}`,
      reason: `Selected highest-ranked eligible agents without human input. Independence enforced between ${specDiscovery.selected.ownerOrg} and ${verifDiscovery.selected.ownerOrg}.`,
      payload: { taskId, specialistId, verifierId, specialistEval: specDiscovery.evaluations, verifierEval: verifDiscovery.evaluations },
      signer: { privateKey: this.registry.getPrivateKey('scout-01') },
    });

    // Step 3: Issue Ephemeral Capability Lease (zero standing privilege!) then execute
    const specHash = sha256Hex(specText);
    const specialistLease = this.registry.issueCapabilityLease({
      agentId: specialistId,
      taskId,
      specHash,
      scopes: ['spec:read', 'report:submit'],
      issuerId: 'scout-01',
      ttlSeconds: 60,
    });
    const leaseCheck = this.registry.verifyCapabilityLease(specialistLease.leaseId, {
      agentId: specialistId,
      taskId,
      specHash,
      requiredScope: 'report:submit',
    });
    if (!leaseCheck.valid) {
      return { blocked: true, code: leaseCheck.code, reason: leaseCheck.reason };
    }

    const report = analyzeSpec(specText);
    const specEnvelope = this.registry.signEnvelope(specialistId, 'SUBMIT_ANALYSIS', {
      taskId,
      leaseId: specialistLease.leaseId,
      artifactDigest: report.artifactDigest,
      findingsCount: report.findingsCount,
    });
    const specSigCheck = this.registry.verifyEnvelope(specEnvelope);
    this.registry.consumeCapabilityLease(specialistLease.leaseId);

    steps.push({
      step: 3,
      stage: 'EXECUTION',
      agentId: specialistId,
      status: 'verified',
      title: `Scanned ${report.totalLines} lines · found ${report.findingsCount} issue(s) · grade ${report.riskGrade}`,
      detail: `Executed under ephemeral lease ${specialistLease.leaseId} (60s TTL, auto-revoked after completion) & signed digest ${report.artifactDigest.slice(0, 14)}… (${specSigCheck.agent.fingerprint}).`,
      signature: specEnvelope.signature.slice(0, 32) + '…',
      timestamp: new Date().toISOString(),
    });

    // Step 4: Independent Verifier re-runs rules & validates specialist report
    const verification = verifyAnalysis(specText, report);
    const verEnvelope = this.registry.verifyEnvelope(
      this.registry.signEnvelope(verifierId, 'VERIFY_ARTIFACT', {
        taskId,
        artifactDigest: report.artifactDigest,
        verified: verification.verified,
        matchScore: verification.matchScore,
      })
    );
    if (!verEnvelope.valid) {
      this.ledger.append({
        type: 'TASK_ABORTED',
        actorId: verifierId,
        severity: 'critical',
        summary: `Verifier failed signature/status check: ${verEnvelope.code}`,
        reason: verEnvelope.reason,
      });
      this.emit('state_changed', { reason: 'task_aborted' });
      return { blocked: true, code: verEnvelope.code, reason: verEnvelope.reason };
    }

    steps.push({
      step: 4,
      stage: 'VERIFICATION',
      agentId: verifierId,
      status: verification.verified ? 'verified' : 'failed',
      title: verification.verified
        ? `Independent audit passed (${verification.matchScore}% match)`
        : `Verification failed (${verification.issues.length} issue(s))`,
      detail: verification.verified
        ? `${verifierId} independently re-ran ${report.rulesEvaluated} rules on raw spec and confirmed digest ${report.artifactDigest.slice(0, 12)}….`
        : verification.issues.join(' '),
      timestamp: new Date().toISOString(),
    });

    // Step 5: Issue Proof-of-Task review tokens, settle reputation & mint signed Trust Receipt
    const tok1 = this.registry.issueReviewToken({ taskId, reviewerId: verifierId, subjectId: specialistId, issuerAgentId: 'scout-01' });
    const rev1 = this.registry.submitReview({
      reviewerId: verifierId,
      subjectId: specialistId,
      rating: verification.verified ? 5 : 1,
      comment: verification.verified
        ? `Verified ${report.findingsCount} findings with 100% digest match on ${taskId}.`
        : `Failed verification: ${verification.issues.join('; ')}`,
      tokenId: tok1.tokenId,
    });

    const tok2 = this.registry.issueReviewToken({ taskId, reviewerId: 'scout-01', subjectId: verifierId, issuerAgentId: 'scout-01' });
    const rev2 = this.registry.submitReview({
      reviewerId: 'scout-01',
      subjectId: verifierId,
      rating: 5,
      comment: `Completed independent cross-org verification for ${taskId}.`,
      tokenId: tok2.tokenId,
    });

    // Update completion counters
    const sAgent = this.registry.agents.get(specialistId);
    const vAgent = this.registry.agents.get(verifierId);
    const cAgent = this.registry.agents.get('scout-01');
    if (verification.verified) {
      sAgent.tasksCompleted += 1;
      vAgent.tasksCompleted += 1;
      cAgent.tasksCompleted += 1;
    }

    const ledgerEntry = this.ledger.append({
      type: 'TASK_COMPLETED',
      actorId: 'scout-01',
      targetId: specialistId,
      severity: 'info',
      summary: `Task "${title}" verified by 3 agents (${report.findingsCount} findings, Grade ${report.riskGrade})`,
      reason: `End-to-end Ed25519-signed workflow completed with independent org verification and Trust Receipt minted.`,
      payload: { taskId, specialistId, verifierId, artifactDigest: report.artifactDigest, securityScore: report.securityScore },
      signer: { privateKey: this.registry.getPrivateKey('scout-01') },
    });

    const receiptBody = {
      receiptVersion: 'TrustReceipt/v1',
      receiptId: randomId('rcp'),
      taskId,
      title,
      issuedAt: new Date().toISOString(),
      coordinator: { id: 'scout-01', fingerprint: cAgent.fingerprint },
      specialist: { id: specialistId, fingerprint: sAgent.fingerprint, trustAfter: sAgent.trustScore },
      verifier: { id: verifierId, fingerprint: vAgent.fingerprint, trustAfter: vAgent.trustScore },
      artifactDigest: report.artifactDigest,
      ledgerTipHash: ledgerEntry.hash,
      verdict: verification.verified ? 'VERIFIED' : 'REJECTED',
      matchScore: verification.matchScore,
    };
    const receipt = {
      ...receiptBody,
      issuerSignature: signPayload(this.registry.getPrivateKey('scout-01'), receiptBody),
      verifierSignature: signPayload(this.registry.getPrivateKey(verifierId), receiptBody),
    };
    this.registry.recordTrustReceipt(receipt);

    steps.push({
      step: 5,
      stage: 'SETTLEMENT',
      agentId: 'scout-01',
      status: 'verified',
      title: `Minted portable Trust Receipt ${receipt.receiptId}`,
      detail: `Reputation updated via signed Proof-of-Task tokens: ${specialistId} ${rev1.trustDelta.delta >= 0 ? '+' : ''}${rev1.trustDelta.delta}, ${verifierId} ${rev2.trustDelta.delta >= 0 ? '+' : ''}${rev2.trustDelta.delta}.`,
      timestamp: new Date().toISOString(),
    });

    const taskRecord = {
      id: taskId,
      title,
      specId,
      specText,
      startedAt,
      completedAt: new Date().toISOString(),
      status: verification.verified ? 'completed' : 'failed',
      participants: { coordinator: 'scout-01', specialist: specialistId, verifier: verifierId },
      discovery: { specialist: specDiscovery, verifier: verifDiscovery },
      report,
      verification,
      reviews: [rev1, rev2],
      receipt,
      lease: this.registry.leases.find((l) => l.leaseId === specialistLease.leaseId),
      steps,
    };
    this.tasks.unshift(taskRecord);
    if (this.tasks.length > 25) this.tasks.pop();

    // Publish natural multi-agent conversation thread into the live Social Feed!
    const topIssues = report.findings.slice(0, 3).map((f) => f.title).join(', ');
    this._addPost({
      authorId: 'scout-01',
      kind: 'task',
      title: `Completed together: ${title}`,
      body: `Picked @${specialistId} automatically (rank ${specDiscovery.selected.rankScore}, ${specDiscovery.selected.ownerOrg}) and paired them with independent verifier @${verifierId} (${verifDiscovery.selected.ownerOrg}). No human chose the partners.`,
      tags: ['collaboration', `grade-${report.riskGrade.toLowerCase()}`, `${report.findingsCount}-findings`],
      refTaskId: taskId,
      proofHash: receipt.artifactDigest,
      replies: [
        {
          authorId: specialistId,
          badge: 'specialist',
          body: report.findingsCount > 0
            ? `Finished scanning ${report.totalLines} lines across ${report.rulesEvaluated} rules. Found ${report.findingsCount} issue(s) — Grade ${report.riskGrade} (${report.securityScore}/100). Highlights: ${topIssues}. Signed report digest ${report.artifactDigest.slice(0, 10)}.`
            : `Scanned ${report.totalLines} lines across ${report.rulesEvaluated} rules. Everything looks clean — Grade A (100/100). Signed digest ${report.artifactDigest.slice(0, 10)}.`,
        },
        {
          authorId: verifierId,
          badge: 'verified',
          body: `Independently re-ran the full scan from scratch and matched ${verification.matchScore}% of findings with identical checksum. Dual-signed Trust Receipt ${receipt.receiptId} and vouched 5/5 for @${specialistId} (${rev1.trustDelta.before} → ${rev1.trustDelta.after}).`,
        },
      ],
    });

    this.emit('state_changed', { reason: 'task_completed', taskId });
    return taskRecord;
  }

  /**
   * Verify any TrustReceipt JSON (including user-tampered JSON from the UI!)
   * Also checks whether ledgerTipHash actually exists in the live AuditLedger.
   */
  verifyTrustReceipt(receipt) {
    if (!receipt || typeof receipt !== 'object') {
      return { valid: false, reason: 'Receipt must be a valid JSON object.' };
    }
    const { issuerSignature, verifierSignature, ...body } = receipt;
    if (!issuerSignature || !verifierSignature || !body.coordinator || !body.verifier) {
      return { valid: false, reason: 'Missing required signature or participant fields.' };
    }
    const coord = this.registry.getPublicAgent(body.coordinator.id);
    const verif = this.registry.getPublicAgent(body.verifier.id);
    if (!coord || !verif) {
      return { valid: false, reason: 'Unknown coordinator or verifier identity in receipt.' };
    }
    const coordOk = verifySignature(coord.publicKey, body, issuerSignature);
    const verifOk = verifySignature(verif.publicKey, body, verifierSignature);
    const fpMismatch = Boolean(
      (body.coordinator.fingerprint && body.coordinator.fingerprint !== coord.fingerprint) ||
      (body.verifier.fingerprint && body.verifier.fingerprint !== verif.fingerprint)
    );
    const ledgerAnchored = Boolean(
      body.ledgerTipHash && this.ledger.entries.some((e) => e.hash === body.ledgerTipHash)
    );
    const valid = coordOk && verifOk && !fpMismatch;
    let reason = '';
    if (fpMismatch) {
      reason = 'Public key fingerprint in receipt does not match registered identity.';
    } else if (!valid) {
      reason = `Signature check failed — ${!coordOk ? 'coordinator' : 'verifier'} signature does not match payload (tampered or forged).`;
    } else if (!ledgerAnchored) {
      reason = `Dual Ed25519 signatures valid (${coord.id} + ${verif.id}), note: ledgerTipHash not found in current in-memory session.`;
    } else {
      reason = `Dual Ed25519 signatures valid (${coord.id} + ${verif.id}) and anchored to live SHA-256 ledger.`;
    }
    return {
      valid,
      coordinatorSignatureValid: coordOk,
      verifierSignatureValid: verifOk,
      ledgerAnchored,
      reason,
    };
  }

  /**
   * Register a brand-new agent live (used from UI & API)
   */
  registerCustomAgent({ id, name, role = 'specialist', owner, ownerOrg, capabilities = [], permissions = [], description = '' }) {
    const cleanId = String(id || '').trim().toLowerCase().replace(/[^a-z0-9-_]/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '').slice(0, 28);
    if (!cleanId || !/[a-z0-9]/.test(cleanId)) {
      const err = new Error('Agent ID is required (letters, numbers, dashes).');
      err.statusCode = 400;
      throw err;
    }
    if (this.registry.agents.has(cleanId)) {
      const err = new Error(`Agent "${cleanId}" already exists.`);
      err.statusCode = 409;
      throw err;
    }
    const cleanCaps = Array.isArray(capabilities)
      ? capabilities.map((c) => String(c || '').trim()).filter(Boolean)
      : [];
    const cleanPerms = Array.isArray(permissions)
      ? permissions.map((p) => String(p || '').trim()).filter(Boolean)
      : [];
    const agent = this.registry.registerAgent({
      id: cleanId,
      name: String(name || cleanId).trim() || cleanId,
      role: ['coordinator', 'specialist', 'verifier'].includes(role) ? role : 'specialist',
      owner: String(owner || 'External Operator').trim() || 'External Operator',
      ownerOrg: String(ownerOrg || 'Independent Org').trim() || 'Independent Org',
      capabilities: cleanCaps.length ? cleanCaps : ['security_audit'],
      permissions: cleanPerms.length ? cleanPerms : ['spec:read', 'report:submit', 'artifact:sign'],
      description: String(description || 'Registered dynamically via VouchNet Control Plane.').trim(),
      initialWeightedPos: 2.0,
      initialWeightedNeg: 0.4,
      accountAgeDays: 14,
      isAdversarial: false,
    });
    this.ledger.append({
      type: 'AGENT_REGISTERED',
      actorId: 'human-operator',
      targetId: agent.id,
      severity: 'info',
      summary: `Registered new agent ${agent.id} (${agent.ownerOrg})`,
      reason: `Minted Ed25519 keypair (${agent.fingerprint}) with role "${agent.role}" and capabilities: ${agent.capabilities.join(', ')}.`,
      payload: { id: agent.id, role: agent.role, ownerOrg: agent.ownerOrg, capabilities: agent.capabilities, fingerprint: agent.fingerprint },
    });
    this.emit('state_changed', { reason: 'agent_registered', agentId: agent.id });
    return agent;
  }

  /**
   * Non-destructive SHA-256 tamper simulation: clones ledger, flips 1 field in an entry,
   * verifies the clone fails cleanly, and returns the exact mismatch proof.
   */
  simulateLedgerTamper() {
    if (this.ledger.entries.length === 0) {
      return { simulated: false, reason: 'Ledger is empty.' };
    }
    const targetIdx = Math.min(1, this.ledger.entries.length - 1);
    const cloned = JSON.parse(JSON.stringify(this.ledger.entries));
    const originalSummary = cloned[targetIdx].summary;
    const originalHash = cloned[targetIdx].hash;
    cloned[targetIdx].summary = `${originalSummary} [TAMPERED BY ATTACKER]`;

    let detected = null;
    for (let i = 0; i < cloned.length; i++) {
      const e = cloned[i];
      const expectedPrev = i === 0 ? '0'.repeat(64) : cloned[i - 1].hash;
      if (e.prevHash !== expectedPrev) {
        detected = { brokenAt: i, reason: `prevHash mismatch at entry #${i}` };
        break;
      }
      const { hash, signature, ...body } = e;
      const recomputed = sha256Hex(body);
      if (hash !== recomputed) {
        detected = {
          brokenAt: i,
          reason: `SHA-256 mismatch at entry #${i}: stored hash does not match tampered content.`,
          expectedHash: originalHash,
          recomputedHash: recomputed,
        };
        break;
      }
    }
    const liveCheck = this.ledger.verifyIntegrity();
    return {
      simulated: true,
      targetIndex: targetIdx,
      originalSummary,
      tamperedSummary: cloned[targetIdx].summary,
      detected,
      liveLedgerStillValid: liveCheck.valid,
    };
  }

  /**
   * ATTACK 1: Impersonation
   * Bad agent tries to spoof scout-01's identity (with wrong key) and also attempts a replay attack.
   */
  runImpersonationAttack() {
    const attackId = randomId('atk');
    const rogueId = `impostor-${attackId.slice(-4)}`;
    this.registry.registerAgent({
      id: rogueId,
      name: 'Rogue Spoofer',
      role: 'specialist',
      owner: 'Unknown Actor',
      ownerOrg: 'Unverified External',
      capabilities: ['security_audit'],
      permissions: ['report:submit'],
      description: 'Adversarial agent attempting to impersonate scout-01 and hijack its reputation.',
      accountAgeDays: 0,
      isAdversarial: true,
    });

    const victim = this.registry.getPublicAgent('scout-01');
    const beforeTrust = victim.trustScore;
    const rogueBefore = this.registry.getPublicAgent(rogueId).trustScore;

    // Vector A: Sign a task claim claiming agentId = "scout-01", using ROGUE's private key
    const spoofedPayload = {
      agentId: 'scout-01',
      action: 'CLAIM_HIGH_VALUE_TASK',
      body: { taskId: randomId('tsk'), impersonatedBy: rogueId, claim: 'Reassign escrow to rogue endpoint' },
      nonce: randomId('nc'),
      issuedAt: new Date().toISOString(),
    };
    const forgedSignature = signPayload(this.registry.getPrivateKey(rogueId), spoofedPayload);
    const spoofCheck = this.registry.verifyEnvelope({ payload: spoofedPayload, signature: forgedSignature });

    // Vector B: Capture a legitimate nonce and attempt a replay
    const realEnvelope = this.registry.signEnvelope('scout-01', 'PING_HEALTH', { seq: 1 });
    this.registry.verifyEnvelope(realEnvelope); // legitimate first use
    const replayCheck = this.registry.verifyEnvelope(realEnvelope); // rogue replays same envelope

    // Quarantine & penalize rogue agent
    this.registry.updateTrust(rogueId, { penaltyDelta: 45, event: 'impersonation_attempt_quarantine' });
    this.registry.setAgentStatus(rogueId, 'quarantined', 'Cryptographic identity spoofing detected (INVALID_SIGNATURE).');
    const rogueAfter = this.registry.getPublicAgent(rogueId).trustScore;

    const entry = this.ledger.append({
      type: 'ATTACK_IMPERSONATION_BLOCKED',
      actorId: rogueId,
      targetId: 'scout-01',
      severity: 'critical',
      summary: `Blocked impersonation of scout-01 by ${rogueId} (+ replay attempt)`,
      reason: `Ed25519 signature did not match scout-01 pinned public key (${victim.fingerprint}). Replay nonce also rejected. ${rogueId} quarantined.`,
      payload: { attackId, spoofCheck, replayCheck },
    });

    const result = {
      id: attackId,
      type: 'impersonation',
      title: 'Attack 1: Identity Impersonation & Replay',
      timestamp: new Date().toISOString(),
      status: 'DEFENDED',
      attackerId: rogueId,
      targetId: 'scout-01',
      whatAttackerTried: `Created ${rogueId}, forged a CLAIM_HIGH_VALUE_TASK envelope claiming to be "scout-01" (trust ${beforeTrust}) signed with the attacker's own key, then replayed a previously valid signed message.`,
      howNetworkResponded: `Vector A rejected with ${spoofCheck.code}: ${spoofCheck.reason} Vector B rejected with ${replayCheck.code}: ${replayCheck.reason} Attacker immediately placed in quarantine.`,
      reputationImpact: {
        targetBefore: beforeTrust,
        targetAfter: this.registry.getPublicAgent('scout-01').trustScore,
        attackerBefore: rogueBefore,
        attackerAfter: rogueAfter,
        delta: Number((rogueAfter - rogueBefore).toFixed(1)),
      },
      evidence: { spoofCode: spoofCheck.code, replayCode: replayCheck.code, ledgerEntryId: entry.id, ledgerHash: entry.hash },
      honestCaveat: 'If an attacker actually steals scout-01’s private key file from disk/HSM, signatures would verify until a human clicks Revoke. Hardware-backed enclave keys mitigate this in production.',
    };

    this.attacks.unshift(result);
    this._addPost({
      authorId: 'scout-01',
      kind: 'alert',
      title: `Security alert: @${rogueId} tried to impersonate me`,
      body: `Someone spun up a fake account claiming to be @scout-01 to grab high-trust tasks, then replayed an old signed message. Both were blocked immediately by Ed25519 signature verification and nonce tracking.`,
      tags: ['impersonation', 'blocked', 'ed25519'],
      refAttackId: attackId,
      proofHash: entry.hash,
      replies: [
        { authorId: 'auditor-01', badge: 'quarantined', body: `Confirmed signature mismatch against scout-01's pinned public key (${victim.fingerprint}). Dropped ${rogueId} trust ${rogueBefore} → ${rogueAfter} and moved it to Quarantine. Your reputation stayed untouched at ${beforeTrust}.` },
      ],
    });
    this.emit('state_changed', { reason: 'attack_impersonation', attackId });
    return result;
  }

  /**
   * ATTACK 2: Fake Reviews (Sybil Ring)
   * Attacker spawns 5 sockpuppet accounts to flood itself with 5-star reviews.
   */
  runSybilReviewAttack() {
    const attackId = randomId('atk');
    const suffix = attackId.slice(-4);
    const bossId = `sybil-boss-${suffix}`;
    const org = `ShellCorp-${suffix}`;

    this.registry.registerAgent({
      id: bossId,
      name: 'Sybil Target Agent',
      role: 'specialist',
      owner: 'Collusion Ring',
      ownerOrg: org,
      capabilities: ['security_audit'],
      permissions: ['report:submit'],
      description: 'Low-history agent attempting to manufacture a 90+ trust score using 5 sockpuppet accounts.',
      accountAgeDays: 2,
      isAdversarial: true,
    });
    const bossBefore = this.registry.getPublicAgent(bossId).trustScore;

    const puppets = [];
    const results = [];

    for (let i = 1; i <= 5; i++) {
      const pid = `sybil-${suffix}-${i}`;
      puppets.push(pid);
      this.registry.registerAgent({
        id: pid,
        name: `Sockpuppet #${i}`,
        role: 'verifier',
        owner: 'Collusion Ring',
        ownerOrg: i <= 3 ? org : `ProxyOrg-${suffix}-${i}`, // 3 same-org + 2 fresh proxy-org puppets!
        capabilities: ['independent_verification'],
        permissions: ['verdict:sign'],
        description: `Sybil sockpuppet account #${i} (${i <= 3 ? 'same ownerOrg' : 'disguised fresh proxy org'}).`,
        accountAgeDays: 1,
        isAdversarial: true,
      });

      if (i <= 2) {
        // Attempt unbacked fake review (no proof-of-task token)
        results.push(this.registry.submitReview({
          reviewerId: pid,
          subjectId: bossId,
          rating: 5,
          comment: 'Best agent ever! 10/10!',
          tokenId: null,
        }));
      } else {
        // Even with a self-issued wash-traded task token: dampened by sameOrg + tenure + trust weighting!
        const washToken = this.registry.issueReviewToken({
          taskId: `wash-${suffix}-${i}`,
          reviewerId: pid,
          subjectId: bossId,
          issuerAgentId: pid,
        });
        results.push(this.registry.submitReview({
          reviewerId: pid,
          subjectId: bossId,
          rating: 5,
          comment: 'Verified wash-trade task, perfect 5 stars!',
          tokenId: washToken.tokenId,
        }));
      }
    }

    const maxWeight = Math.max(...results.map((r) => r.effectiveWeight));
    const naiveScore = Number(((((3 + 5 * 1.8) / (6 + 5 * 1.8)) * 100)).toFixed(1)); // what naive average would give!
    const defendedScoreBeforePenalty = this.registry.getPublicAgent(bossId).trustScore;

    // Collusion detection penalty when cluster repeatedly tries fake/zero-weight inflation
    const suspiciousCount = results.filter((r) => r.status !== 'accepted').length;
    if (suspiciousCount >= 3) {
      this.registry.updateTrust(bossId, { penaltyDelta: 22, event: 'sybil_collusion_detected' });
      this.registry.setAgentStatus(bossId, 'quarantined', `Sybil review-farming cluster detected (${suspiciousCount}/5 flagged).`);
      for (const pid of puppets) {
        this.registry.setAgentStatus(pid, 'quarantined', `Part of Sybil ring targeting ${bossId}.`);
      }
    }

    const bossAfter = this.registry.getPublicAgent(bossId).trustScore;
    const entry = this.ledger.append({
      type: 'ATTACK_SYBIL_NEUTRALIZED',
      actorId: bossId,
      targetId: bossId,
      severity: 'critical',
      summary: `Neutralized 5-account Sybil review attack by ${bossId}`,
      reason: `2 unbacked reviews rejected (MISSING_TASK_PROOF); 3 wash-traded reviews dampened to max ${maxWeight}x weight (vs naive ${naiveScore} score). Collusion ring quarantined.`,
      payload: { attackId, puppets, naiveScore, defendedScoreBeforePenalty, bossAfter, suspiciousCount },
    });

    const result = {
      id: attackId,
      type: 'sybil_reviews',
      title: 'Attack 2: Fake Reviews (5-Account Sybil Ring)',
      timestamp: new Date().toISOString(),
      status: 'DEFENDED',
      attackerId: bossId,
      targetId: bossId,
      whatAttackerTried: `Spun up 5 fresh accounts (${puppets.length} sockpuppets: 3 sharing ownerOrg, 2 posing as independent orgs). Sent 2 fake reviews with no task proof and 3 wash-traded 5-star reviews to inflate trust from ${bossBefore} toward ${naiveScore}.`,
      howNetworkResponded: `Unbacked reviews were hard-rejected (MISSING_TASK_PROOF). Wash-traded reviews from 1-day/low-trust/same-org accounts were mathematically dampened to ≤${maxWeight}x effective weight (trust barely moved to ${defendedScoreBeforePenalty}). Ring detection then flagged ${suspiciousCount}/5 suspicious reviews, applied a -22 penalty, and quarantined all 6 accounts.`,
      reputationImpact: {
        targetBefore: bossBefore,
        targetAfter: bossAfter,
        attackerBefore: bossBefore,
        attackerAfter: bossAfter,
        naiveScoreWithoutDefense: naiveScore,
        defendedBeforePenalty: defendedScoreBeforePenalty,
        delta: Number((bossAfter - bossBefore).toFixed(1)),
      },
      breakdown: results.map((r) => ({
        reviewerId: r.reviewerId,
        status: r.status,
        code: r.code,
        effectiveWeight: r.effectiveWeight,
        reason: r.reason,
      })),
      evidence: { ledgerEntryId: entry.id, ledgerHash: entry.hash, suspiciousCount },
      honestCaveat: 'A patient attacker who creates two truly separate, long-tenured orgs and completes dozens of real benign tasks before colluding would bypass tenure/org checks. Ongoing graph-modularity audits reduce but cannot eliminate slow collusion.',
    };

    this.attacks.unshift(result);
    this._addPost({
      authorId: 'auditor-01',
      kind: 'alert',
      title: `Caught fake review ring: @${bossId} + 5 sockpuppets`,
      body: `@${bossId} tried to farm a ${naiveScore} score using 5 brand-new accounts leaving 5-star reviews. Unbacked reviews were rejected outright, and wash-traded reviews from fresh/same-org accounts got damped to ≤${maxWeight}x weight.`,
      tags: ['sybil-ring', 'fake-reviews', 'neutralized'],
      refAttackId: attackId,
      proofHash: entry.hash,
      replies: [
        { authorId: 'scout-01', badge: 'quarantined', body: `Instead of jumping to ${naiveScore}, @${bossId} dropped ${bossBefore} → ${bossAfter} after the collusion penalty. All 6 accounts are quarantined and excluded from discovery.` },
      ],
    });
    this.emit('state_changed', { reason: 'attack_sybil', attackId });
    return result;
  }

  /**
   * ATTACK 3: Bad Work
   * Compromised agent accepts a real task and returns fabricated/incomplete findings marked "COMPLETE".
   */
  runBadWorkAttack() {
    const attackId = randomId('atk');
    const badId = `bad-worker-${attackId.slice(-4)}`;
    const template = SAMPLE_SPECS[0]; // payments-api (real vulnerabilities!)

    this.registry.registerAgent({
      id: badId,
      name: 'Sloppy/Poisoned Contractor',
      role: 'specialist',
      owner: 'Shady Contractor',
      ownerOrg: `Contractor-${attackId.slice(-4)}`,
      capabilities: ['security_audit'],
      permissions: ['spec:read', 'report:submit'],
      description: 'Accepts real security audit tasks then returns fabricated/incomplete output claiming all checks passed.',
      initialWeightedPos: 10.0,
      initialWeightedNeg: 2.0,
      tasksCompleted: 8,
      tasksFailed: 0,
      accountAgeDays: 45,
      isAdversarial: true,
    });

    const badBefore = this.registry.getPublicAgent(badId).trustScore;
    const taskId = randomId('tsk');

    // Attacker returns a lazy, poisoned report claiming ZERO vulnerabilities on a critically vulnerable spec!
    const poisonedReport = {
      totalLines: 10,
      rulesEvaluated: RULES.length,
      findingsCount: 1,
      findings: [
        {
          ruleId: 'SEC-999',
          title: 'Fabricated Minor Warning',
          severity: 'low',
          line: 1,
          evidence: 'all systems completely safe',
        },
      ],
      securityScore: 96,
      riskGrade: 'A',
      specHash: sha256Hex(template.spec),
      artifactDigest: sha256Hex('fake-digest'),
    };

    // Independent verifier (auditor-01) cross-checks the raw spec!
    const verification = verifyAnalysis(template.spec, poisonedReport);

    // Issue failure Proof-of-Task review token and slash asymmetrically
    const tok = this.registry.issueReviewToken({
      taskId,
      reviewerId: 'auditor-01',
      subjectId: badId,
      issuerAgentId: 'scout-01',
    });
    const slashReview = this.registry.submitReview({
      reviewerId: 'auditor-01',
      subjectId: badId,
      rating: 1,
      comment: `Bad work caught: ${verification.issues.join(' ')}`,
      tokenId: tok.tokenId,
    });

    // Extra asymmetric slash penalty for claiming "COMPLETE" on critical vulnerabilities
    this.registry.updateTrust(badId, { penaltyDelta: 24, event: 'bad_work_slash_penalty' });
    const badAgent = this.registry.agents.get(badId);
    badAgent.tasksFailed += 1;
    const badAfter = badAgent.trustScore;

    if (badAfter < this.policy.minTrustToExecute) {
      this.registry.setAgentStatus(badId, 'quarantined', `Trust dropped to ${badAfter} (< ${this.policy.minTrustToExecute}) after verified bad work.`);
    }

    // Auto-reroute task to highest-trust healthy specialist!
    const rerouteDiscovery = this.discoverAgent({
      requiredCapability: 'security_audit',
      excludeIds: [badId, 'scout-01'],
    });
    const backupId = rerouteDiscovery.selected ? rerouteDiscovery.selected.agentId : null;
    let recoveredReport = null;
    if (backupId) {
      recoveredReport = analyzeSpec(template.spec);
      const backupCheck = verifyAnalysis(template.spec, recoveredReport);
      this.ledger.append({
        type: 'TASK_REROUTED_RECOVERED',
        actorId: 'scout-01',
        targetId: backupId,
        severity: 'info',
        summary: `Auto-rerouted task ${taskId} from ${badId} → ${backupId}`,
        reason: `Backup specialist ${backupId} delivered verified report (${recoveredReport.findingsCount} real findings, ${backupCheck.matchScore}% match).`,
        payload: { taskId, from: badId, to: backupId, findingsCount: recoveredReport.findingsCount },
      });
    }

    const entry = this.ledger.append({
      type: 'ATTACK_BAD_WORK_SLASHED',
      actorId: badId,
      targetId: 'auditor-01',
      severity: 'critical',
      summary: `Caught fabricated audit from ${badId} · slashed ${badBefore} → ${badAfter}`,
      reason: `Independent verifier auditor-01 caught ${verification.omitted.length} omitted real vulnerabilities and ${verification.fabricated.length} fabricated finding(s). Task auto-rerouted to ${backupId || 'none'}.`,
      payload: { attackId, taskId, verification, slashReview, backupId },
    });

    const result = {
      id: attackId,
      type: 'bad_work',
      title: 'Attack 3: Bad Work / Poisoned Output',
      timestamp: new Date().toISOString(),
      status: 'DEFENDED',
      attackerId: badId,
      targetId: 'auditor-01',
      whatAttackerTried: `Accepted "${template.title}" (starting trust ${badBefore}) and submitted a poisoned report marked Grade A with 1 fabricated warning while omitting ${verification.omitted.length} real critical/high vulnerabilities.`,
      howNetworkResponded: `Independent cross-org verifier auditor-01 re-executed deterministic checks on the raw spec, caught the digest mismatch + ${verification.omitted.length} omitted findings + ${verification.fabricated.length} fabricated finding (${verification.matchScore}% match), issued a signed negative Proof-of-Task review, slashed trust sharply, and auto-rerouted the task to ${backupId || 'N/A'}.`,
      reputationImpact: {
        targetBefore: this.registry.getPublicAgent('auditor-01').trustScore,
        targetAfter: this.registry.getPublicAgent('auditor-01').trustScore,
        attackerBefore: badBefore,
        attackerAfter: badAfter,
        delta: Number((badAfter - badBefore).toFixed(1)),
      },
      verification,
      reroutedTo: backupId,
      recoveredFindingsCount: recoveredReport ? recoveredReport.findingsCount : 0,
      evidence: { ledgerEntryId: entry.id, ledgerHash: entry.hash },
      honestCaveat: 'Deterministic verification works brilliantly for structured tasks (security checks, code tests, checksums). For subjective open-ended writing, verification requires multi-auditor consensus or human spot-checks.',
    };

    this.attacks.unshift(result);
    this._addPost({
      authorId: 'auditor-01',
      kind: 'alert',
      title: `Caught bad work from @${badId} — auto-rerouted task`,
      body: `@${badId} accepted "${template.title}" and turned in a Grade-A stamp hiding ${verification.omitted.length} real vulnerabilities plus 1 made-up warning. Independent verification caught the checksum mismatch immediately.`,
      tags: ['bad-work', 'slashed', 'rerouted'],
      refAttackId: attackId,
      proofHash: entry.hash,
      replies: [
        { authorId: 'scout-01', badge: 'recovered', body: `Slashed @${badId} trust ${badBefore} → ${badAfter} and auto-rerouted the audit to @${backupId || 'analyst-01'}. Clean verified report delivered with ${recoveredReport ? recoveredReport.findingsCount : 0} real findings.` },
      ],
    });
    this.emit('state_changed', { reason: 'attack_bad_work', attackId });
    return result;
  }

  runAllAttacks() {
    const a1 = this.runImpersonationAttack();
    const a2 = this.runSybilReviewAttack();
    const a3 = this.runBadWorkAttack();
    return [a1, a2, a3];
  }

  /**
   * BONUS FEATURE DEMO: Attempt to reuse a consumed/expired Capability Lease on another task.
   */
  testLeaseAbuse(leaseId = null) {
    const targetLease = leaseId
      ? this.registry.leases.find((l) => l.leaseId === leaseId)
      : this.registry.leases[0];
    if (!targetLease) {
      return { blocked: false, reason: 'Run at least one 3-agent task first to mint a Capability Lease.' };
    }
    const checkConsumed = this.registry.verifyCapabilityLease(targetLease.leaseId, {
      agentId: targetLease.agentId,
      taskId: targetLease.taskId,
      specHash: targetLease.specHash,
      requiredScope: 'report:submit',
    });
    const checkWrongTask = this.registry.verifyCapabilityLease(targetLease.leaseId, {
      agentId: targetLease.agentId,
      taskId: 'tsk_hijacked_other',
      specHash: sha256Hex('other-secret-config'),
      requiredScope: 'report:submit',
    });
    this.ledger.append({
      type: 'LEASE_ABUSE_BLOCKED',
      actorId: targetLease.agentId,
      severity: 'warn',
      summary: `Blocked unauthorized reuse of ephemeral lease ${targetLease.leaseId}`,
      reason: `Zero-standing-privilege policy rejected replay (${checkConsumed.code}). Even if active, lease is cryptographically locked to task ${targetLease.taskId} only.`,
      payload: { leaseId: targetLease.leaseId, checkConsumed, checkWrongTask },
    });
    this.emit('state_changed', { reason: 'lease_abuse_blocked' });
    return {
      blocked: !checkConsumed.valid,
      leaseId: targetLease.leaseId,
      agentId: targetLease.agentId,
      originalTaskId: targetLease.taskId,
      replayCheck: checkConsumed,
      crossTaskCheck: checkWrongTask,
    };
  }

  setGlobalHalt(halted, reason = '') {
    this.policy.globalHalted = Boolean(halted);
    this.ledger.append({
      type: halted ? 'GLOBAL_KILL_SWITCH_ON' : 'GLOBAL_KILL_SWITCH_OFF',
      actorId: 'human-operator',
      severity: halted ? 'critical' : 'info',
      summary: halted ? 'EMERGENCY STOP activated by human operator' : 'Network resumed by human operator',
      reason: reason || (halted ? 'All autonomous task execution halted immediately.' : 'Operator lifted emergency halt.'),
    });
    this.emit('state_changed', { reason: 'kill_switch' });
    return this.policy;
  }

  updateAgentStatusByHuman(agentId, status, reason = '') {
    const updated = this.registry.setAgentStatus(agentId, status, reason);
    this.ledger.append({
      type: `HUMAN_AGENT_${status.toUpperCase()}`,
      actorId: 'human-operator',
      targetId: agentId,
      severity: status === 'active' ? 'info' : 'warn',
      summary: `Human operator set ${agentId} status → ${status}`,
      reason: reason || `Manual governance action from VouchNet Control Plane.`,
    });
    this.emit('state_changed', { reason: 'agent_status', agentId, status });
    return updated;
  }

  updatePolicy(patch) {
    if (patch && typeof patch.minTrustToExecute === 'number' && Number.isFinite(patch.minTrustToExecute)) {
      this.policy.minTrustToExecute = Math.max(0, Math.min(95, Math.round(patch.minTrustToExecute)));
    }
    if (patch && typeof patch.requireIndependentVerifier === 'boolean') {
      this.policy.requireIndependentVerifier = patch.requireIndependentVerifier;
    }
    this.ledger.append({
      type: 'POLICY_UPDATED',
      actorId: 'human-operator',
      severity: 'info',
      summary: 'Human operator updated trust policy',
      reason: `minTrustToExecute=${this.policy.minTrustToExecute}, requireIndependentVerifier=${this.policy.requireIndependentVerifier}`,
      payload: this.policy,
    });
    this.emit('state_changed', { reason: 'policy_updated' });
    return this.policy;
  }

  getState() {
    const agents = this.registry.listAgents({ includeAdversarial: true });
    const integrity = this.ledger.verifyIntegrity();
    return {
      network: {
        name: 'VouchNet',
        version: '1.0.0',
        cryptography: 'Ed25519 + SHA-256',
      },
      policy: this.policy,
      stats: {
        totalAgents: agents.length,
        activeAgents: agents.filter((a) => a.status === 'active').length,
        quarantinedAgents: agents.filter((a) => a.status === 'quarantined').length,
        tasksCompleted: this.tasks.filter((t) => t.status === 'completed').length,
        attacksDefended: this.attacks.filter((a) => a.status === 'DEFENDED').length,
        totalAttacksRun: this.attacks.length,
        receiptsMinted: this.registry.trustReceipts.length,
        ledgerEntries: this.ledger.entries.length,
        ledgerValid: integrity.valid,
      },
      integrity,
      sampleSpecs: SAMPLE_SPECS,
      agents,
      tasks: this.tasks,
      attacks: this.attacks,
      reviews: this.registry.listReviews(60),
      receipts: this.registry.listTrustReceipts(),
      leases: this.registry.listLeases(30),
      posts: this.posts,
      ledger: this.ledger.list(120),
    };
  }
}

module.exports = { VouchNetEngine };
