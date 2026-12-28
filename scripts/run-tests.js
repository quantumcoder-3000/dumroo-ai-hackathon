const assert = require('assert');
const { VouchNetEngine } = require('../src/engine');

const engine = new VouchNetEngine();
const mode = process.argv[2] || 'all';

function divider(title) {
  console.log(`\n── ${title} ${'─'.repeat(Math.max(4, 62 - title.length))}`);
}

if (mode === 'attacks') {
  divider('Running All 3 Adversarial Attacks on VouchNet');
  const results = engine.runAllAttacks();
  for (const r of results) {
    console.log(`\n[${r.status}] ${r.title}`);
    console.log(`  Attempt:  ${r.whatAttackerTried}`);
    console.log(`  Response: ${r.howNetworkResponded}`);
    console.log(`  Rep Δ:    ${r.reputationImpact.attackerBefore} → ${r.reputationImpact.attackerAfter} (${r.reputationImpact.delta})`);
    console.log(`  Caveat:   ${r.honestCaveat}`);
  }
  const integrity = engine.ledger.verifyIntegrity();
  console.log(`\nLedger integrity: ${integrity.valid ? 'VALID' : 'BROKEN'} (${integrity.count} entries, tip ${integrity.tipHash.slice(0, 16)}…)\n`);
  process.exit(0);
}

// Full verification suite
divider('1. Autonomous Discovery & 3-Agent Collaborative Task');
const task = engine.runCollaborativeTask({ specId: 'payments-api' });
assert.strictEqual(task.status, 'completed', 'Task should complete');
assert.strictEqual(task.participants.coordinator, 'scout-01');
assert.strictEqual(task.participants.specialist, 'analyst-01');
assert.strictEqual(task.participants.verifier, 'auditor-01');
assert.ok(task.report.findingsCount >= 5, 'Should detect real vulnerabilities in payments-api spec');
assert.strictEqual(task.verification.verified, true, 'Independent verifier should confirm 100% match');
console.log(`PASS · Task ${task.id}: ${task.participants.coordinator} → ${task.participants.specialist} → ${task.participants.verifier}`);
console.log(`     · Found ${task.report.findingsCount} real issues (Grade ${task.report.riskGrade}), minted TrustReceipt ${task.receipt.receiptId}`);

divider('2. Portable Trust Receipt Verification & Tamper Detection');
const goodReceipt = engine.verifyTrustReceipt(task.receipt);
assert.strictEqual(goodReceipt.valid, true, 'Original receipt should verify');
const tampered = { ...task.receipt, verdict: 'FORGED_OK' };
const badReceipt = engine.verifyTrustReceipt(tampered);
assert.strictEqual(badReceipt.valid, false, 'Tampered receipt must fail verification');
console.log(`PASS · Authentic receipt verified; tampered receipt rejected (${badReceipt.reason})`);

divider('3. Attack 1 — Identity Impersonation & Replay');
const a1 = engine.runImpersonationAttack();
assert.strictEqual(a1.status, 'DEFENDED');
assert.strictEqual(a1.evidence.spoofCode, 'INVALID_SIGNATURE');
assert.strictEqual(a1.evidence.replayCode, 'REPLAY_DETECTED');
console.log(`PASS · Spoof=${a1.evidence.spoofCode}, Replay=${a1.evidence.replayCode}, Attacker rep ${a1.reputationImpact.attackerBefore} → ${a1.reputationImpact.attackerAfter}`);

divider('4. Attack 2 — Fake Reviews (5-Account Sybil Ring)');
const a2 = engine.runSybilReviewAttack();
assert.strictEqual(a2.status, 'DEFENDED');
assert.ok(a2.reputationImpact.attackerAfter < a2.reputationImpact.attackerBefore, 'Sybil ring should lose trust after collusion detection');
console.log(`PASS · Naive score would be ${a2.reputationImpact.naiveScoreWithoutDefense}; defended score dropped ${a2.reputationImpact.attackerBefore} → ${a2.reputationImpact.attackerAfter}`);

divider('5. Attack 3 — Bad Work / Poisoned Output & Auto-Reroute');
const a3 = engine.runBadWorkAttack();
assert.strictEqual(a3.status, 'DEFENDED');
assert.strictEqual(a3.verification.verified, false);
assert.ok(a3.reputationImpact.attackerAfter < engine.policy.minTrustToExecute, 'Bad worker should be slashed below minTrustToExecute threshold');
assert.strictEqual(engine.registry.getPublicAgent(a3.attackerId).status, 'quarantined', 'Bad worker should be auto-quarantined');
assert.strictEqual(a3.reroutedTo, 'analyst-01', 'Task should auto-reroute to trusted analyst-01');
console.log(`PASS · Caught ${a3.verification.omitted.length} omitted + ${a3.verification.fabricated.length} fabricated; slashed ${a3.reputationImpact.attackerBefore} → ${a3.reputationImpact.attackerAfter}; rerouted → ${a3.reroutedTo}`);

divider('6. Human Control — Global Emergency Kill Switch');
engine.setGlobalHalt(true, 'Test emergency stop');
const haltedRun = engine.runCollaborativeTask({ specId: 'clean-vault' });
assert.strictEqual(haltedRun.blocked, true);
assert.strictEqual(haltedRun.code, 'GLOBAL_HALT');
engine.setGlobalHalt(false, 'Resume after test');
console.log('PASS · Kill switch blocked task execution immediately and resumed cleanly');

divider('7. Audit Ledger SHA-256 Hash-Chain Integrity & Tamper Sim');
const integrity = engine.ledger.verifyIntegrity();
assert.strictEqual(integrity.valid, true, 'Ledger chain must be valid');
const sim = engine.simulateLedgerTamper();
assert.strictEqual(sim.simulated, true);
assert.strictEqual(sim.liveLedgerStillValid, true, 'Tamper sim must be non-destructive');
assert.ok(sim.detected && sim.detected.brokenAt >= 0, 'Tamper sim must detect modified entry');
console.log(`PASS · Verified ${integrity.count} chained entries; tamper sim caught entry #${sim.detected.brokenAt}`);

divider('8. Dynamic Agent Registration & Enriched Rules');
const newAgent = engine.registerCustomAgent({
  id: 'sentinel-03',
  name: 'Sentinel Edge',
  role: 'specialist',
  owner: 'Priya Nair',
  ownerOrg: 'Meridian Sec',
  capabilities: ['security_audit'],
});
assert.ok(newAgent.fingerprint, 'New agent should receive Ed25519 fingerprint');
const evalTask = engine.runCollaborativeTask({
  customTitle: 'Dynamic Eval Check',
  customSpec: 'handler: eval(req.body.code)\ntoken: "super_secret_bearer_token_12345"',
});
assert.ok(evalTask.report.findings.some((f) => f.ruleId === 'SEC-008'), 'Should detect SEC-008 eval()');
assert.ok(evalTask.report.findings.some((f) => f.ruleId === 'SEC-009'), 'Should detect SEC-009 token leak');
console.log(`PASS · Registered ${newAgent.id} (${newAgent.fingerprint}); caught SEC-008 & SEC-009 live`);

divider('9. Social Network Feed, Operator Replies & Vouches');
const post = engine.addOperatorPost({ body: 'Welcome to VouchNet — please prioritize Payments API audits today.' });
engine.addFeedReply({ postId: post.id, body: 'Acknowledged — monitoring incoming tasks.', authorId: 'scout-01' });
engine.reactToPost({ postId: post.id, type: 'helpful' });
const vouch = engine.humanVouchAgent('analyst-02');
assert.ok(engine.posts.length >= 6, 'Feed should contain starter posts + task/attack threads + operator post/vouch');
assert.ok(vouch.delta.after > vouch.delta.before, 'Operator vouch should increase trust score');
console.log(`PASS · Feed active (${engine.posts.length} threads); vouched analyst-02 ${vouch.delta.before} → ${vouch.delta.after}`);

divider('10. Ephemeral Capability Lease (Zero-Standing-Privilege)');
assert.ok(task.lease && task.lease.status === 'consumed', 'Task lease should be auto-consumed after completion');
const abuse = engine.testLeaseAbuse(task.lease.leaseId);
assert.strictEqual(abuse.blocked, true, 'Reusing a consumed lease must be blocked');
assert.strictEqual(abuse.replayCheck.code, 'LEASE_CONSUMED');
console.log(`PASS · Lease ${task.lease.leaseId} auto-revoked; reuse blocked (${abuse.replayCheck.code})`);

divider('11. Real-Time Agent Auto-Reply & Kill Switch Respect');
const liveReply = engine._buildSmartReply('status');
assert.ok(liveReply.body.includes('core agents active'), 'Agents should answer status with real live data');
const autoScan = engine._buildSmartReply('auth: false\ndebug: true');
assert.ok(Boolean(autoScan.runScanSpec), 'Pasting config lines should trigger live 3-agent scan');
console.log(`PASS · Live reply engine active (${liveReply.agentId} answers status; config snippets auto-trigger 3-agent audit)`);

divider('12. Edge-Case Hardening & Regression Checks');
const prevFloor = engine.policy.minTrustToExecute;
engine.updatePolicy({ minTrustToExecute: NaN });
assert.strictEqual(engine.policy.minTrustToExecute, prevFloor, 'NaN policy floor must be ignored');
engine.updatePolicy({ minTrustToExecute: Infinity });
assert.strictEqual(engine.policy.minTrustToExecute, prevFloor, 'Infinity policy floor must be ignored');
assert.throws(() => engine.registerCustomAgent({ id: '!!!', name: 'Bad ID' }), /Agent ID is required/, 'Punctuation-only ID must be rejected');
const unknownRev = engine.registry.submitReview({ reviewerId: 'ghost-1', subjectId: 'scout-01', rating: 5, comment: 'x' });
assert.ok(unknownRev.trustDelta && unknownRev.trustDelta.delta === 0, 'Unknown reviewer return must include trustDelta');
const badFp = engine.verifyTrustReceipt({ ...task.receipt, coordinator: { ...task.receipt.coordinator, fingerprint: 'deadbeefdeadbeef' } });
assert.strictEqual(badFp.valid, false, 'Receipt with mismatched key fingerprint must fail verification');
const freshEngine = new VouchNetEngine();
const noLeaseResult = freshEngine.testLeaseAbuse();
assert.strictEqual(noLeaseResult.blocked, false, 'testLeaseAbuse with no leases should return gracefully');
console.log('PASS · Policy NaN guard, ID validation, unknown-review trustDelta, fingerprint check & empty-lease handling verified');

console.log('\nALL 12 CHECKS PASSED.\n');
