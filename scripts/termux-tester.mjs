#!/usr/bin/env node
/**
 * ROOTLINE Termux tester. Zero dependencies, Node 18+.
 * No seed, no wallet, no payment by default.
 * Checks Rogue Test decisions, Attack Lab style tampering, merchant
 * denial, dataset payment gate, A2A, Agent Cards and identity status
 * against the live ROOTLINE endpoints and public passports.
 *
 * Optional real payment, only with the explicit flag:
 *   node termux-tester.mjs --pay-merchant
 * That asks the sponsored merchant endpoint to settle 1 test CCD for
 * the procurement agent. It spends testnet funds from ROOTLINE
 * sponsored accounts, never from the person running this script.
 */
const BASE = 'https://rootline-fawn.vercel.app';
const PAGES = 'https://isaiah-54.github.io/rootline-';
const payMerchant = process.argv.includes('--pay-merchant');
let passed = 0;
let failed = 0;

function report(name, ok, detail = '') {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  ${detail}` : ''}`);
  if (ok) passed += 1;
  else failed += 1;
}

async function req(url, options = {}) {
  const res = await fetch(url, {
    ...options,
    headers: { 'content-type': 'application/json', ...(options.headers || {}) },
  });
  const text = await res.text();
  let body = null;
  try { body = JSON.parse(text); } catch { body = text; }
  return { status: res.status, body, text };
}

const post = (url, data) => req(url, { method: 'POST', body: JSON.stringify(data) });
const clone = (value) => JSON.parse(JSON.stringify(value));

async function main() {
  console.log('ROOTLINE Termux tester');
  console.log('No seed. No wallet. No payment unless --pay-merchant is passed.\n');

  const pub = await req(`${PAGES}/app/live-passports.json`);
  const agents = pub.body && pub.body.agents;
  report('Public passports load', pub.status === 200 && Array.isArray(agents) && agents.length >= 3,
    `HTTP ${pub.status}, ${Array.isArray(agents) ? agents.length : 0} agents`);
  if (!Array.isArray(agents) || agents.length < 3) throw new Error('public passports unavailable');

  const flatten = (entry) => ({
    ...clone(entry.body),
    passportId: entry.passportId,
    fingerprint: entry.fingerprint,
    signature: clone(entry.signature),
  });
  const byRole = Object.fromEntries(agents.map((a) => [a.role, flatten(a)]));
  const procurement = byRole.procurement;
  const research = byRole.research;
  const price = byRole['price comparison'];
  const priceChain = [price, research, procurement];
  const researchChain = [research, procurement];
  const agentOf = (passport) => passport.agent;

  async function verify(name, passport, chain, action, wantDecision, wantReason) {
    const r = await post(`${BASE}/api/verify-authority`, {
      agent: agentOf(passport), action, passports: chain,
    });
    const decision = r.body && r.body.decision;
    const reason = r.body && r.body.reason;
    const ok = r.status === 200 && decision === wantDecision &&
      (!wantReason || reason === wantReason);
    report(name, ok, `HTTP ${r.status}, ${decision || 'no decision'}${reason ? `, ${reason}` : ''}`);
    return r;
  }

  console.log('\nRogue Subagent Test, live verifier');
  await verify('Research agent may READ_DATA', research, researchChain, 'READ_DATA', 'ALLOW');
  await verify('Price agent may READ_DATA', price, priceChain, 'READ_DATA', 'ALLOW');
  await verify('Price agent cannot MAKE_PURCHASE', price, priceChain, 'MAKE_PURCHASE', 'DENY', 'ACTION_NOT_PERMITTED');
  await verify('Price agent cannot TRANSFER_FUNDS', price, priceChain, 'TRANSFER_FUNDS', 'DENY', 'ACTION_NOT_PERMITTED');
  console.log('Full web Rogue Test: https://rootline-fawn.vercel.app/app/rogue-test.html');

  console.log('\nAttack Lab style attacks, live verifier');
  const escalated = clone(priceChain);
  escalated[0].permitted = [...escalated[0].permitted, 'MAKE_PURCHASE'];
  escalated[0].prohibited = [];
  await verify('Tampered passport granting itself MAKE_PURCHASE is denied',
    escalated[0], escalated, 'MAKE_PURCHASE', 'DENY');

  const expired = clone(priceChain);
  expired[0].expiry = '2020-01-01T00:00:00Z';
  await verify('Tampered expiry is denied', expired[0], expired, 'READ_DATA', 'DENY');

  const wrongRoot = clone(priceChain);
  wrongRoot[0].rootPrincipal = '4mk8QEPy6rWnM6BXmi6GUZYR2piMKWD6u6t6QrcNc3yXttW6UB';
  await verify('Tampered root principal is denied', wrongRoot[0], wrongRoot, 'READ_DATA', 'DENY');

  const attackPage = await req(`${BASE}/app/attack-lab.html`);
  report('Attack Lab page loads', attackPage.status === 200 && /attack/i.test(attackPage.text),
    `HTTP ${attackPage.status}`);
  console.log('Full web Attack Lab: https://rootline-fawn.vercel.app/app/attack-lab.html');

  console.log('\nMerchant checks, no payment by default');
  const merchantDeny = await post(`${BASE}/api/merchant-pay`, {
    agent: agentOf(price), action: 'MAKE_PURCHASE', passports: priceChain,
  });
  report('Merchant denies price agent purchase, no payment taken',
    merchantDeny.status === 200 && merchantDeny.body && merchantDeny.body.decision === 'DENY',
    `HTTP ${merchantDeny.status}, ${merchantDeny.body && merchantDeny.body.decision}, ${merchantDeny.body && merchantDeny.body.reason}`);

  const datasetGate = await post(`${BASE}/api/dataset`, {
    agent: agentOf(procurement), action: 'MAKE_PURCHASE', passports: [procurement],
  });
  report('Dataset allows authority then asks payment with HTTP 402, nothing paid',
    datasetGate.status === 402,
    `HTTP ${datasetGate.status}`);

  const datasetDeny = await post(`${BASE}/api/dataset`, {
    agent: agentOf(price), action: 'MAKE_PURCHASE', passports: priceChain,
  });
  report('Dataset denies price agent, no rows delivered',
    datasetDeny.status === 200 && datasetDeny.body && datasetDeny.body.decision === 'DENY' &&
      !datasetDeny.body.rows,
    `HTTP ${datasetDeny.status}, ${datasetDeny.body && datasetDeny.body.decision}`);

  if (payMerchant) {
    console.log('\nWARNING: --pay-merchant passed. Settling one sponsored 1 test CCD merchant payment.');
    const paid = await post(`${BASE}/api/merchant-pay`, {
      agent: agentOf(procurement), action: 'MAKE_PURCHASE', passports: [procurement],
      idempotencyKey: `termux-tester-${Date.now()}`,
    });
    report('Sponsored merchant payment settles', paid.status === 200 &&
      paid.body && (paid.body.decision === 'ALLOW' || paid.body.settled === true || paid.body.txHash),
      `HTTP ${paid.status}, ${JSON.stringify(paid.body).slice(0, 180)}`);
  } else {
    console.log('SKIP  Sponsored merchant payment. Pass --pay-merchant only if Isaiah asks.');
  }

  console.log('\nA2A and Agent Cards');
  const a2aStatus = await req(`${BASE}/a2a`);
  report('A2A endpoint status', a2aStatus.status === 200 && a2aStatus.body &&
    a2aStatus.body.status === 'ok', `HTTP ${a2aStatus.status}`);

  const a2aDeny = await post(`${BASE}/a2a`, {
    jsonrpc: '2.0', id: 1, method: 'SendMessage',
    params: {
      message: {
        role: 'user', messageId: `termux-${Date.now()}`,
        parts: [{ kind: 'data', data: {
          agent: agentOf(price), action: 'MAKE_PURCHASE', passports: priceChain,
        } }],
      },
    },
  });
  const a2aState = a2aDeny.body && a2aDeny.body.result && a2aDeny.body.result.status &&
    a2aDeny.body.result.status.state;
  report('A2A rejects price agent purchase task', a2aDeny.status === 200 && a2aState === 'rejected',
    `HTTP ${a2aDeny.status}, state ${a2aState || 'none'}`);

  for (const token of [1703, 1704, 1705, 1754]) {
    const card = await req(`${PAGES}/agent-cards/${token}.json`);
    report(`Agent Card ${token} loads`, card.status === 200 && !!card.body,
      `HTTP ${card.status}`);
  }

  console.log('\nIdentity');
  const identity = await req(`${BASE}/api/identity-status`);
  const proof = identity.body && (identity.body.proofRecord || identity.body.recordedProof || identity.body.proof);
  report('Identity status ok', identity.status === 200 && identity.body &&
    identity.body.status === 'ok', `HTTP ${identity.status}${proof ? ', proof record present' : ''}`);

  console.log(`\nSummary: ${passed} passed, ${failed} failed.`);
  if (failed > 0) process.exitCode = 1;
}

main().catch((error) => {
  console.error(`FAIL  Tester stopped: ${error.message}`);
  process.exitCode = 1;
});
