/**
 * Regression: anyone live run step 1 failed in a real wallet with
 * "A.mod is not a function" and nothing was submitted (tester account
 * nonce stayed 1). The Browser Wallet path passed plain JSON shapes
 * (amount string, numeric address index, hex message, numeric energy)
 * where the extension expects SDK typed values, and the WalletConnect
 * request carried a nonstandard expiry field the upstream Concordium
 * connector does not send.
 */
import { describe, test, expect } from 'vitest';
import { readFileSync } from 'node:fs';

import { existsSync } from 'node:fs';
const candidates = ['../index.html', '../../index.html'].map((p) => new URL(p, import.meta.url));
const html = readFileSync(candidates.find((u) => existsSync(u))!, 'utf8');

describe('live run wallet payload shapes', () => {
  test('browser wallet payload is converted to SDK typed values', () => {
    expect(html).toContain('amount: S.CcdAmount.fromMicroCcd(BigInt(payloadObj.amount');
    expect(html).toContain('index: BigInt(payloadObj.address.index)');
    expect(html).toContain('subindex: BigInt(payloadObj.address.subindex)');
    expect(html).toContain('receiveName: S.ReceiveName.fromString(payloadObj.receiveName)');
    expect(html).toContain('message: S.Parameter.fromHexString(payloadObj.message)');
    expect(html).toContain('maxContractExecutionEnergy: S.Energy.create(BigInt(payloadObj.maxContractExecutionEnergy))');
    expect(html).not.toContain('bwProvider.sendTransaction(bwAccount, BW_UPDATE_TYPE, payloadObj)');
  });

  test('walletconnect request matches upstream connector shape', () => {
    const start = html.indexOf('function wcRequest');
    const block = html.slice(start, start + 900);
    expect(block).toContain('topic: session.topic');
    expect(block).toContain('chainId: CHAIN_ID');
    expect(block).not.toContain('expiry:');
  });

  test('saved run state compatibility is preserved for resume', () => {
    expect(html).toContain("var RUN_STATE_KEY = 'rootline-live-run-state-v1';");
    expect(html).toContain('RUN_STATE_KEY + \':\' + account');
  });
});

describe('live run outcome handling', () => {
  test('finalised reject is a failure with the reject reason, never done', () => {
    expect(html).toContain("if (outcome === 'success') return true;");
    expect(html).toContain("if (outcome === 'reject')");
    expect(html).toContain('was rejected on chain: ');
    expect(html).toContain('data.rejectReason');
  });

  test('register step is done only after the token is discovered', () => {
    expect(html).toContain('sendTxStep(step, params, { deferDone: true })');
    expect(html).toContain("step.done('token ' + tokenNum)");
  });

  test('saved rejected transactions are repaired before resume', () => {
    expect(html).toContain('function repairSavedRun(state)');
    expect(html).toContain('repairSavedRun(loadRunState(account))');
    expect(html).toContain('agent.tokenNumber = null;');
  });
});
