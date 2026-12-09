/**
 * Regression: anyone live run step 1 failed in a real wallet with
 * "A.mod is not a function" and nothing was submitted (tester account
 * nonce stayed 1). The Browser Wallet path passed plain JSON shapes
 * (amount string, numeric address index, hex message, numeric energy)
 * where the extension expects SDK typed values, and the WalletConnect
 * request carried a nonstandard expiry field the upstream Concordium
 * connector does not send.
 *
 * Second failure: with typed values the extension submitted, but the
 * register transaction rejected on chain with reason -2147483648 and
 * 801 energy. The block summary showed parameter "" (empty): the
 * Browser Wallet API documents that the payload should not contain the
 * message field, parameters go in the argument after the payload as
 * JSON with the module schema after that. The energy cap was never the
 * problem; simulating register with an empty parameter traps after 595
 * execution energy, with the real 7 byte parameter it succeeds using
 * 1984.
 */
import { describe, test, expect } from 'vitest';
import {
  ContractName,
  EntrypointName,
  serializeUpdateContractParameters,
} from '@concordium/web-sdk';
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
    expect(html).toContain('maxContractExecutionEnergy: S.Energy.create(BigInt(payloadObj.maxContractExecutionEnergy))');
    expect(html).not.toContain('bwProvider.sendTransaction(bwAccount, BW_UPDATE_TYPE, payloadObj)');
  });

  test('browser wallet parameters go after the payload with the module schema', () => {
    expect(html).toContain(
      'bwProvider.sendTransaction(bwAccount, BW_UPDATE_TYPE, bwPayload, bwParameters, CIS8004_MODULE_SCHEMA_BASE64)',
    );
    expect(html).toContain('bwParametersFromMessage(payloadObj.receiveName, payloadObj.message)');
    // The payload itself must not carry the message field the extension ignores.
    const start = html.indexOf('var bwPayload = {');
    const block = html.slice(start, start + 600);
    expect(block).not.toContain('message:');
  });

  test('embedded schema serialises the parameter JSON to the exact bytes sent on other paths', () => {
    const match = html.match(/var CIS8004_MODULE_SCHEMA_BASE64 = \[([\s\S]*?)\]\.join\(''\);/);
    expect(match).not.toBeNull();
    const base64 = [...match![1].matchAll(/'([A-Za-z0-9+/=]+)'/g)].map((m) => m[1]).join('');
    const schema = Buffer.from(base64, 'base64');
    const serialise = (entry: string, json: unknown) =>
      Buffer.from(
        serializeUpdateContractParameters(
          ContractName.fromString('CIS-8004'),
          EntrypointName.fromString(entry),
          json as never,
          schema as unknown as ArrayBuffer,
        ).buffer,
      ).toString('hex');
    expect(
      serialise('register', {
        agent_uri: { None: [] },
        metadata_hash: { None: [] },
        external_reference: { None: [] },
        initial_metadata: [],
      }),
    ).toBe('00000000000000');
    expect(
      serialise('setMetadata', {
        token_id: 'a706000000000000',
        key: 'rootline-role',
        value: [...Buffer.from('procurement')],
      }),
    ).toBe('08a7060000000000000d000000726f6f746c696e652d726f6c650b00000070726f637572656d656e74');
    expect(
      serialise('setAgentURI', {
        token_id: 'a706000000000000',
        agent_uri: { Some: ['https://isaiah-54.github.io/rootline-/agent-cards/1703.json'] },
        metadata_hash: {
          Some: [[...Buffer.from('1e048b7376c86ac3b2cfa40e8cde64fd3ecc36b1bb73fc6dc058b9e8cc09b37a', 'hex')]],
        },
      }),
    ).toBe(
      '08a706000000000000013b00000068747470733a2f2f6973616961682d35342e6769746875622e696f2f726f6f746c696e652d2f6167656e742d63617264732f313730332e6a736f6e011e048b7376c86ac3b2cfa40e8cde64fd3ecc36b1bb73fc6dc058b9e8cc09b37a',
    );
  });

  test('walletconnect request matches upstream connector shape', () => {
    const start = html.indexOf('function wcRequest');
    const block = html.slice(start, start + 900);
    expect(block).toContain('topic: session.topic');
    expect(block).toContain('chainId: CHAIN_ID');
    expect(block).not.toContain('expiry:');
  });

  test('browser wallet signMessage takes account first, message second', () => {
    // Third failure: tokens registered, step 4 sign failed with
    // "The provided address '{"agent":...}' is invalid as its length
    // was not 50" because only the message was passed.
    expect(html).toContain('bwProvider.signMessage(bwAccount, message)');
    expect(html).not.toContain('bwProvider.signMessage(message)');
    // WalletConnect shape stays { message } as documented/proven.
    expect(html).toContain("wcRequest('sign_message', { message: message })");
  });

  test('wallet errors never dump the whole passport JSON', () => {
    expect(html).toContain("msg.replace(/'[^']{80,}'/g, \"'…'\")");
    expect(html).toContain('short.slice(0, 300)');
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
