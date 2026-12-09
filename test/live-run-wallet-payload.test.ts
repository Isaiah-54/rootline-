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
import { serializeTypeValue } from '@concordium/common-sdk';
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

  test('fresh run folds metadata into register and never sends setMetadata', () => {
    // Fifth failure: setMetadata died in the real extension with a
    // message channel closed error, no tx on chain, while register and
    // signMessage worked. The bypass stops guessing metadata forms:
    // the next token is predicted from the indexer total, the passport
    // is built for it, and role plus fingerprint ride inside the
    // register initial_metadata. Proven on testnet token 2090.
    expect(html).toContain('function fetchNextTokenPrediction()');
    expect(html).toContain("INDEXER_URL + '/agents?network=testnet&limit=1&offset=0'");
    expect(html).toContain('function encodeRegisterParamHex(entries)');
    expect(html).toContain("{ key: 'rootline-role', valueBytes: RL.utf8Encode(def.role) }");
    expect(html).toContain(
      "{ key: 'rootline-passport-fingerprint', valueBytes: RL.utf8Encode(pp.fingerprint) }",
    );
    expect(html).toContain('if (tokenNum === predicted)');
    expect(html).toContain('savedAgent.txs.role = hash;');
    expect(html).toContain('savedAgent.txs.fingerprint = hash;');
    // No guessing at extension metadata forms remains.
    expect(html).not.toContain('bwPayloadWithMessage');
    expect(html).not.toContain('bwParametersHex');
  });

  test('prediction mismatch rebuilds the passport and falls back honestly', () => {
    expect(html).toContain('landed instead of predicted');
    expect(html).toContain('is not claimed as linked');
    expect(html).toContain('return buildPassport(reg.tokenId).then(function (rebuilt)');
    expect(html).toContain('return linkWithSetMetadata(reg, rebuilt);');
    // A saved passport is reused only for its exact token.
    expect(html).toContain('savedAgent.body.agent.tokenId === tokenId');
  });

  test('saved run with registered tokens resumes on setMetadata, never stranded', () => {
    expect(html).toContain('function linkWithSetMetadata(reg, pp)');
    expect(html).toContain('if (savedAgent.txs.role && savedAgent.txs.fingerprint)');
    expect(html).toContain('return linkWithSetMetadata(existingReg, pp);');
    expect(html).toContain('Forget the saved run and start fresh');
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

  test('parameter schemas use primitive token_id and serialise to identical bytes', () => {
    // Fourth failure: registration worked through the extension, but the
    // first setMetadata (first parameter carrying a token_id) failed in
    // the wallet before submission. The module schema describes token_id
    // with the TokenId schema type; the page now sends per entrypoint
    // parameter schemas describing token_id as a list of bytes, which
    // serialises to the identical wire bytes with primitive types only.
    const schemas: Record<string, string> = {};
    for (const m of html.matchAll(/'(CIS-8004\.[a-zA-Z]+)': '([A-Za-z0-9+/=]+)'/g)) {
      schemas[m[1]] = m[2];
    }
    expect(Object.keys(schemas).sort()).toEqual([
      'CIS-8004.register',
      'CIS-8004.setAgentURI',
      'CIS-8004.setMetadata',
    ]);
    const ser = (entry: string, json: unknown) =>
      (
        serializeTypeValue as unknown as (
          value: unknown,
          rawSchema: Buffer,
          verbose: boolean,
        ) => Buffer
      )(json, Buffer.from(schemas[entry], 'base64'), true).toString('hex');
    expect(
      ser('CIS-8004.register', {
        agent_uri: { None: [] },
        metadata_hash: { None: [] },
        external_reference: { None: [] },
        initial_metadata: [],
      }),
    ).toBe('00000000000000');
    // Register with folded metadata: the parameter schema JSON the
    // extension receives serialises to the exact wire bytes the page
    // encoder builds, so the proven register path carries the entries.
    expect(
      ser('CIS-8004.register', {
        agent_uri: { None: [] },
        metadata_hash: { None: [] },
        external_reference: { None: [] },
        initial_metadata: [
          { key: 'rootline-role', value: [...Buffer.from('procurement')] },
          {
            key: 'rootline-passport-fingerprint',
            value: [...Buffer.from('ab'.repeat(32))],
          },
        ],
      }),
    ).toBe(
      '00000002000000' +
        '0d000000' + Buffer.from('rootline-role').toString('hex') +
        '0b000000' + Buffer.from('procurement').toString('hex') +
        '1d000000' + Buffer.from('rootline-passport-fingerprint').toString('hex') +
        '40000000' + Buffer.from('ab'.repeat(32)).toString('hex'),
    );
    expect(
      ser('CIS-8004.setMetadata', {
        token_id: [0x1c, 8, 0, 0, 0, 0, 0, 0],
        key: 'rootline-role',
        value: [...Buffer.from('procurement')],
      }),
    ).toBe('081c080000000000000d000000726f6f746c696e652d726f6c650b00000070726f637572656d656e74');
    expect(
      ser('CIS-8004.setMetadata', {
        token_id: [0x1c, 8, 0, 0, 0, 0, 0, 0],
        key: 'rootline-passport-fingerprint',
        value: [...Buffer.from('a'.repeat(64))],
      }),
    ).toBe(
      '081c080000000000001d000000726f6f746c696e652d70617373706f72742d66696e6765727072696e74' +
        '40000000' + '61'.repeat(64),
    );
    expect(html).toContain('initial_metadata: initialMetadata');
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
