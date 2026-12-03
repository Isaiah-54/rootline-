/**
 * Tests for the WalletConnect live run: payload serialization (pinned
 * exactly, byte for byte, because the wallet parses this JSON),
 * sign_message result normalisation, pairing links, the register token
 * id parser, and async passport issuance with a wallet-style signer.
 * Pure logic, no chain, no WalletConnect relay.
 */
import { describe, expect, it } from 'vitest';
import nacl from 'tweetnacl';
import {
  TransactionEventTag,
  TransactionKindString,
  TransactionSummaryType,
} from '@concordium/web-sdk';
import type { BlockItemSummary } from '@concordium/node-sdk';
import {
  accountTransactionPayloadToJson,
  buildRegisterDataParams,
  buildUpdateParams,
  normalizeSignMessageResult,
  pairingDeepLink,
} from '../src/wallet/wallet-connect.js';
import {
  anchorPayload,
  encodeRegisterParam,
  encodeSetMetadataParam,
  parseRegisteredTokenId,
} from '../src/registry/client.js';
import { issuePassport, issuePassportAsync, signBody } from '../src/passport/issue.js';
import type { IssuePassportInput } from '../src/passport/issue.js';
import { canonicalBytes, fingerprint, passportBody } from '../src/passport/canonical.js';
import { verifyPassportSignature } from '../src/passport/issue.js';
import { agent, hex, makeChain } from './helpers.js';

const SENDER = '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8';

describe('accountTransactionPayloadToJson', () => {
  it('serializes an Update payload exactly as the wallet expects', () => {
    const params = buildUpdateParams({
      sender: SENDER,
      contractIndex: 12802n,
      contractSubindex: 0n,
      receiveName: 'CIS-8004.register',
      messageHex: '010203',
      maxContractExecutionEnergy: 60000n,
    });
    expect(params.type).toBe('update');
    expect(params.sender).toBe(SENDER);
    expect(params.schema).toBeNull();
    expect(params.payload).toBe(
      '{"amount":"0","address":{"index":12802,"subindex":0},"receiveName":"CIS-8004.register","message":"010203","maxContractExecutionEnergy":60000}',
    );
  });

  it('serializes a register call with the real parameter encoding', () => {
    const messageHex = encodeRegisterParam({}).toString('hex');
    expect(messageHex).toBe('00000000000000'); // 3 absent optionals + u32 zero count = 7 bytes
    const params = buildUpdateParams({
      sender: SENDER,
      contractIndex: 12802n,
      contractSubindex: 0n,
      receiveName: 'CIS-8004.register',
      messageHex,
      maxContractExecutionEnergy: 60000n,
    });
    expect(JSON.parse(params.payload)).toEqual({
      amount: '0',
      address: { index: 12802, subindex: 0 },
      receiveName: 'CIS-8004.register',
      message: '00000000000000',
      maxContractExecutionEnergy: 60000,
    });
  });

  it('serializes a setMetadata call with the real parameter encoding', () => {
    const messageHex = encodeSetMetadataParam(1700n, 'rootline-role', Buffer.from('research', 'utf8')).toString('hex');
    const params = buildUpdateParams({
      sender: SENDER,
      contractIndex: 12802n,
      contractSubindex: 0n,
      receiveName: 'CIS-8004.setMetadata',
      messageHex,
      maxContractExecutionEnergy: 60000n,
    });
    expect(params.type).toBe('update');
    const parsed = JSON.parse(params.payload) as { message: string };
    expect(parsed.message).toBe(messageHex);
  });

  it('serializes a RegisterData payload (DataBlob JSON is length-prefixed hex)', () => {
    const params = buildRegisterDataParams({ sender: SENDER, data: Buffer.from([0x68, 0x69]) });
    expect(params.type).toBe('registerData');
    expect(params.sender).toBe(SENDER);
    expect(params.schema).toBeNull();
    // 0002 = 2-byte big-endian length, 6869 = 'hi'
    expect(params.payload).toBe('{"data":"00026869"}');
  });

  it('serializes an anchor payload the same way the local client builds it', () => {
    const chain = makeChain();
    const params = buildRegisterDataParams({
      sender: SENDER,
      data: anchorPayload(chain.root),
    });
    const parsed = JSON.parse(params.payload) as { data: string };
    const bytes = Buffer.from(parsed.data, 'hex');
    const length = bytes.readUInt16BE(0);
    expect(length).toBe(bytes.length - 2);
    const json = JSON.parse(bytes.subarray(2).toString('utf8')) as Record<string, unknown>;
    expect(json.type).toBe('rootline/passport/1');
    expect(json.passportFingerprint).toBe(chain.root.fingerprint);
    expect(json.passportId).toBe(chain.root.passportId);
  });

  it('round-trips accountTransactionPayloadToJson through JSON.parse', () => {
    const json = accountTransactionPayloadToJson({ amount: '0', note: 'x' });
    expect(JSON.parse(json)).toEqual({ amount: '0', note: 'x' });
  });
});

describe('normalizeSignMessageResult', () => {
  const sig = 'ab'.repeat(64);
  it('accepts a bare hex signature', () => {
    expect(normalizeSignMessageResult(sig)).toBe(sig);
  });
  it('accepts a 0x-prefixed hex signature and lowercases it', () => {
    expect(normalizeSignMessageResult(`0x${sig.toUpperCase()}`)).toBe(sig);
  });
  it('accepts an AccountTransactionSignature map', () => {
    expect(normalizeSignMessageResult({ 0: { 0: sig } })).toBe(sig);
  });
  it('accepts a { signature } object', () => {
    expect(normalizeSignMessageResult({ signature: sig })).toBe(sig);
  });
  it('rejects anything else', () => {
    expect(() => normalizeSignMessageResult('deadbeef')).toThrow(/unrecognised/);
    expect(() => normalizeSignMessageResult({})).toThrow(/unrecognised/);
    expect(() => normalizeSignMessageResult(42)).toThrow(/unrecognised/);
    expect(() => normalizeSignMessageResult(null)).toThrow(/unrecognised/);
  });
});

describe('pairingDeepLink', () => {
  it('builds the Concordium testnet wallet deep link', () => {
    const uri = 'wc:abc123@2?relay-protocol=irn&symKey=deadbeef';
    expect(pairingDeepLink(uri)).toBe(
      `concordiumwallettest://wc?uri=${encodeURIComponent(uri)}`,
    );
  });
});

describe('parseRegisteredTokenId', () => {
  /** Minimal finalised Update summary carrying one Registered event. */
  function summaryWithRegistered(tokenNumber: number): BlockItemSummary {
    const bytes = Buffer.alloc(10);
    bytes[0] = 240; // Registered event tag
    bytes[1] = 0x08; // token id length
    bytes.writeBigUInt64LE(BigInt(tokenNumber), 2);
    return {
      type: TransactionSummaryType.AccountTransaction,
      transactionType: TransactionKindString.Update,
      events: [
        {
          tag: TransactionEventTag.Updated,
          address: { index: 12802n, subindex: 0n },
          events: [bytes.toString('hex')],
        },
      ],
    } as unknown as BlockItemSummary;
  }

  it('reads the token id out of a Registered event', () => {
    expect(parseRegisteredTokenId(summaryWithRegistered(1700))).toBe(1700n);
    expect(parseRegisteredTokenId(summaryWithRegistered(0))).toBe(0n);
  });

  it('returns null when there is no Registered event', () => {
    const summary = summaryWithRegistered(1700);
    (summary as unknown as { events: { events: string[] }[] }).events[0]!.events = [];
    expect(parseRegisteredTokenId(summary)).toBeNull();
    const other = {
      type: TransactionSummaryType.AccountTransaction,
      transactionType: TransactionKindString.Transfer,
      events: [],
    } as unknown as BlockItemSummary;
    expect(parseRegisteredTokenId(other)).toBeNull();
  });
});

describe('issuePassportAsync', () => {
  it('matches issuePassport for the same key and body', async () => {
    const chain = makeChain();
    const human = nacl.sign.keyPair();
    const input: IssuePassportInput = {
      agent: agent(9),
      agentPublicKey: hex(chain.procurementKeys.publicKey),
      parent: null,
      rootPrincipal: '3testRootPrincipalAddress',
      grantedBy: { kind: 'human', account: '3testRootPrincipalAddress' },
      permitted: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'MAKE_PURCHASE', 'CREATE_SUBAGENTS'],
      prohibited: [],
      expiry: '2027-01-01T00:00:00Z',
      issuedAt: '2026-12-03T10:00:00Z',
    };
    const sync = issuePassport(input, human.secretKey);
    const asyncIssued = await issuePassportAsync(input, async (body) => signBody(body, human.secretKey));
    expect(asyncIssued).toEqual(sync);
  });

  it('issues a root passport from a wallet-style async signer over the canonical bytes', async () => {
    const chain = makeChain();
    const human = nacl.sign.keyPair();
    const input: IssuePassportInput = {
      agent: agent(9),
      agentPublicKey: hex(chain.procurementKeys.publicKey),
      parent: null,
      rootPrincipal: '3testRootPrincipalAddress',
      grantedBy: { kind: 'human', account: '3testRootPrincipalAddress' },
      permitted: ['READ_DATA'],
      prohibited: [],
      expiry: '2027-01-01T00:00:00Z',
      issuedAt: '2026-12-03T10:00:00Z',
    };
    // The wallet signer: sign the canonical body text, return the raw signature.
    const walletSigner = async (body: Parameters<typeof signBody>[0]) => {
      const text = canonicalBytes(body).toString('utf8');
      const signature = nacl.sign.detached(Buffer.from(text, 'utf8'), human.secretKey);
      return {
        algorithm: 'ed25519' as const,
        publicKey: hex(human.publicKey),
        signature: hex(signature),
      };
    };
    const passport = await issuePassportAsync(input, walletSigner);
    expect(passport.fingerprint).toBe(fingerprint(passportBody(passport)));
    expect(verifyPassportSignature(passport, hex(human.publicKey))).toBe(true);
  });
});
