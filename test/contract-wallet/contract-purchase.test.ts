/**
 * Contract-purchase endpoint tests. No live chain, no network, no real
 * keys: the registry client is a stub (same pattern as the
 * contract-approve tests), the spend-wallet submitter is a stub that
 * returns canned contract reads and records the calls it received,
 * and the spend reader is a stub. The real reserve and settle are
 * proven separately by the live purchase run, which calls this
 * endpoint against testnet.
 *
 * What is covered:
 * - GET health: fixed amount, merchant and configured contract.
 * - POST settles one purchase: verify ALLOW, cap check, contract
 *   balance and budget checks, reserve then settle through the
 *   submitter, and the budget state before and after.
 * - Idempotency: the same key with the same request replays the
 *   recorded purchase without a second reserve or settle; the same
 *   key with a different request answers 409.
 * - DENY never spends: a chain the verifier denies answers DENY and
 *   the submitter is never called.
 * - Cap reached answers 429 before any contract call.
 * - An agent wallet that is not the facilitator answers 502 before
 *   any fee is spent (the contract would reject the reserve).
 * - A rejected reserve answers 502 and never settles; a rejected
 *   settle answers 502 and releases the reservation.
 * - Contract balance below 1 CCD and a spent budget answer DENY.
 * - Missing configuration answers 503; an oversized body answers 413.
 */
import { describe, test, expect } from 'vitest';
import nacl from 'tweetnacl';
import { createContractPurchaseHandler, energyCapForBalance } from '../../api/contract-purchase.js';
import { createIdempotencyStore } from '../../api/merchant-pay.js';
import { makeChain, hex, clone } from '../helpers.js';

const FACILITATOR = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';
const PAYER = '31DVK95f9b2rs8j6hp88vkTuuNoQYU6nBpAeDqkV89BxJbFK6j';
const CONFIGURED_CONTRACT = { index: 13266, subindex: 0 };

function fakeRes(): {
  statusCode: number;
  body: unknown;
  status(code: number): unknown;
  json(body: unknown): void;
  setHeader(name: string, value: string): void;
  end(): void;
} {
  const res = {
    statusCode: 0,
    body: undefined as unknown,
    status(code: number) {
      this.statusCode = code;
      return this;
    },
    json(body: unknown) {
      this.body = body;
    },
    setHeader(_name: string, _value: string) {},
    end() {},
  };
  return res;
}

function mockClient(agentWallet: string = FACILITATOR) {
  const c = makeChain();
  return {
    client: {
      getAgent: async () => ({ owner: '3testRootPrincipalAddress', status: 'active' as const }),
      getBadgeFact: async () => ({
        badge: 'JyP9TestBadgeStub',
        status: 'valid' as const,
        issues: [],
      }),
      hasAnchor: async () => true,
      getRevocation: async () => null,
      getAccountKeys: async () => [hex(c.human.publicKey)],
      getConsensusStatus: async () => ({
        lastFinalizedBlockHeight: 51701868n,
        lastFinalizedTime: new Date(),
        lastFinalizedBlock: '635610c38aa9f2240dcfaf76deb4aa5c072c6d8749145045d136333f5f2c4db1',
      }),
      getAgentWallet: async () => agentWallet,
    },
    chain: c,
  };
}

/** A 97-byte getStatus return: balance 5 CCD, next reservation id 3, not paused. */
function statusBytes(balanceMicroCcd: bigint, nextReservationId: bigint): Buffer {
  const out = Buffer.alloc(97);
  out[0] = 0;
  out.writeBigUInt64LE(balanceMicroCcd, 1);
  out.writeBigUInt64LE(60n, 81);
  out.writeBigUInt64LE(nextReservationId, 89);
  return out;
}

/** A 57-byte getBudget return for one agent. */
function budgetBytes(input: {
  total?: bigint;
  spent?: bigint;
  dailySpent?: bigint;
  revoked?: boolean;
}): Buffer {
  const out = Buffer.alloc(57);
  out.writeBigUInt64LE(input.total ?? 10_000_000n, 0);
  out.writeBigUInt64LE(10_000_000n, 8);
  out.writeBigUInt64LE(10_000_000n, 16);
  out.writeBigUInt64LE(input.spent ?? 0n, 24);
  out.writeBigUInt64LE(input.dailySpent ?? 0n, 32);
  out.writeBigUInt64LE(0n, 40);
  out.writeBigUInt64LE(0n, 48);
  out[56] = input.revoked ? 1 : 0;
  return out;
}

interface StubCall {
  receiveName?: string;
  method?: string;
  sender?: string;
  message?: Buffer;
  maxEnergy?: bigint;
}

/** A stub submitter that returns canned contract reads and records every call. */
function stubSubmitter(overrides: {
  reserveOk?: boolean;
  settleOk?: boolean;
  balanceBefore?: bigint;
  spentBefore?: bigint;
} = {}) {
  const calls: StubCall[] = [];
  let budgetReads = 0;
  let statusReads = 0;
  return {
    calls,
    submitter: {
      updateContract: async (input: {
        sender: string;
        signerKeyHex: string;
        contract: { index: bigint; subindex: bigint };
        receiveName: string;
        message: Buffer;
        maxEnergy?: bigint;
      }) => {
        calls.push({
          receiveName: input.receiveName,
          sender: input.sender,
          message: input.message,
          maxEnergy: input.maxEnergy,
        });
        if (input.receiveName === 'reserve') {
          if (overrides.reserveOk === false) {
            return {
              ok: false as const,
              transactionHash: 'reserve-rejected-tx',
              costMicroCcd: 18_151_373n,
              rejectReason: 'NoBudget',
            };
          }
          return { ok: true as const, transactionHash: 'reserve-tx-hash', costMicroCcd: 18_151_373n };
        }
        if (input.receiveName === 'settle') {
          if (overrides.settleOk === false) {
            return {
              ok: false as const,
              transactionHash: 'settle-rejected-tx',
              costMicroCcd: 16_483_980n,
              rejectReason: 'ReservationNotFound',
            };
          }
          return { ok: true as const, transactionHash: 'settle-tx-hash', costMicroCcd: 16_483_980n };
        }
        return { ok: true as const, transactionHash: 'release-tx-hash', costMicroCcd: 11_534_565n };
      },
      invokeContract: async (input: { method: string; parameter: Buffer }) => {
        calls.push({ method: input.method });
        if (input.method === 'getStatus') {
          statusReads += 1;
          return statusBytes(
            statusReads === 1 ? (overrides.balanceBefore ?? 5_000_000n) : 4_000_000n,
            3n,
          );
        }
        budgetReads += 1;
        return budgetBytes({
          spent: budgetReads === 1 ? (overrides.spentBefore ?? 0n) : 1_000_000n,
          dailySpent: budgetReads === 1 ? (overrides.spentBefore ?? 0n) : 1_000_000n,
        });
      },
    },
  };
}

function purchaseEnv(): NodeJS.ProcessEnv {
  const keyPair = nacl.sign.keyPair();
  return {
    ROOTLINE_VERIFIER_SIGNING_KEY: Buffer.from(keyPair.secretKey).toString('hex'),
    ROOTLINE_SPEND_WALLET_CONTRACT: `${CONFIGURED_CONTRACT.index},${CONFIGURED_CONTRACT.subindex}`,
    CCD_FACILITATOR_ADDRESS: FACILITATOR,
    CCD_FACILITATOR_PRIVATE_KEY: 'a'.repeat(64),
    ROOTLINE_FACILITATOR_DAILY_CAP_CCD: '2000',
  } as NodeJS.ProcessEnv;
}

function mockSpend(spentMicroCcd: bigint = 0n) {
  return async () => ({ spentMicroCcd, pageFullToday: false });
}

/** Balance reader stub: the facilitator holds the given microCCD. */
function mockBalance(balanceMicroCcd: bigint = 40_000_000n) {
  return async () => balanceMicroCcd;
}

describe('contract-purchase endpoint', () => {
  test('GET reports the fixed purchase terms', async () => {
    const handler = createContractPurchaseHandler({ env: purchaseEnv() });
    const res = fakeRes();
    await handler({ method: 'GET' }, res as never);
    expect(res.statusCode).toBe(200);
    const body = res.body as {
      service: string;
      amountCcd: number;
      merchant: string;
      contract: { index: number; subindex: number };
    };
    expect(body.service).toBe('rootline-contract-purchase');
    expect(body.amountCcd).toBe(1);
    expect(body.merchant).toBe('2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8');
    expect(body.contract).toEqual(CONFIGURED_CONTRACT);
  });

  test('POST settles one purchase through the contract and reports the budget before and after', async () => {
    const { client, chain } = mockClient();
    const stub = stubSubmitter();
    const handler = createContractPurchaseHandler({
      client,
      env: purchaseEnv(),
      submitter: stub.submitter as never,
      getSpend: mockSpend(),
      getBalance: mockBalance(),
      idempotencyStore: createIdempotencyStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        headers: {},
        body: {
          agent: chain.procurementAgent,
          passports: [chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    const body = res.body as {
      paid: boolean;
      reserveTransactionHash: string;
      settleTransactionHash: string;
      reservationId: string;
      budgetBefore: { spentMicroCcd: string };
      budgetAfter: { spentMicroCcd: string };
      contractBalanceBeforeMicroCcd: string;
      contractBalanceAfterMicroCcd: string;
    };
    expect(body.paid).toBe(true);
    expect(body.reserveTransactionHash).toBe('reserve-tx-hash');
    expect(body.settleTransactionHash).toBe('settle-tx-hash');
    expect(body.reservationId).toBe('3');
    expect(body.budgetBefore.spentMicroCcd).toBe('0');
    expect(body.budgetAfter.spentMicroCcd).toBe('1000000');
    expect(body.contractBalanceBeforeMicroCcd).toBe('5000000');
    expect(body.contractBalanceAfterMicroCcd).toBe('4000000');
    const updates = stub.calls.filter((c) => c.receiveName !== undefined);
    expect(updates.map((c) => c.receiveName)).toEqual(['reserve', 'settle']);
    expect(updates[0].sender).toBe(FACILITATOR);
    // The reserve parameter binds the authorisation, the signature and
    // the action hash: 248 + 64 + 32 = 344 bytes.
    expect(updates[0].message?.length).toBe(344);
    expect(updates[1].message?.length).toBe(8);
    // 40 CCD sizes the cap to 40,000,000 x 0.9 / 10,553 = 3,411 NRG,
    // minus the 1,000 NRG base energy allowance = 2,411 NRG, under
    // the 5,000 NRG default and above the 1,700 NRG floor.
    expect(updates[0].maxEnergy).toBe(2411n);
    expect(updates[1].maxEnergy).toBe(2411n);
  });

  test('the same idempotency key with the same request replays without a second spend', async () => {
    const { client, chain } = mockClient();
    const stub = stubSubmitter();
    const store = createIdempotencyStore();
    const handler = createContractPurchaseHandler({
      client,
      env: purchaseEnv(),
      submitter: stub.submitter as never,
      getSpend: mockSpend(),
      idempotencyStore: store,
    });
    const body = { agent: chain.procurementAgent, passports: [chain.root] };
    const first = fakeRes();
    await handler({ method: 'POST', headers: { 'idempotency-key': 'purchase-1' }, body }, first as never);
    expect(first.statusCode).toBe(200);
    const callsAfterFirst = stub.calls.length;
    const second = fakeRes();
    await handler({ method: 'POST', headers: { 'idempotency-key': 'purchase-1' }, body }, second as never);
    expect(second.statusCode).toBe(200);
    expect(second.body).toEqual(first.body);
    expect(stub.calls.length).toBe(callsAfterFirst);
  });

  test('the same idempotency key with different contents answers 409', async () => {
    const { client, chain } = mockClient();
    const stub = stubSubmitter();
    const store = createIdempotencyStore();
    const handler = createContractPurchaseHandler({
      client,
      env: purchaseEnv(),
      submitter: stub.submitter as never,
      getSpend: mockSpend(),
      idempotencyStore: store,
    });
    const first = fakeRes();
    await handler(
      {
        method: 'POST',
        headers: { 'idempotency-key': 'purchase-1' },
        body: { agent: chain.procurementAgent, passports: [chain.root] },
      },
      first as never,
    );
    expect(first.statusCode).toBe(200);
    const conflict = fakeRes();
    await handler(
      {
        method: 'POST',
        headers: { 'idempotency-key': 'purchase-1' },
        body: { agent: chain.priceAgent, passports: [chain.price, chain.research, chain.root] },
      },
      conflict as never,
    );
    expect(conflict.statusCode).toBe(409);
    expect((conflict.body as { error: string }).error).toBe('IDEMPOTENCY_KEY_CONFLICT');
  });

  test('DENY never calls the submitter', async () => {
    const { client, chain } = mockClient();
    const stub = stubSubmitter();
    const handler = createContractPurchaseHandler({
      client,
      env: purchaseEnv(),
      submitter: stub.submitter as never,
      getSpend: mockSpend(),
      getBalance: mockBalance(),
      idempotencyStore: createIdempotencyStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        headers: {},
        body: {
          agent: chain.priceAgent,
          passports: [chain.price, chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    expect((res.body as { decision: string }).decision).toBe('DENY');
    expect((res.body as { paid: boolean }).paid).toBe(false);
    expect(stub.calls.length).toBe(0);
  });

  test('a reached facilitator cap answers 429 before any contract call', async () => {
    const { client, chain } = mockClient();
    const stub = stubSubmitter();
    const handler = createContractPurchaseHandler({
      client,
      env: purchaseEnv(),
      submitter: stub.submitter as never,
      getSpend: mockSpend(1_990_000_000n),
      getBalance: mockBalance(),
      idempotencyStore: createIdempotencyStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        headers: {},
        body: { agent: chain.procurementAgent, passports: [chain.root] },
      },
      res as never,
    );
    expect(res.statusCode).toBe(429);
    expect((res.body as { error: string }).error).toBe('SPEND_CAP_REACHED');
    expect(stub.calls.length).toBe(0);
  });

  test('an agent wallet that is not the facilitator answers 502 before any fee is spent', async () => {
    const { client, chain } = mockClient(PAYER);
    const stub = stubSubmitter();
    const handler = createContractPurchaseHandler({
      client,
      env: purchaseEnv(),
      submitter: stub.submitter as never,
      getSpend: mockSpend(),
      getBalance: mockBalance(),
      idempotencyStore: createIdempotencyStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        headers: {},
        body: { agent: chain.procurementAgent, passports: [chain.root] },
      },
      res as never,
    );
    expect(res.statusCode).toBe(502);
    expect((res.body as { error: string }).error).toBe('CONTRACT_SENDER_MISMATCH');
    expect(stub.calls.length).toBe(0);
  });

  test('a rejected reserve answers 502 and never settles', async () => {
    const { client, chain } = mockClient();
    const stub = stubSubmitter({ reserveOk: false });
    const handler = createContractPurchaseHandler({
      client,
      env: purchaseEnv(),
      submitter: stub.submitter as never,
      getSpend: mockSpend(),
      getBalance: mockBalance(),
      idempotencyStore: createIdempotencyStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        headers: {},
        body: { agent: chain.procurementAgent, passports: [chain.root] },
      },
      res as never,
    );
    expect(res.statusCode).toBe(502);
    expect((res.body as { error: string }).error).toBe('CONTRACT_RESERVE_REJECTED');
    expect((res.body as { reserveTransactionHash: string }).reserveTransactionHash).toBe(
      'reserve-rejected-tx',
    );
    expect(stub.calls.filter((c) => c.receiveName === 'settle').length).toBe(0);
  });

  test('a rejected settle answers 502 and releases the reservation', async () => {
    const { client, chain } = mockClient();
    const stub = stubSubmitter({ settleOk: false });
    const handler = createContractPurchaseHandler({
      client,
      env: purchaseEnv(),
      submitter: stub.submitter as never,
      getSpend: mockSpend(),
      getBalance: mockBalance(),
      idempotencyStore: createIdempotencyStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        headers: {},
        body: { agent: chain.procurementAgent, passports: [chain.root] },
      },
      res as never,
    );
    expect(res.statusCode).toBe(502);
    expect((res.body as { error: string }).error).toBe('CONTRACT_SETTLE_REJECTED');
    expect((res.body as { reservationId: string }).reservationId).toBe('3');
    expect(stub.calls.filter((c) => c.receiveName === 'release').length).toBe(1);
  });

  test('a contract balance below 1 CCD answers DENY and never spends', async () => {
    const { client, chain } = mockClient();
    const stub = stubSubmitter({ balanceBefore: 500_000n });
    const handler = createContractPurchaseHandler({
      client,
      env: purchaseEnv(),
      submitter: stub.submitter as never,
      getSpend: mockSpend(),
      getBalance: mockBalance(),
      idempotencyStore: createIdempotencyStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        headers: {},
        body: { agent: chain.procurementAgent, passports: [chain.root] },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    expect((res.body as { reason: string }).reason).toBe('CONTRACT_INSUFFICIENT_BALANCE');
    expect(stub.calls.filter((c) => c.receiveName !== undefined).length).toBe(0);
  });

  test('a spent budget answers DENY and never spends', async () => {
    const { client, chain } = mockClient();
    const stub = stubSubmitter({ spentBefore: 10_000_000n });
    const handler = createContractPurchaseHandler({
      client,
      env: purchaseEnv(),
      submitter: stub.submitter as never,
      getSpend: mockSpend(),
      getBalance: mockBalance(),
      idempotencyStore: createIdempotencyStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        headers: {},
        body: { agent: chain.procurementAgent, passports: [chain.root] },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    expect((res.body as { reason: string }).reason).toBe('BUDGET_EXCEEDED');
    expect(stub.calls.filter((c) => c.receiveName !== undefined).length).toBe(0);
  });

  test('no configured contract answers 503', async () => {
    const { client, chain } = mockClient();
    const env = purchaseEnv();
    delete env['ROOTLINE_SPEND_WALLET_CONTRACT'];
    const handler = createContractPurchaseHandler({
      client,
      env,
      submitter: stubSubmitter().submitter as never,
      getSpend: mockSpend(),
      getBalance: mockBalance(),
      idempotencyStore: createIdempotencyStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        headers: {},
        body: { agent: chain.procurementAgent, passports: [chain.root] },
      },
      res as never,
    );
    expect(res.statusCode).toBe(503);
    expect((res.body as { error: string }).error).toBe('SPEND_WALLET_NOT_CONFIGURED');
  });

  test('no facilitator signing pair answers 503', async () => {
    const { client, chain } = mockClient();
    const env = purchaseEnv();
    delete env['CCD_FACILITATOR_PRIVATE_KEY'];
    const handler = createContractPurchaseHandler({
      client,
      env,
      submitter: stubSubmitter().submitter as never,
      getSpend: mockSpend(),
      getBalance: mockBalance(),
      idempotencyStore: createIdempotencyStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        headers: {},
        body: { agent: chain.procurementAgent, passports: [chain.root] },
      },
      res as never,
    );
    expect(res.statusCode).toBe(503);
    expect((res.body as { error: string }).error).toBe('FACILITATOR_NOT_CONFIGURED');
  });

  test('a facilitator balance that cannot size a viable cap answers 502 before any fee is spent', async () => {
    const { client, chain } = mockClient();
    const stub = stubSubmitter();
    const handler = createContractPurchaseHandler({
      client,
      env: purchaseEnv(),
      submitter: stub.submitter as never,
      getSpend: mockSpend(),
      getBalance: mockBalance(1_000_000n),
      idempotencyStore: createIdempotencyStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        headers: {},
        body: { agent: chain.procurementAgent, passports: [chain.root] },
      },
      res as never,
    );
    expect(res.statusCode).toBe(502);
    expect((res.body as { error: string }).error).toBe('INSUFFICIENT_BALANCE_FOR_GAS');
    // The contract reads (getStatus, getBudget) are free; no contract
    // call was submitted, so no fee was spent.
    expect(stub.calls.filter((c) => c.receiveName !== undefined).length).toBe(0);
  });

  test('a body over 256KB answers 413', async () => {
    const { client, chain } = mockClient();
    const handler = createContractPurchaseHandler({
      client,
      env: purchaseEnv(),
      submitter: stubSubmitter().submitter as never,
      getSpend: mockSpend(),
      getBalance: mockBalance(),
      idempotencyStore: createIdempotencyStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        headers: {},
        body: {
          agent: chain.procurementAgent,
          passports: [chain.root],
          padding: 'x'.repeat(300 * 1024),
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(413);
    expect((res.body as { error: string }).error).toBe('REQUEST_TOO_LARGE');
  });
});

describe('energyCapForBalance', () => {
  test('a well funded balance caps at 5,000 NRG', () => {
    expect(energyCapForBalance(118_615_559n)).toBe(5000n);
  });

  test('the cap tracks the balance, minus the base energy allowance', () => {
    // 38.91 CCD: 3,318 NRG at 90% of balance, minus 1,000 base = 2,318.
    expect(energyCapForBalance(38_910_000n)).toBe(2318n);
    // 36.46 CCD was refused live on 2026-12-07 when the cap ignored
    // base energy (3,109 NRG); with the allowance it sizes 2,109.
    expect(energyCapForBalance(36_463_746n)).toBe(2109n);
  });

  test('a balance below the viable floor returns null', () => {
    expect(energyCapForBalance(1_000_000n)).toBeNull();
    expect(energyCapForBalance(19_000_000n)).toBeNull();
    // 20.76 CCD cannot cover base plus a viable execution cap; the
    // node would refuse the submission, so sizing refuses first.
    expect(energyCapForBalance(20_760_000n)).toBeNull();
  });
});
