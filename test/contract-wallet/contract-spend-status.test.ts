/**
 * Contract-spend-status endpoint tests: the fixed little-endian view
 * layouts decode exactly, and the handler reads the contract state
 * through an injected invoker (no live node in tests).
 */
import { describe, test, expect } from 'vitest';
import {
  GET_BUDGET_LENGTH,
  GET_STATUS_LENGTH,
  createContractSpendStatusHandler,
  decodeGetBudget,
  decodeGetStatus,
  encodeGetBudgetParam,
  parseContractAddress,
} from '../../api/contract-spend-status.js';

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

function statusBytes(overrides: Partial<{ paused: boolean; balance: bigint; verifierKey: Buffer }>): Buffer {
  const out = Buffer.alloc(GET_STATUS_LENGTH);
  out[0] = overrides.paused ? 1 : 0;
  out.writeBigUInt64LE(overrides.balance ?? 10_000_000n, 1);
  (overrides.verifierKey ?? Buffer.alloc(32, 0xab)).copy(out, 9);
  out.writeBigUInt64LE(3600n, 81);
  out.writeBigUInt64LE(3n, 89);
  return out;
}

function budgetBytes(overrides: Partial<{ total: bigint; spent: bigint; reserved: bigint; revoked: boolean }>): Buffer {
  const out = Buffer.alloc(GET_BUDGET_LENGTH);
  out.writeBigUInt64LE(overrides.total ?? 10_000_000n, 0);
  out.writeBigUInt64LE(5_000_000n, 8);
  out.writeBigUInt64LE(10_000_000n, 16);
  out.writeBigUInt64LE(overrides.spent ?? 2_000_000n, 24);
  out.writeBigUInt64LE(2_000_000n, 32);
  out.writeBigUInt64LE(overrides.reserved ?? 0n, 40);
  out.writeBigUInt64LE(1_700_000_000n, 48);
  out[56] = overrides.revoked ? 1 : 0;
  return out;
}

describe('contract-spend-status endpoint', () => {
  test('parseContractAddress accepts index,subindex and rejects the rest', () => {
    expect(parseContractAddress('12345,0')).toEqual({ index: 12345n, subindex: 0n });
    expect(parseContractAddress(undefined)).toBeNull();
    expect(parseContractAddress('')).toBeNull();
    expect(parseContractAddress('abc')).toBeNull();
    expect(parseContractAddress('12345')).toBeNull();
  });

  test('decodeGetStatus reads the fixed 97-byte layout', () => {
    const decoded = decodeGetStatus(statusBytes({ paused: true, balance: 12_345_678n }));
    expect(decoded.paused).toBe(true);
    expect(decoded.balanceMicroCcd).toBe(12_345_678n);
    expect(decoded.verifierPublicKey).toBe('ab'.repeat(32));
    expect(decoded.pendingVerifierPublicKey).toBeNull();
    expect(decoded.keyRotationDelaySeconds).toBe(3600n);
    expect(decoded.nextReservationId).toBe(3n);
    expect(() => decodeGetStatus(Buffer.alloc(10))).toThrow('97 bytes');
  });

  test('decodeGetBudget reads the fixed 57-byte layout and remaining is total minus spent minus reserved', () => {
    const decoded = decodeGetBudget(budgetBytes({ total: 10_000_000n, spent: 2_000_000n, reserved: 1_000_000n }));
    expect(decoded.totalMicroCcd).toBe(10_000_000n);
    expect(decoded.spentMicroCcd).toBe(2_000_000n);
    expect(decoded.reservedMicroCcd).toBe(1_000_000n);
    expect(decoded.revoked).toBe(false);
    expect(() => decodeGetBudget(Buffer.alloc(10))).toThrow('57 bytes');
  });

  test('encodeGetBudgetParam is 24 bytes of little-endian u64s', () => {
    const param = encodeGetBudgetParam(12802, 0, 1703n);
    expect(param.length).toBe(24);
    expect(param.readBigUInt64LE(0)).toBe(12802n);
    expect(param.readBigUInt64LE(16)).toBe(1703n);
  });

  test('GET returns the live contract state for the requested agents', async () => {
    const calls: Array<{ method: string; parameter: Buffer }> = [];
    const handler = createContractSpendStatusHandler({
      env: { ROOTLINE_SPEND_WALLET_CONTRACT: '12345,0' } as NodeJS.ProcessEnv,
      invoke: async (method: string, parameter: Buffer) => {
        calls.push({ method, parameter });
        if (method === 'getStatus') return statusBytes({});
        if (method === 'getBudget') return budgetBytes({});
        throw new Error(`unexpected method ${method}`);
      },
    });
    const res = fakeRes();
    await handler({ method: 'GET', query: { agents: '1703' } }, res as never);
    expect(res.statusCode).toBe(200);
    const body = res.body as {
      contract: { index: number; subindex: number };
      paused: boolean;
      balanceCcd: string;
      budgets: Array<{ tokenId: string; totalCcd: string; spentCcd: string; remainingCcd: string; revoked: boolean }>;
    };
    expect(body.contract).toEqual({ index: 12345, subindex: 0 });
    expect(body.paused).toBe(false);
    expect(body.balanceCcd).toBe('10');
    expect(body.budgets).toHaveLength(1);
    expect(body.budgets[0]!.tokenId).toBe('1703');
    expect(body.budgets[0]!.totalCcd).toBe('10');
    expect(body.budgets[0]!.spentCcd).toBe('2');
    expect(body.budgets[0]!.remainingCcd).toBe('8');
    expect(body.budgets[0]!.revoked).toBe(false);
    expect(calls.map((c) => c.method)).toEqual(['getStatus', 'getBudget']);
  });

  test('no contract configured answers 503 and never calls the node', async () => {
    let called = false;
    const handler = createContractSpendStatusHandler({
      env: {} as NodeJS.ProcessEnv,
      invoke: async () => {
        called = true;
        return Buffer.alloc(0);
      },
    });
    const res = fakeRes();
    await handler({ method: 'GET', query: {} }, res as never);
    expect(res.statusCode).toBe(503);
    expect((res.body as { error: string }).error).toBe('CONTRACT_NOT_CONFIGURED');
    expect(called).toBe(false);
  });

  test('a node failure answers 502, never a stale state', async () => {
    const handler = createContractSpendStatusHandler({
      env: { ROOTLINE_SPEND_WALLET_CONTRACT: '12345,0' } as NodeJS.ProcessEnv,
      invoke: async () => {
        throw new Error('node unreachable');
      },
    });
    const res = fakeRes();
    await handler({ method: 'GET', query: {} }, res as never);
    expect(res.statusCode).toBe(502);
    expect((res.body as { error: string }).error).toBe('CONTRACT_STATUS_UNAVAILABLE');
  });
});
