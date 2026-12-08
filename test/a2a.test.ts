/**
 * A2A layer tests. No live chain: registry stub, same pattern as the
 * dataset endpoint tests. Covers Agent Card shape and static file
 * equality, ALLOW task completed with artifact, DENY task rejected
 * (price agent MAKE_PURCHASE), delegation chain task, malformed
 * JSON-RPC, unknown method, GetTask, registry failure fails closed,
 * and dispatch through the public verifier handler without breaking
 * its REST shape.
 */
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, test } from 'vitest';
import { A2A_AGENTS, buildAgentCard, buildServiceCard } from '../src/a2a/cards.js';
import { createA2aHandler } from '../src/a2a/handler.js';
import { createPublicVerifyHandler, verifyChainAgainstRegistry } from '../api/verify-authority.js';
import { makeChain, hex, clone } from './helpers.js';

function fakeRes() {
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

function mockClient(fail = false) {
  const c = makeChain();
  return {
    client: {
      getAgent: async () => {
        if (fail) throw new Error('registry down');
        return { owner: '3testRootPrincipalAddress', status: 'active' as const };
      },
      getBadgeFact: async () => ({ badge: 'JyP9TestBadgeStub', status: 'valid' as const, issues: [] }),
      hasAnchor: async () => true,
      getRevocation: async (_fingerprint: string): Promise<{ revokedBy: string; revokedAt: string } | null> => null,
      getAccountKeys: async () => [hex(c.human.publicKey)],
      getConsensusStatus: async () => ({
        lastFinalizedBlockHeight: 51701868n,
        lastFinalizedTime: new Date(),
        lastFinalizedBlock: '635610c38aa9f2240dcfaf76deb4aa5c072c6d8749145045d136333f5f2c4db1',
      }),
    },
    chain: c,
  };
}

function a2aHandler(fail = false, revokeParent = false) {
  const { client, chain } = mockClient(fail);
  if (revokeParent) {
    client.getRevocation = async (fingerprint: string) =>
      fingerprint === chain.research.fingerprint
        ? { revokedBy: '3testRootPrincipalAddress', revokedAt: '2026-12-07T00:00:00Z' }
        : null;
  }
  const handler = createA2aHandler((agent, action, amountCcd, passports) =>
    verifyChainAgainstRegistry(client, agent, action, amountCcd, passports),
  );
  return { handler, chain };
}

function sendMessage(data: unknown, method = 'SendMessage') {
  return {
    jsonrpc: '2.0',
    id: 1,
    method,
    params: {
      message: {
        messageId: 'test-message-1',
        role: 'user',
        parts: [
          { kind: 'text', text: 'Please run this task.' },
          { kind: 'data', data },
        ],
      },
    },
  };
}

type RpcResult = {
  result?: {
    id: string;
    status: { state: string; message?: { parts: Array<{ kind: string; text?: string; data?: Record<string, unknown> }> } };
    artifacts?: Array<{ parts: Array<{ kind: string; data?: Record<string, unknown> }> }>;
  };
  error?: { code: number; message: string };
};

describe('A2A Agent Cards', () => {
  test('cards carry A2A fields plus passport, badge and registry extensions', () => {
    for (const agent of A2A_AGENTS) {
      const card = buildAgentCard(agent) as Record<string, any>;
      expect(card.name).toBe(agent.name);
      expect(card.url).toBe('https://rootline-fawn.vercel.app/a2a');
      expect(card.protocolVersion).toBe('0.3.0');
      expect(card.version).toBe('1.0.0');
      expect(card.defaultInputModes).toContain('application/json');
      expect(card.defaultOutputModes).toContain('application/json');
      expect(card.skills.length).toBe(agent.permitted.length);
      const extensions = card.capabilities.extensions as Array<Record<string, any>>;
      const passportExt = extensions.find((e) => String(e.uri).includes('rootline-passport'));
      expect(passportExt?.params.passportFingerprint).toBe(agent.passportFingerprint);
      expect(passportExt?.params.tokenId).toBe(agent.token);
      const badgeExt = extensions.find((e) => String(e.uri).includes('concordium-badge'));
      expect(badgeExt?.params.badge).toBe(agent.badge);
    }
    const price = buildAgentCard(A2A_AGENTS[2]!) as Record<string, any>;
    expect(price.skills.map((s: any) => s.id)).not.toContain('make-purchase');
  });

  test('static card files match the builder output', () => {
    // Walk up to the repo root: the compiled copy of this test runs
    // from dist/test, one level deeper than the source copy.
    let root = dirname(fileURLToPath(import.meta.url));
    while (!existsSync(join(root, 'app/a2a/agent-card.json')) && root !== '/') {
      root = dirname(root);
    }
    const service = JSON.parse(readFileSync(join(root, 'app/a2a/agent-card.json'), 'utf8'));
    expect(service).toEqual(buildServiceCard());
    for (const agent of A2A_AGENTS) {
      const hosted = JSON.parse(readFileSync(join(root, `app/a2a/${agent.token}.json`), 'utf8'));
      expect(hosted).toEqual(buildAgentCard(agent));
    }
  });
});

describe('A2A task endpoint', () => {
  test('ALLOW task completes with the decision artifact', async () => {
    const { handler, chain } = a2aHandler();
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: sendMessage({
          agent: chain.procurementAgent,
          action: 'READ_DATA',
          passports: [clone(chain.root)],
        }),
      },
      res,
    );
    expect(res.statusCode).toBe(200);
    const body = res.body as RpcResult;
    expect(body.error).toBeUndefined();
    expect(body.result?.status.state).toBe('completed');
    const artifact = body.result?.artifacts?.[0]?.parts[0]?.data;
    expect(artifact?.decision).toBe('ALLOW');
    expect(artifact?.action).toBe('READ_DATA');
  });

  test('DENY task is rejected with ACTION_NOT_PERMITTED and no artifact', async () => {
    const { handler, chain } = a2aHandler();
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: sendMessage(
          {
            agent: chain.priceAgent,
            action: 'MAKE_PURCHASE',
            amountCcd: 1,
            passports: [clone(chain.price), clone(chain.research), clone(chain.root)],
          },
          'message/send',
        ),
      },
      res,
    );
    expect(res.statusCode).toBe(200);
    const body = res.body as RpcResult;
    expect(body.result?.status.state).toBe('rejected');
    expect(body.result?.artifacts).toBeUndefined();
    const dataPart = body.result?.status.message?.parts.find((p) => p.kind === 'data');
    expect(dataPart?.data?.decision).toBe('DENY');
    expect(dataPart?.data?.reason).toBe('ACTION_NOT_PERMITTED');
  });

  test('delegation chain task completes and reports attenuation', async () => {
    const { handler, chain } = a2aHandler();
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: sendMessage({
          agent: chain.researchAgent,
          action: 'READ_DATA',
          passports: [clone(chain.research), clone(chain.root)],
        }),
      },
      res,
    );
    const body = res.body as RpcResult;
    expect(body.result?.status.state).toBe('completed');
    const artifact = body.result?.artifacts?.[0]?.parts[0]?.data as Record<string, any>;
    expect(artifact.delegation.hops).toBe(2);
    expect(artifact.delegation.leafDepth).toBe(1);
    expect(artifact.chain[0].permitted).not.toContain('MAKE_PURCHASE');
  });

  test('revoked ancestor task is rejected REVOKED_ANCESTOR', async () => {
    // Fixture only: the parent passport is revoked in the stubbed
    // revocation snapshot. No live agent is touched. The live
    // revocation proofs are the 5 Dec branch (tokens 1780 to 1782)
    // and the 7 Dec revocation against spending flow; this test
    // proves the A2A surface carries the same denial.
    const { handler, chain } = a2aHandler(false, true);
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: sendMessage({
          agent: chain.priceAgent,
          action: 'READ_DATA',
          passports: [clone(chain.price), clone(chain.research), clone(chain.root)],
        }),
      },
      res,
    );
    const body = res.body as RpcResult;
    expect(body.result?.status.state).toBe('rejected');
    expect(body.result?.artifacts).toBeUndefined();
    const dataPart = body.result?.status.message?.parts.find((p) => p.kind === 'data');
    expect(dataPart?.data?.decision).toBe('DENY');
    expect(dataPart?.data?.reason).toBe('REVOKED_ANCESTOR');
  });

  test('malformed params answer a JSON-RPC error, never a task', async () => {
    const { handler } = a2aHandler();
    const res = fakeRes();
    await handler({ method: 'POST', body: sendMessage({ action: 'READ_DATA' }) }, res);
    const body = res.body as RpcResult;
    expect(body.result).toBeUndefined();
    expect(body.error?.code).toBe(-32602);
  });

  test('unknown method and bad envelope answer JSON-RPC errors', async () => {
    const { handler } = a2aHandler();
    const res1 = fakeRes();
    await handler({ method: 'POST', body: { jsonrpc: '2.0', id: 2, method: 'tasks/cancel' } }, res1);
    expect((res1.body as RpcResult).error?.code).toBe(-32601);
    const res2 = fakeRes();
    await handler({ method: 'POST', body: { hello: 'world' } }, res2);
    expect((res2.body as RpcResult).error?.code).toBe(-32600);
  });

  test('GetTask returns a completed task and errors on unknown id', async () => {
    const { handler, chain } = a2aHandler();
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: sendMessage({ agent: chain.procurementAgent, action: 'READ_DATA', passports: [clone(chain.root)] }),
      },
      res,
    );
    const taskId = (res.body as RpcResult).result?.id;
    const res2 = fakeRes();
    await handler({ method: 'POST', body: { jsonrpc: '2.0', id: 3, method: 'GetTask', params: { id: taskId } } }, res2);
    expect((res2.body as RpcResult).result?.status.state).toBe('completed');
    const res3 = fakeRes();
    await handler({ method: 'POST', body: { jsonrpc: '2.0', id: 4, method: 'tasks/get', params: { id: 'nope' } } }, res3);
    expect((res3.body as RpcResult).error?.code).toBe(-32001);
  });

  test('registry failure fails the task closed', async () => {
    const { handler, chain } = a2aHandler(true);
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: sendMessage({ agent: chain.procurementAgent, action: 'READ_DATA', passports: [clone(chain.root)] }),
      },
      res,
    );
    const body = res.body as RpcResult;
    expect(body.result?.status.state).toBe('failed');
    const dataPart = body.result?.status.message?.parts.find((p) => p.kind === 'data');
    expect(dataPart?.data?.reason).toBe('REGISTRY_UNAVAILABLE');
  });

  test('GET health names the card and methods', async () => {
    const { handler } = a2aHandler();
    const res = fakeRes();
    await handler({ method: 'GET' }, res);
    expect(res.statusCode).toBe(200);
    expect((res.body as Record<string, unknown>).service).toBe('rootline-a2a');
  });
});

describe('A2A dispatch through the public verifier handler', () => {
  test('JSON-RPC body routes to A2A, REST body still verifies', async () => {
    const { client, chain } = mockClient();
    const handler = createPublicVerifyHandler(client);

    const rpcRes = fakeRes();
    await handler(
      {
        method: 'POST',
        body: sendMessage({ agent: chain.procurementAgent, action: 'READ_DATA', passports: [clone(chain.root)] }),
      },
      rpcRes,
    );
    expect((rpcRes.body as RpcResult).result?.status.state).toBe('completed');

    const restRes = fakeRes();
    await handler(
      {
        method: 'POST',
        body: { agent: chain.priceAgent, action: 'MAKE_PURCHASE', amountCcd: 1, passports: [clone(chain.price), clone(chain.research), clone(chain.root)] },
      },
      restRes,
    );
    expect(restRes.statusCode).toBe(200);
    expect((restRes.body as Record<string, unknown>).decision).toBe('DENY');
    expect((restRes.body as Record<string, unknown>).reason).toBe('ACTION_NOT_PERMITTED');

    const healthRes = fakeRes();
    await handler({ method: 'GET' }, healthRes);
    expect((healthRes.body as Record<string, unknown>).service).toBe('rootline-public-verifier');
  });
});
