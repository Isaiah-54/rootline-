/**
 * Contract-approve endpoint tests: the verifier issues a signed
 * spending authorisation only after the chain allows, binds the
 * agent's registry wallet (never a caller-supplied address), and
 * fails closed without its signing key. No live chain, no network,
 * no real keys: the registry client is a stub and the verifier key
 * is a fresh throwaway keypair per test run.
 */
import { describe, test, expect } from 'vitest';
import nacl from 'tweetnacl';
import {
  createContractApproveHandler,
  type ContractApproveClient,
} from '../../api/contract-approve.js';
import { verifyAuthorisation, type SpendAuthorisation } from '../../src/contract-wallet/approval.js';
import { makeChain, hex } from '../helpers.js';

const FACILITATOR = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';
const PAYER = '31DVK95f9b2rs8j6hp88vkTuuNoQYU6nBpAeDqkV89BxJbFK6j';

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

function mockClient(): { client: ContractApproveClient; chain: ReturnType<typeof makeChain> } {
  const c = makeChain();
  return {
    client: {
      getAgent: async () => ({ owner: '3testRootPrincipalAddress', status: 'active' as const }),
      getBadgeFact: async () => ({ badge: 'JyP9TestBadgeStub', status: 'valid' as const, issues: [] }),
      hasAnchor: async () => true,
      getRevocation: async () => null,
      getAccountKeys: async () => [hex(c.human.publicKey)],
      getConsensusStatus: async () => ({
        lastFinalizedBlockHeight: 51701868n,
        lastFinalizedTime: new Date(),
        lastFinalizedBlock: '635610c38aa9f2240dcfaf76deb4aa5c072c6d8749145045d136333f5f2c4db1',
      }),
      getAgentWallet: async () => FACILITATOR,
    },
    chain: c,
  };
}

function verifierEnv(): { env: NodeJS.ProcessEnv; publicKey: string } {
  const keyPair = nacl.sign.keyPair();
  const secret = Buffer.from(keyPair.secretKey).toString('hex');
  return {
    env: {
      ROOTLINE_VERIFIER_SIGNING_KEY: secret,
      ROOTLINE_SPEND_WALLET_CONTRACT: `${CONFIGURED_CONTRACT.index},${CONFIGURED_CONTRACT.subindex}`,
    } as NodeJS.ProcessEnv,
    publicKey: Buffer.from(keyPair.publicKey).toString('hex'),
  };
}

/** The contract this deployment serves: every authorisation must be for it. */
const CONFIGURED_CONTRACT = { index: 13266, subindex: 0 };

describe('contract-approve endpoint', () => {
  test('ALLOW signs an authorisation bound to the registry wallet, and the signature verifies', async () => {
    const { client, chain } = mockClient();
    const { env, publicKey } = verifierEnv();
    const handler = createContractApproveHandler({ client, env });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          amountCcd: 2,
          recipient: PAYER,
          walletContract: { index: CONFIGURED_CONTRACT.index, subindex: CONFIGURED_CONTRACT.subindex },
          resourceId: 'northlight-market-data',
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    const body = res.body as {
      decision: string;
      authorisation: Record<string, string | number>;
      signature: string;
      verifierPublicKey: string;
    };
    expect(body.decision).toBe('ALLOW');
    expect(body.verifierPublicKey).toBe(publicKey);
    expect(body.authorisation.agentAccount).toBe(FACILITATOR);
    expect(body.authorisation.agentTokenId).toBe('2');
    expect(body.authorisation.amountMicroCcd).toBe('2000000');
    expect(body.authorisation.recipient).toBe(PAYER);
    expect(body.authorisation.walletContractIndex).toBe(CONFIGURED_CONTRACT.index);
    expect(body.authorisation.resourceId).toBe('northlight-market-data');
    const auth: SpendAuthorisation = {
      agentContractIndex: Number(body.authorisation.agentContractIndex),
      agentContractSubindex: Number(body.authorisation.agentContractSubindex),
      agentTokenId: BigInt(body.authorisation.agentTokenId),
      agentAccount: body.authorisation.agentAccount as string,
      action: body.authorisation.action as string,
      amountMicroCcd: BigInt(body.authorisation.amountMicroCcd),
      recipient: body.authorisation.recipient as string,
      expiryUnixSeconds: BigInt(body.authorisation.expiryUnixSeconds),
      nonce: body.authorisation.nonce as string,
      networkId: body.authorisation.networkId as string,
      walletContractIndex: Number(body.authorisation.walletContractIndex),
      walletContractSubindex: Number(body.authorisation.walletContractSubindex),
      resourceId: body.authorisation.resourceId as string,
    };
    expect(verifyAuthorisation(auth, publicKey, body.signature)).toBe(true);
  });

  test('DENY issues no signature', async () => {
    const { client, chain } = mockClient();
    const { env } = verifierEnv();
    const handler = createContractApproveHandler({ client, env });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.priceAgent,
          action: 'READ_DATA',
          amountCcd: 1,
          recipient: PAYER,
          walletContract: { index: CONFIGURED_CONTRACT.index, subindex: CONFIGURED_CONTRACT.subindex },
          passports: [chain.price, chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    expect((res.body as { decision: string }).decision).toBe('DENY');
    expect((res.body as { reason: string }).reason).toBe('SPEND_LIMIT_EXCEEDED');
    expect((res.body as { signature?: string }).signature).toBeUndefined();
  });

  test('a different contract address answers 400 and never signs', async () => {
    const { client, chain } = mockClient();
    const { env } = verifierEnv();
    const handler = createContractApproveHandler({ client, env });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          amountCcd: 2,
          recipient: PAYER,
          walletContract: { index: 99999, subindex: 0 },
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(400);
    expect((res.body as { error: string }).error).toBe('CONTRACT_MISMATCH');
    expect((res.body as { signature?: string }).signature).toBeUndefined();
  });

  test('no configured contract answers 503 and never signs', async () => {
    const { client, chain } = mockClient();
    const keyPair = nacl.sign.keyPair();
    const env = {
      ROOTLINE_VERIFIER_SIGNING_KEY: Buffer.from(keyPair.secretKey).toString('hex'),
    } as NodeJS.ProcessEnv;
    const handler = createContractApproveHandler({ client, env });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          amountCcd: 2,
          recipient: PAYER,
          walletContract: { index: CONFIGURED_CONTRACT.index, subindex: CONFIGURED_CONTRACT.subindex },
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(503);
    expect((res.body as { error: string }).error).toBe('SPEND_WALLET_NOT_CONFIGURED');
    expect((res.body as { signature?: string }).signature).toBeUndefined();
  });

  test('a malformed configured contract answers 503 and never signs', async () => {
    const { client, chain } = mockClient();
    const keyPair = nacl.sign.keyPair();
    const env = {
      ROOTLINE_VERIFIER_SIGNING_KEY: Buffer.from(keyPair.secretKey).toString('hex'),
      ROOTLINE_SPEND_WALLET_CONTRACT: 'not-a-contract',
    } as NodeJS.ProcessEnv;
    const handler = createContractApproveHandler({ client, env });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          amountCcd: 2,
          recipient: PAYER,
          walletContract: { index: CONFIGURED_CONTRACT.index, subindex: CONFIGURED_CONTRACT.subindex },
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(503);
    expect((res.body as { error: string }).error).toBe('SPEND_WALLET_NOT_CONFIGURED');
  });

  test('no signing key configured answers 503 and never signs', async () => {
    const { client, chain } = mockClient();
    const handler = createContractApproveHandler({
      client,
      env: {
        ROOTLINE_SPEND_WALLET_CONTRACT: `${CONFIGURED_CONTRACT.index},${CONFIGURED_CONTRACT.subindex}`,
      } as NodeJS.ProcessEnv,
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          amountCcd: 2,
          recipient: PAYER,
          walletContract: { index: CONFIGURED_CONTRACT.index, subindex: CONFIGURED_CONTRACT.subindex },
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(503);
    expect((res.body as { error: string }).error).toBe('VERIFIER_NOT_CONFIGURED');
  });

  test('a malformed recipient answers 400', async () => {
    const { client, chain } = mockClient();
    const { env } = verifierEnv();
    const handler = createContractApproveHandler({ client, env });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          amountCcd: 2,
          recipient: 'not-an-address',
          walletContract: { index: CONFIGURED_CONTRACT.index, subindex: CONFIGURED_CONTRACT.subindex },
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(400);
    expect((res.body as { error: string }).error).toBe('INVALID_INPUT');
  });

  test('GET reports the verifier key status without revealing the key', async () => {
    const { client } = mockClient();
    const { env, publicKey } = verifierEnv();
    const handler = createContractApproveHandler({ client, env });
    const res = fakeRes();
    await handler({ method: 'GET' }, res as never);
    expect(res.statusCode).toBe(200);
    const body = res.body as {
      verifierConfigured: boolean;
      verifierPublicKey: string;
      spendWalletContract: { index: number; subindex: number };
    };
    expect(body.verifierConfigured).toBe(true);
    expect(body.verifierPublicKey).toBe(publicKey);
    expect(body.spendWalletContract).toEqual(CONFIGURED_CONTRACT);
    expect(JSON.stringify(body)).not.toContain(env['ROOTLINE_VERIFIER_SIGNING_KEY']!);
  });
});
