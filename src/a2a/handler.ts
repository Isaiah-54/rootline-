/**
 * A2A task endpoint logic (JSON-RPC 2.0).
 *
 * A2A is how agents find each other and send tasks. ROOTLINE is how
 * you know whether to trust the agent that found you: every task
 * carries the caller passport chain in a data part, and this handler
 * verifies authority against the live registry BEFORE accepting the
 * task. Authorised tasks complete with the verifier decision as an
 * artifact. Unauthorised tasks are rejected with the reason code, no
 * result, no payment. A registry that cannot be reached fails the
 * task closed, never a guessed decision.
 *
 * Methods: SendMessage and its v0.3 alias message/send; GetTask and
 * tasks/get for tasks completed by this instance. Tasks are
 * synchronous and terminal on return, so GetTask is a convenience
 * for pollers, not a queue: an unknown id answers task not found.
 *
 * Deployment: folded into api/verify-authority.ts because Vercel
 * Hobby allows 12 serverless functions and ROOTLINE already uses 12.
 * vercel.json rewrites POST /a2a to that handler with ?a2a=1. There
 * is no second verifier: the injected verify function is
 * verifyChainAgainstRegistry, the same code path as the public
 * verifier and the dataset merchant.
 */
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { passportSchema, tokenAddressSchema } from '../verifier/mcp.js';
import {
  MAX_ACTION_LENGTH,
  MAX_PASSPORT_CHAIN_LENGTH,
  MAX_REQUEST_BODY_BYTES,
  requestBodyTooLarge,
} from '../http/request-limits.js';
import type { Passport, TokenAddress, VerifyDecision } from '../passport/types.js';

export type A2aVerify = (
  agent: TokenAddress,
  action: string,
  amountCcd: number | undefined,
  passports: Passport[],
) => Promise<VerifyDecision>;

export interface A2aRequest {
  method?: string;
  body?: unknown;
  query?: Record<string, string | string[] | undefined>;
}

export interface A2aResponse {
  status(code: number): A2aResponse;
  json(body: unknown): void;
  setHeader(name: string, value: string): void;
  end(): void;
}

const taskDataSchema = z.object({
  agent: tokenAddressSchema,
  action: z.string().min(1).max(MAX_ACTION_LENGTH),
  amountCcd: z.number().nonnegative().optional(),
  passports: z.array(passportSchema).min(1).max(MAX_PASSPORT_CHAIN_LENGTH),
  skillId: z.string().max(64).optional(),
});

const rpcSchema = z.object({
  jsonrpc: z.literal('2.0'),
  id: z.union([z.string(), z.number(), z.null()]).optional(),
  method: z.string().min(1).max(64),
  params: z.unknown().optional(),
});

interface StoredTask {
  id: string;
  contextId: string;
  status: { state: string; timestamp: string; message?: unknown };
  artifacts?: unknown[];
  history?: unknown[];
}

const MAX_STORED_TASKS = 200;

function partData(part: unknown): unknown {
  if (part === null || typeof part !== 'object') return undefined;
  const p = part as Record<string, unknown>;
  // v0.3 part: {kind: 'data', data: {...}}; v1.0 part: {data: {...}}.
  if (p.data !== undefined && (p.kind === undefined || p.kind === 'data')) return p.data;
  return undefined;
}

function extractTaskData(params: unknown): unknown {
  if (params === null || typeof params !== 'object') return undefined;
  const p = params as Record<string, unknown>;
  const message = p.message as Record<string, unknown> | undefined;
  const parts = message?.parts;
  if (Array.isArray(parts)) {
    for (const part of parts) {
      const data = partData(part);
      if (data !== undefined) return data;
    }
  }
  if (p.data !== undefined) return p.data;
  // Direct shape, same fields as the public verifier body.
  if (p.agent !== undefined && p.passports !== undefined) return p;
  return undefined;
}

function agentMessage(text: string, data?: unknown): Record<string, unknown> {
  const parts: unknown[] = [{ kind: 'text', text }];
  if (data !== undefined) parts.push({ kind: 'data', data });
  return { role: 'agent', messageId: randomUUID(), parts };
}

export function createA2aHandler(
  verify: A2aVerify,
): (req: A2aRequest, res: A2aResponse) => Promise<void> {
  const tasks = new Map<string, StoredTask>();

  const rpcError = (res: A2aResponse, id: unknown, code: number, message: string, data?: unknown) => {
    res.status(200).json({
      jsonrpc: '2.0',
      id: id ?? null,
      error: { code, message, ...(data !== undefined ? { data } : {}) },
    });
  };

  return async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'content-type');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    if (req.method === 'GET') {
      res.status(200).json({
        service: 'rootline-a2a',
        status: 'ok',
        network: 'concordium-testnet',
        protocol: 'A2A JSON-RPC 2.0',
        agentCard: 'https://rootline-fawn.vercel.app/.well-known/agent-card.json',
        agentCards: [1703, 1704, 1705, 1754].map(
          (token) => `https://rootline-fawn.vercel.app/app/a2a/${token}.json`,
        ),
        methods: ['SendMessage', 'message/send', 'GetTask', 'tasks/get'],
        task:
          'POST /a2a JSON-RPC SendMessage with a data part {agent, action, amountCcd?, passports} (passports leaf first, root last). Authority is verified against the live registry before the task is accepted. ALLOW completes with the decision artifact. DENY returns a rejected task with the reason.',
      });
      return;
    }
    if (req.method !== 'POST') {
      res.status(405).json({ error: 'METHOD_NOT_ALLOWED', explanation: 'Use GET for status or POST JSON-RPC.' });
      return;
    }
    if (requestBodyTooLarge(req.body)) {
      rpcError(res, null, -32600, `Request body exceeds the ${MAX_REQUEST_BODY_BYTES / 1024}KB limit.`);
      return;
    }
    const rpc = rpcSchema.safeParse(req.body);
    if (!rpc.success) {
      rpcError(res, null, -32600, 'Invalid JSON-RPC request.');
      return;
    }
    const { id, method, params } = rpc.data;

    if (method === 'GetTask' || method === 'tasks/get') {
      const taskId =
        params !== null && typeof params === 'object'
          ? ((params as Record<string, unknown>).id ?? (params as Record<string, unknown>).taskId)
          : undefined;
      const task = typeof taskId === 'string' ? tasks.get(taskId) : undefined;
      if (!task) {
        rpcError(res, id, -32001, 'Task not found. Tasks are synchronous and terminal on return; send the task again to re-verify.');
        return;
      }
      res.status(200).json({ jsonrpc: '2.0', id: id ?? null, result: task });
      return;
    }

    if (method !== 'SendMessage' && method !== 'message/send') {
      rpcError(res, id, -32601, `Method not found: ${method}. Supported: SendMessage, message/send, GetTask, tasks/get.`);
      return;
    }

    const parsed = taskDataSchema.safeParse(extractTaskData(params));
    if (!parsed.success) {
      rpcError(res, id, -32602, 'Invalid task params. Send a data part {agent, action, amountCcd?, passports} with passports leaf first, root last.', {
        issues: parsed.error.issues.map((issue) => ({
          path: issue.path.join('.'),
          message: issue.message,
        })),
      });
      return;
    }
    const { agent, action, amountCcd, passports } = parsed.data;
    const taskId = randomUUID();
    const contextId = randomUUID();
    const now = new Date().toISOString();

    let decision: VerifyDecision;
    try {
      decision = await verify(agent, action, amountCcd, passports as Passport[]);
    } catch (error) {
      // Fail closed: registry unreachable means the task fails, never
      // a guessed ALLOW.
      const task: StoredTask = {
        id: taskId,
        contextId,
        status: {
          state: 'failed',
          timestamp: now,
          message: agentMessage(
            'Authority could not be verified because the registry could not be reached. Failing closed.',
            { decision: 'DENY', reason: 'REGISTRY_UNAVAILABLE' },
          ),
        },
      };
      tasks.set(taskId, task);
      console.error(
        `[rootline-a2a] registry read failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(200).json({ jsonrpc: '2.0', id: id ?? null, result: task });
      return;
    }

    if (decision.decision !== 'ALLOW') {
      const task: StoredTask = {
        id: taskId,
        contextId,
        status: {
          state: 'rejected',
          timestamp: now,
          message: agentMessage(
            `Task rejected. Authority denied: ${decision.reason}. ${decision.explanation}`,
            {
              decision: decision.decision,
              reason: decision.reason,
              action,
              agent,
              rootPrincipal: decision.rootPrincipal,
              revocationDataAsOf: decision.revocationDataAsOf,
            },
          ),
        },
      };
      tasks.set(taskId, task);
      res.status(200).json({ jsonrpc: '2.0', id: id ?? null, result: task });
      return;
    }

    const chain = passports as Passport[];
    const leaf = chain[0]!;
    const artifactData = {
      decision: decision.decision,
      reason: decision.reason,
      explanation: decision.explanation,
      action,
      ...(amountCcd !== undefined ? { amountCcd } : {}),
      agent,
      rootPrincipal: decision.rootPrincipal,
      revocationDataAsOf: decision.revocationDataAsOf,
      ...(decision.revocationSnapshot ? { revocationSnapshot: decision.revocationSnapshot } : {}),
      chain: chain.map((passport) => ({
        passportId: passport.passportId,
        fingerprint: passport.fingerprint,
        tokenId: passport.agent.tokenId,
        depth: passport.depth,
        maxDepth: passport.maxDepth,
        permitted: passport.permitted,
        prohibited: passport.prohibited,
      })),
      delegation:
        chain.length > 1
          ? {
              leafDepth: leaf.depth,
              leafMaxDepth: leaf.maxDepth,
              hops: chain.length,
              note: 'Child authority is attenuated: permitted actions are a subset of the parent, remaining depth is smaller, and revoking any ancestor invalidates this branch at the next verification.',
            }
          : undefined,
    };
    const task: StoredTask = {
      id: taskId,
      contextId,
      status: {
        state: 'completed',
        timestamp: now,
        message: agentMessage(
          `Task completed. Authority verified: ALLOW ${action} for agent ${agent.tokenId}.`,
          artifactData,
        ),
      },
      artifacts: [
        {
          artifactId: randomUUID(),
          name: 'rootline-authority-decision',
          description: 'ROOTLINE verifier decision for this task, checked against the live registry before acceptance.',
          parts: [{ kind: 'data', data: artifactData }],
        },
      ],
    };
    tasks.set(taskId, task);
    if (tasks.size > MAX_STORED_TASKS) {
      const oldest = tasks.keys().next().value;
      if (oldest !== undefined) tasks.delete(oldest);
    }
    res.status(200).json({ jsonrpc: '2.0', id: id ?? null, result: task });
  };
}

/** True when a request body is an A2A JSON-RPC call, for handler dispatch. */
export function isA2aRpcBody(body: unknown): boolean {
  if (body === null || typeof body !== 'object') return false;
  const b = body as Record<string, unknown>;
  return (
    b.jsonrpc === '2.0' &&
    typeof b.method === 'string' &&
    ['SendMessage', 'message/send', 'GetTask', 'tasks/get'].includes(b.method)
  );
}
