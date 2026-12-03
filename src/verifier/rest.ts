/**
 * REST mirror of the verifier MCP tools, for the demo merchant and
 * the dashboard. ARCHITECTURE.md section 9. Implemented Day 5 (6 December).
 *
 * POST /verify-authority, POST /trace-authority, POST /check-attenuation,
 * POST /revoke-delegation, POST /simulate-revocation.
 *
 * JSON in, JSON out, mirroring the MCP tools exactly: the same core
 * operations from src/verifier/mcp.ts answer both surfaces, so a REST
 * decision and an MCP decision for the same input are the same decision.
 * Input validation failures return 400 with a short error object, never a
 * stack trace. A verification DENY is a successful answer (200), not an
 * error: only malformed input or a service failure changes the status.
 */
import express, { type Express, type Request, type Response } from 'express';
import { z } from 'zod';
import {
  checkAttenuationRequest,
  passportSchema,
  revokeDelegation,
  revocationAuthorizationSchema,
  simulateRevocationRequest,
  tokenAddressSchema,
  traceAuthority,
  verifyAuthority,
  type VerifierDeps,
  type VerifierError,
} from './mcp.js';
import type { Passport } from '../passport/types.js';

const verifyAuthorityBody = z.object({
  agent: tokenAddressSchema,
  action: z.string().min(1),
  amountCcd: z.number().optional(),
});

const traceAuthorityBody = z.object({
  agent: tokenAddressSchema,
});

const checkAttenuationBody = z.object({
  parentPassport: passportSchema,
  childPassport: passportSchema,
});

const revokeDelegationBody = z.object({
  passportFingerprint: z.string().min(1),
  reason: z.string().min(1),
  revoker: z.string().min(1),
  // P0 fix: a bare revoker string is a claim, not proof. The signed
  // authorization (fingerprint + reason + nonce + expiry) is required.
  authorization: revocationAuthorizationSchema,
});

const simulateRevocationBody = z.object({
  passportFingerprint: z.string().min(1),
});

type Handler = (req: Request, res: Response) => Promise<void>;

function invalidInput(res: Response, error: z.ZodError): void {
  res.status(400).json({
    error: 'INVALID_INPUT',
    explanation: 'Request body failed validation.',
    issues: error.issues.map((issue) => ({
      path: issue.path.join('.'),
      message: issue.message,
    })),
  });
}

function errorStatus(error: VerifierError): number {
  switch (error.error) {
    case 'UNKNOWN_AGENT':
    case 'PASSPORT_NOT_FOUND':
      return 404;
    case 'NOT_AUTHORISED':
    case 'INVALID_AUTHORIZATION':
      return 403;
    case 'REPLAYED_AUTHORIZATION':
      return 409;
    case 'REGISTRY_UNAVAILABLE':
      return 502;
    case 'ANCHOR_FAILED':
    case 'CHAIN_BROKEN':
    case 'CHAIN_TOO_DEEP':
      return 500;
    default:
      return 500;
  }
}

function wrap(handler: Handler): Handler {
  return async (req, res) => {
    try {
      await handler(req, res);
    } catch (error) {
      console.error(`[rootline-verifier-rest] handler failed: ${error instanceof Error ? error.message : String(error)}`);
      if (!res.headersSent) {
        res.status(500).json({ error: 'INTERNAL_ERROR', explanation: 'The verifier failed to answer.' });
      }
    }
  };
}

export function registerVerifierRoutes(app: Express, deps: VerifierDeps): void {
  app.use(express.json());

  app.post(
    '/verify-authority',
    wrap(async (req, res) => {
      const parsed = verifyAuthorityBody.safeParse(req.body);
      if (!parsed.success) {
        invalidInput(res, parsed.error);
        return;
      }
      const decision = await verifyAuthority(deps, parsed.data);
      res.status(200).json(decision);
    }),
  );

  app.post(
    '/trace-authority',
    wrap(async (req, res) => {
      const parsed = traceAuthorityBody.safeParse(req.body);
      if (!parsed.success) {
        invalidInput(res, parsed.error);
        return;
      }
      const result = await traceAuthority(deps, parsed.data.agent);
      if ('error' in result) {
        res.status(errorStatus(result)).json(result);
        return;
      }
      res.status(200).json(result);
    }),
  );

  app.post(
    '/check-attenuation',
    wrap(async (req, res) => {
      const parsed = checkAttenuationBody.safeParse(req.body);
      if (!parsed.success) {
        invalidInput(res, parsed.error);
        return;
      }
      res.status(200).json(
        checkAttenuationRequest(
          parsed.data.parentPassport as Passport,
          parsed.data.childPassport as Passport,
        ),
      );
    }),
  );

  app.post(
    '/revoke-delegation',
    wrap(async (req, res) => {
      const parsed = revokeDelegationBody.safeParse(req.body);
      if (!parsed.success) {
        invalidInput(res, parsed.error);
        return;
      }
      const result = await revokeDelegation(deps, parsed.data);
      if ('error' in result) {
        res.status(errorStatus(result)).json(result);
        return;
      }
      res.status(200).json(result);
    }),
  );

  app.post(
    '/simulate-revocation',
    wrap(async (req, res) => {
      const parsed = simulateRevocationBody.safeParse(req.body);
      if (!parsed.success) {
        invalidInput(res, parsed.error);
        return;
      }
      const result = simulateRevocationRequest(deps, parsed.data.passportFingerprint);
      if ('error' in result) {
        res.status(errorStatus(result)).json(result);
        return;
      }
      res.status(200).json(result);
    }),
  );
}
