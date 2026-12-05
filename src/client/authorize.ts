/**
 * authorize() client SDK for the ROOTLINE public verifier.
 *
 * A thin wrapper a third party can drop into any service that wants to
 * ask ROOTLINE whether an agent may act. It POSTs {agent, action,
 * amountCcd?, passports} to the public verifier and returns the
 * decision. Fetch only, no Node only imports, so it works in Node and
 * in a browser.
 *
 * Spend limits: amountCcd is sent when given, and the verifier
 * enforces the spend limit server side from the passport constraints
 * (the engine denies with SPEND_LIMIT_EXCEEDED). This client never
 * decides a spend on its own.
 *
 * Fail closed: a verifier that answers with an error status, or that
 * cannot be reached at all, throws. A DENY is a normal answer, not an
 * error, and is returned as a decision. This client never returns a
 * guessed ALLOW.
 */
import type {
  Passport,
  ReasonCode,
  RevocationSnapshot,
  TokenAddress,
} from '../passport/types.js';

/** The live public verifier. Override per call with verifierUrl. */
export const DEFAULT_VERIFIER_URL =
  'https://rootline-fawn.vercel.app/api/verify-authority';

export interface AuthorizeOptions {
  /** The acting agent: {registryContract: {index: 12802, subindex: 0}, tokenId}. */
  agent: TokenAddress;
  /** The action to check, for example READ_DATA or MAKE_PURCHASE. */
  action: string;
  /** Amount in CCD for a spend action. Sent when given, enforced server side. */
  amountCcd?: number;
  /** The passport chain, leaf first, root last. At least one passport. */
  passports: Passport[];
  /** Verifier base URL. Defaults to the live public verifier. */
  verifierUrl?: string;
}

export interface AuthorizeResult {
  decision: 'ALLOW' | 'DENY';
  reason: ReasonCode;
  /** Human readable explanation from the verifier. */
  explanation: string;
  /** Finalized block snapshot the revocation data is current as of, when present. */
  revocationSnapshot?: RevocationSnapshot;
  /** The full decision object exactly as the verifier returned it. */
  raw: unknown;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function validateAgent(agent: unknown): asserts agent is TokenAddress {
  if (!isRecord(agent)) {
    throw new Error('authorize: agent must be an object with registryContract and tokenId');
  }
  const contract = agent.registryContract;
  if (
    !isRecord(contract) ||
    !Number.isInteger(contract.index) ||
    !Number.isInteger(contract.subindex)
  ) {
    throw new Error('authorize: agent.registryContract must have integer index and subindex');
  }
  if (typeof agent.tokenId !== 'string' || agent.tokenId.length === 0) {
    throw new Error('authorize: agent.tokenId must be a non empty string');
  }
}

export async function authorize(options: AuthorizeOptions): Promise<AuthorizeResult> {
  if (!isRecord(options)) {
    throw new Error('authorize: options must be an object');
  }
  validateAgent(options.agent);
  if (typeof options.action !== 'string' || options.action.length === 0) {
    throw new Error('authorize: action must be a non empty string');
  }
  if (!Array.isArray(options.passports) || options.passports.length === 0) {
    throw new Error('authorize: passports must be a non empty array, leaf first, root last');
  }
  if (
    options.amountCcd !== undefined &&
    (!Number.isFinite(options.amountCcd) || options.amountCcd < 0)
  ) {
    throw new Error('authorize: amountCcd must be a finite number of zero or more');
  }
  const verifierUrl = options.verifierUrl ?? DEFAULT_VERIFIER_URL;
  if (typeof verifierUrl !== 'string' || verifierUrl.length === 0) {
    throw new Error('authorize: verifierUrl must be a non empty string');
  }

  const body: Record<string, unknown> = {
    agent: options.agent,
    action: options.action,
    passports: options.passports,
  };
  if (options.amountCcd !== undefined) {
    body.amountCcd = options.amountCcd;
  }

  let res: Response;
  try {
    res = await fetch(verifierUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
  } catch (error) {
    throw new Error(
      `authorize: verifier at ${verifierUrl} could not be reached: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }

  if (!res.ok) {
    const detail = await res.text().catch(() => '');
    throw new Error(
      `authorize: verifier answered ${res.status}${detail ? `: ${detail.slice(0, 200)}` : ''}`,
    );
  }

  const parsed: unknown = await res.json();
  if (
    !isRecord(parsed) ||
    (parsed.decision !== 'ALLOW' && parsed.decision !== 'DENY') ||
    typeof parsed.reason !== 'string' ||
    typeof parsed.explanation !== 'string'
  ) {
    throw new Error('authorize: verifier answered with a decision this client does not understand');
  }

  return {
    decision: parsed.decision,
    reason: parsed.reason as ReasonCode,
    explanation: parsed.explanation,
    ...(isRecord(parsed.revocationSnapshot)
      ? { revocationSnapshot: parsed.revocationSnapshot as unknown as RevocationSnapshot }
      : {}),
    raw: parsed,
  };
}
