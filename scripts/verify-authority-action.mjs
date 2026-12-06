#!/usr/bin/env node
/**
 * ROOTLINE Verify Authority, the runner for the GitHub Action.
 *
 * Checks one agent and one action against the ROOTLINE public
 * verifier and exits on the decision, so a CI job never deploys or
 * pays for an agent that has no authority to act. Plain Node, zero
 * dependencies, global fetch only.
 *
 * Inputs come from the Actions INPUT_* environment variables:
 *   INPUT_AGENT          agent token number (for example 1705) or a
 *                        16 character hex token id
 *   INPUT_ACTION         action to check (for example READ_DATA)
 *   INPUT_PASSPORTS      passport chain as JSON, leaf first, root
 *                        last; give this or INPUT_PASSPORTS_FILE
 *   INPUT_PASSPORTS_FILE path to a file holding the passport chain
 *                        JSON; give this or INPUT_PASSPORTS
 *   INPUT_VERIFIER_URL   public verifier endpoint
 *   INPUT_FAIL_ON_DENY   "true" or "false", default "true"
 *
 * Exit codes: 0 when the verifier allows, or when it denies and
 * fail on deny is false; 1 when the verifier denies and fail on deny
 * is true; 2 for bad input, an unreadable file, an unexpected
 * verifier status, a malformed verifier answer, or a verifier that
 * cannot be reached. Every input is validated before any network
 * call. The passports are public, signed, verifiable claims; nothing
 * secret is read, printed, or sent.
 */
import { readFile } from 'node:fs/promises';
import { appendFileSync } from 'node:fs';

const DEFAULT_VERIFIER_URL = 'https://rootline-fawn.vercel.app/api/verify-authority';
const REGISTRY_CONTRACT = { index: 12802, subindex: 0 };
const REQUEST_TIMEOUT_MS = 20000;
const ACTION_PATTERN = /^[A-Z][A-Z0-9_]*$/;
const HEX_TOKEN_ID_PATTERN = /^[0-9a-f]{16}$/;

function fail(message) {
  console.error(`ROOTLINE verify authority: ${message}`);
  process.exitCode = 2;
}

function readInput(name) {
  const value = process.env[`INPUT_${name}`];
  return value === undefined ? '' : value.trim();
}

function parseFailOnDeny(raw) {
  if (raw === '') return true;
  const lowered = raw.toLowerCase();
  if (lowered === 'true') return true;
  if (lowered === 'false') return false;
  return null;
}

/** Decimal token number to the 16 character lowercase hex token id (8 little endian bytes). */
function tokenNumberToHex(raw) {
  if (!/^[0-9]+$/.test(raw)) return null;
  let n;
  try {
    n = BigInt(raw);
  } catch {
    return null;
  }
  if (n <= 0n || n > 0xffffffffffffffffn) return null;
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64LE(n);
  return bytes.toString('hex');
}

function parseAgent(raw) {
  if (raw === '') return null;
  if (HEX_TOKEN_ID_PATTERN.test(raw)) return raw;
  return tokenNumberToHex(raw);
}

function parsePassports(raw, source) {
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { ok: false, error: `the passport chain from ${source} is not valid JSON` };
  }
  if (!Array.isArray(parsed) || parsed.length === 0) {
    return { ok: false, error: `the passport chain from ${source} is not a non empty array` };
  }
  for (const entry of parsed) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      return { ok: false, error: `the passport chain from ${source} holds an entry that is not an object` };
    }
  }
  return { ok: true, passports: parsed };
}

function writeOutputs(decision, reason) {
  const outFile = process.env.GITHUB_OUTPUT;
  if (!outFile) return;
  appendFileSync(outFile, `decision=${decision}\nreason=${reason}\n`);
}

async function main() {
  const agentRaw = readInput('AGENT');
  const action = readInput('ACTION');
  const passportsRaw = readInput('PASSPORTS');
  const passportsFile = readInput('PASSPORTS_FILE');
  const verifierUrlRaw = readInput('VERIFIER_URL');
  const failOnDenyRaw = readInput('FAIL_ON_DENY');

  const tokenId = parseAgent(agentRaw);
  if (tokenId === null) {
    fail('agent must be a token number (for example 1705) or a 16 character hex token id');
    return;
  }
  if (!ACTION_PATTERN.test(action)) {
    fail('action must be uppercase letters, digits and underscores, for example READ_DATA');
    return;
  }
  const failOnDeny = parseFailOnDeny(failOnDenyRaw);
  if (failOnDeny === null) {
    fail('fail on deny must be "true" or "false"');
    return;
  }
  let verifierUrl = verifierUrlRaw === '' ? DEFAULT_VERIFIER_URL : verifierUrlRaw;
  try {
    const parsed = new URL(verifierUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      fail('verifier url must use http or https');
      return;
    }
    verifierUrl = parsed.toString();
  } catch {
    fail('verifier url is not a valid URL');
    return;
  }
  if (passportsRaw !== '' && passportsFile !== '') {
    fail('give passports or passports-file, not both');
    return;
  }
  if (passportsRaw === '' && passportsFile === '') {
    fail('give passports or passports-file');
    return;
  }
  let chain;
  if (passportsRaw !== '') {
    const parsed = parsePassports(passportsRaw, 'passports');
    if (!parsed.ok) {
      fail(parsed.error);
      return;
    }
    chain = parsed.passports;
  } else {
    let text;
    try {
      text = await readFile(passportsFile, 'utf8');
    } catch (error) {
      fail(`passports file could not be read: ${error instanceof Error ? error.message : String(error)}`);
      return;
    }
    const parsed = parsePassports(text, 'passports-file');
    if (!parsed.ok) {
      fail(parsed.error);
      return;
    }
    chain = parsed.passports;
  }

  const agent = { registryContract: REGISTRY_CONTRACT, tokenId };
  let res;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    try {
      res = await fetch(verifierUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ agent, action, passports: chain }),
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
  } catch (error) {
    if (error instanceof Error && error.name === 'AbortError') {
      fail('the verifier did not answer within 20 seconds');
    } else {
      fail(`the verifier could not be reached: ${error instanceof Error ? error.message : String(error)}`);
    }
    return;
  }
  let body;
  try {
    body = await res.json();
  } catch {
    fail(`the verifier answered HTTP ${res.status} with a body that is not JSON`);
    return;
  }
  if (!res.ok) {
    const detail = body && typeof body === 'object' && typeof body.error === 'string' ? body.error : `HTTP ${res.status}`;
    fail(`the verifier refused the request: ${detail}`);
    return;
  }
  if (
    !body ||
    typeof body !== 'object' ||
    (body.decision !== 'ALLOW' && body.decision !== 'DENY') ||
    typeof body.reason !== 'string'
  ) {
    fail('the verifier answer has no decision and reason');
    return;
  }
  console.log(`Decision: ${body.decision}`);
  console.log(`Reason: ${body.reason}`);
  if (typeof body.explanation === 'string' && body.explanation !== '') {
    console.log(body.explanation);
  }
  writeOutputs(body.decision, body.reason);
  if (body.decision === 'DENY' && failOnDeny) {
    process.exitCode = 1;
    return;
  }
  process.exitCode = 0;
}

await main();
