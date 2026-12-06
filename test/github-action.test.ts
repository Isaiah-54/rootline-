/**
 * GitHub Action runner tests. The runner is a plain Node script with
 * zero dependencies, so these tests spawn it as a subprocess with
 * INPUT_* env vars against a local mock verifier, the same way the
 * Action runs it in CI. No live chain, no network beyond localhost:
 * the mock answers ALLOW for READ_DATA and DENY for MAKE_PURCHASE,
 * and the error cases are driven by the action name or by closing
 * the server. The live end to end check (the script against the real
 * public verifier with the real public passports) is a manual step
 * recorded in docs/github-action.md, not a unit test.
 */
import { describe, test, expect, beforeAll, afterAll } from 'vitest';
import { execFile } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

// Resolve the repo root by walking up from this file until action.yml
// and package.json are found. `npm run build` compiles the tests into
// dist/, and vitest also runs that compiled copy, where
// import.meta.url points under dist/ instead of test/.
function findRepoRoot(): string {
  let dir = dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 6; i++) {
    if (existsSync(join(dir, 'action.yml')) && existsSync(join(dir, 'package.json'))) return dir;
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return dir;
}

const ROOT = findRepoRoot();
const SCRIPT = join(ROOT, 'scripts', 'verify-authority-action.mjs');

const CHAIN = [{ passportId: 'rl_test', fingerprint: '00'.repeat(32) }];

interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

function runScript(env: Record<string, string>): Promise<RunResult> {
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      [SCRIPT],
      { env: { ...process.env, ...env }, timeout: 30000 },
      (error, stdout, stderr) => {
        resolve({
          code: error === null ? 0 : typeof error.code === 'number' ? error.code : -1,
          stdout: String(stdout),
          stderr: String(stderr),
        });
      },
    );
  });
}

/**
 * Mock verifier. READ_DATA allows, MAKE_PURCHASE denies with
 * ACTION_NOT_PERMITTED, BREAK_500 answers 500, BREAK_HTML answers
 * 200 with a body that is not JSON, anything else answers 400.
 * The mock does not validate passports: the runner checks the chain
 * shape before it calls, and the real verifier checks the rest.
 */
let mockUrl = '';
let server: ReturnType<typeof createServer> | null = null;

beforeAll(
  () =>
    new Promise<void>((resolve) => {
      server = createServer((req, res) => {
        let text = '';
        req.on('data', (chunk) => {
          text += chunk;
        });
        req.on('end', () => {
          let action = '';
          try {
            action = JSON.parse(text).action ?? '';
          } catch {
            action = '';
          }
          if (action === 'BREAK_500') {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'REGISTRY_UNAVAILABLE' }));
            return;
          }
          if (action === 'BREAK_HTML') {
            res.writeHead(200, { 'Content-Type': 'text/html' });
            res.end('<html>not json</html>');
            return;
          }
          if (action === 'READ_DATA') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ decision: 'ALLOW', reason: 'ALLOWED', explanation: 'The action is permitted.' }));
            return;
          }
          if (action === 'MAKE_PURCHASE') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                decision: 'DENY',
                reason: 'ACTION_NOT_PERMITTED',
                explanation: 'The agent was never granted MAKE_PURCHASE.',
              }),
            );
            return;
          }
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'INVALID_INPUT' }));
        });
      });
      server.listen(0, '127.0.0.1', () => {
        const address = server!.address();
        const port = typeof address === 'object' && address !== null ? address.port : 0;
        mockUrl = `http://127.0.0.1:${port}/api/verify-authority`;
        resolve();
      });
    }),
);

afterAll(
  () =>
    new Promise<void>((resolve) => {
      if (server === null) return resolve();
      server.close(() => resolve());
    }),
);

function baseEnv(overrides: Record<string, string> = {}): Record<string, string> {
  return {
    INPUT_AGENT: '1705',
    INPUT_ACTION: 'READ_DATA',
    INPUT_PASSPORTS: JSON.stringify(CHAIN),
    INPUT_VERIFIER_URL: mockUrl,
    INPUT_FAIL_ON_DENY: 'true',
    ...overrides,
  };
}

describe('verify-authority-action runner', () => {
  test('ALLOW exits 0 and prints the decision and reason', async () => {
    const run = await runScript(baseEnv());
    expect(run.code).toBe(0);
    expect(run.stdout).toContain('Decision: ALLOW');
    expect(run.stdout).toContain('Reason: ALLOWED');
  });

  test('a hex token id is accepted and resolves to the same agent', async () => {
    const run = await runScript(baseEnv({ INPUT_AGENT: 'a906000000000000' }));
    expect(run.code).toBe(0);
    expect(run.stdout).toContain('Decision: ALLOW');
  });

  test('DENY exits 1 when fail on deny is true', async () => {
    const run = await runScript(baseEnv({ INPUT_ACTION: 'MAKE_PURCHASE' }));
    expect(run.code).toBe(1);
    expect(run.stdout).toContain('Decision: DENY');
    expect(run.stdout).toContain('Reason: ACTION_NOT_PERMITTED');
  });

  test('DENY exits 0 when fail on deny is false', async () => {
    const run = await runScript(baseEnv({ INPUT_ACTION: 'MAKE_PURCHASE', INPUT_FAIL_ON_DENY: 'false' }));
    expect(run.code).toBe(0);
    expect(run.stdout).toContain('Decision: DENY');
  });

  test('decision and reason are written to the GitHub outputs file', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'rootline-action-'));
    const outFile = join(dir, 'outputs');
    await writeFile(outFile, '', 'utf8');
    const run = await runScript(baseEnv({ GITHUB_OUTPUT: outFile }));
    expect(run.code).toBe(0);
    const written = await readFile(outFile, 'utf8');
    expect(written).toContain('decision=ALLOW');
    expect(written).toContain('reason=ALLOWED');
  });

  test('a passports file is read and verified', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'rootline-action-'));
    const chainFile = join(dir, 'chain.json');
    await writeFile(chainFile, JSON.stringify(CHAIN), 'utf8');
    const run = await runScript(baseEnv({ INPUT_PASSPORTS: '', INPUT_PASSPORTS_FILE: chainFile }));
    expect(run.code).toBe(0);
    expect(run.stdout).toContain('Decision: ALLOW');
  });

  test('a verifier that cannot be reached exits 2', async () => {
    const run = await runScript(baseEnv({ INPUT_VERIFIER_URL: 'http://127.0.0.1:1/api/verify-authority' }));
    expect(run.code).toBe(2);
    expect(run.stderr).toContain('could not be reached');
  });

  test('a verifier 500 exits 2', async () => {
    const run = await runScript(baseEnv({ INPUT_ACTION: 'BREAK_500' }));
    expect(run.code).toBe(2);
    expect(run.stderr).toContain('refused the request');
  });

  test('a verifier answer that is not JSON exits 2', async () => {
    const run = await runScript(baseEnv({ INPUT_ACTION: 'BREAK_HTML' }));
    expect(run.code).toBe(2);
    expect(run.stderr).toContain('not JSON');
  });

  test('missing passports exits 2 before any network call', async () => {
    const run = await runScript(
      baseEnv({ INPUT_PASSPORTS: '', INPUT_VERIFIER_URL: 'http://127.0.0.1:1/api/verify-authority' }),
    );
    expect(run.code).toBe(2);
    expect(run.stderr).toContain('give passports or passports-file');
  });

  test('malformed passport JSON exits 2', async () => {
    const run = await runScript(baseEnv({ INPUT_PASSPORTS: '{not json' }));
    expect(run.code).toBe(2);
    expect(run.stderr).toContain('not valid JSON');
  });

  test('both passports and passports-file exits 2', async () => {
    const run = await runScript(baseEnv({ INPUT_PASSPORTS_FILE: 'chain.json' }));
    expect(run.code).toBe(2);
    expect(run.stderr).toContain('not both');
  });

  test('an unreadable passports file exits 2', async () => {
    const run = await runScript(baseEnv({ INPUT_PASSPORTS: '', INPUT_PASSPORTS_FILE: 'no-such-file.json' }));
    expect(run.code).toBe(2);
    expect(run.stderr).toContain('could not be read');
  });

  test('a bad agent exits 2', async () => {
    const run = await runScript(baseEnv({ INPUT_AGENT: 'not-a-token' }));
    expect(run.code).toBe(2);
    expect(run.stderr).toContain('agent must be a token number');
  });

  test('a bad action exits 2', async () => {
    const run = await runScript(baseEnv({ INPUT_ACTION: 'read-data' }));
    expect(run.code).toBe(2);
    expect(run.stderr).toContain('action must be uppercase');
  });

  test('a bad fail on deny exits 2', async () => {
    const run = await runScript(baseEnv({ INPUT_FAIL_ON_DENY: 'maybe' }));
    expect(run.code).toBe(2);
    expect(run.stderr).toContain('fail on deny');
  });
});
