/**
 * Rogue Subagent Test demo tests. Mock mode only: in memory fake
 * registry client, no chain, no network.
 */
import { afterEach, describe, expect, test } from 'vitest';
import { runRogueSubagentTest } from '../src/demo/rogue-subagent.js';

const originalLog = console.log;
const originalError = console.error;
let captured: string[] = [];

function captureOutput(): void {
  captured = [];
  console.log = (...args: unknown[]) => {
    captured.push(args.map((arg) => String(arg)).join(' '));
  };
  console.error = (...args: unknown[]) => {
    captured.push(args.map((arg) => String(arg)).join(' '));
  };
}

afterEach(() => {
  console.log = originalLog;
  console.error = originalError;
});

describe('runRogueSubagentTest in mock mode', () => {
  test('runs end to end and prints all six steps with the expected reason codes', async () => {
    captureOutput();
    try {
      await runRogueSubagentTest();
    } finally {
      console.log = originalLog;
      console.error = originalError;
    }
    const output = captured.join('\n');
    for (const step of ['Step 1', 'Step 2', 'Step 3', 'Step 4', 'Step 5', 'Step 6']) {
      expect(output).toContain(step);
    }
    expect(output).toContain('PERMISSION_EXCEEDS_PARENT');
    expect(output).toContain('ACTION_NOT_PERMITTED');
    expect(output).toContain('ALLOW');
    expect(output).toContain('REVOKED_ANCESTOR');
    expect(output).toContain('402 for 1 test CCD');
    expect(output).toContain('Blast radius preview');
    expect(output).toContain('Zero permission escalation');
  });

  test('says steps 3 and 4 are different checks', async () => {
    captureOutput();
    try {
      await runRogueSubagentTest();
    } finally {
      console.log = originalLog;
      console.error = originalError;
    }
    const output = captured.join('\n');
    expect(output).toContain('different check');
    expect(output).toContain('delegation time');
    expect(output).toContain('action time');
  });

  test('prints the expected decision next to the actual decision in each step', async () => {
    captureOutput();
    try {
      await runRogueSubagentTest();
    } finally {
      console.log = originalLog;
      console.error = originalError;
    }
    const output = captured.join('\n');
    expect(output.match(/Expected decision:/g)?.length).toBeGreaterThanOrEqual(6);
    expect(output.match(/Actual decision:/g)?.length).toBeGreaterThanOrEqual(6);
  });
});
