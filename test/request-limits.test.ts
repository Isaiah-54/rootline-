/**
 * Shared request-limit tests. No live chain, no network: the limits are
 * pure values and pure functions, so they are tested directly here, and
 * each endpoint's own test file proves its handler enforces them.
 */
import { describe, test, expect } from 'vitest';
import {
  MAX_ACTION_LENGTH,
  MAX_PASSPORT_CHAIN_LENGTH,
  MAX_REQUEST_BODY_BYTES,
  requestBodySizeBytes,
  requestBodyTooLarge,
} from '../src/http/request-limits.js';

describe('request limits', () => {
  test('the chain cap is the deepest legal delegation chain', () => {
    expect(MAX_PASSPORT_CHAIN_LENGTH).toBe(4);
  });

  test('the body cap is 256KB', () => {
    expect(MAX_REQUEST_BODY_BYTES).toBe(256 * 1024);
  });

  test('the action cap is 64 characters', () => {
    expect(MAX_ACTION_LENGTH).toBe(64);
  });

  test('a small body is under the cap', () => {
    expect(requestBodyTooLarge({ agent: 'x', action: 'READ_DATA' })).toBe(false);
    expect(requestBodySizeBytes({ agent: 'x' })).toBeLessThan(MAX_REQUEST_BODY_BYTES);
  });

  test('a body over 256KB is over the cap', () => {
    expect(requestBodyTooLarge({ padding: 'x'.repeat(300 * 1024) })).toBe(true);
  });

  test('an unserialisable body counts as oversized', () => {
    const circular: Record<string, unknown> = {};
    circular.self = circular;
    expect(requestBodyTooLarge(circular)).toBe(true);
  });
});
