/**
 * Dashboard HTTP tests. Starts Express on port 0 and uses fetch.
 * No chain, no network beyond localhost.
 */
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterEach, describe, expect, test } from 'vitest';
import { createDashboardApp } from '../src/dashboard/server.js';
import { NOW, makeDemoChain } from './fixtures.js';

const servers: Server[] = [];

afterEach(() => {
  for (const server of servers.splice(0)) {
    server.close();
  }
});

async function startApp(chain = makeDemoChain(), options?: { revocations?: Set<string> }): Promise<string> {
  const app = createDashboardApp({
    passports: chain.all,
    rootFingerprint: chain.root.fingerprint,
    rootPrincipal: chain.rootPrincipal,
    revocations: options?.revocations,
    now: NOW,
  });
  const server = app.listen(0);
  servers.push(server);
  await new Promise<void>((resolve) => server.on('listening', resolve));
  const port = (server.address() as AddressInfo).port;
  return `http://127.0.0.1:${port}`;
}

function headings(html: string): string[] {
  return [...html.matchAll(/<h1>(.*?)<\/h1>/g)].map((match) => match[1]!);
}

describe('dashboard pages', () => {
  test('overview returns 200 and names all three agents', async () => {
    const base = await startApp();
    const res = await fetch(`${base}/`);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('Procurement Agent');
    expect(html).toContain('Research Agent');
    expect(html).toContain('Price Comparison Agent');
    expect(html).toContain('Authority chain overview');
  });

  test('agent page returns 200 with badge, chain, narrowing and expiry', async () => {
    const base = await startApp();
    const res = await fetch(`${base}/agent/0300000000000000`);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('Price Comparison Agent');
    expect(html).toContain('Valid');
    expect(html).toContain('9 December 2026');
    expect(html).toContain('Removed MAKE_PURCHASE');
    expect(html).toContain('READ_DATA');
  });

  test('graph page returns 200 with the tree from the root', async () => {
    const base = await startApp();
    const res = await fetch(`${base}/graph`);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('Authority graph');
    expect(html).toContain('Procurement Agent');
    expect(html).toContain('Research Agent');
    expect(html).toContain('Price Comparison Agent');
  });

  test('merchant page returns 200 with allow and deny screens', async () => {
    const base = await startApp();
    const res = await fetch(`${base}/merchant`);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('Dataset request');
    expect(html).toContain('Allow screen');
    expect(html).toContain('Deny screen');
    expect(html).toContain('ALLOW');
    expect(html).toContain('ACTION_NOT_PERMITTED');
    expect(html).toContain('402');
  });

  test('main headings contain no hyphen on any page', async () => {
    const base = await startApp();
    for (const path of ['/', '/agent/0100000000000000', '/agent/0200000000000000', '/agent/0300000000000000', '/graph', '/merchant']) {
      const res = await fetch(`${base}${path}`);
      expect(res.status).toBe(200);
      const html = await res.text();
      const found = headings(html);
      expect(found.length).toBeGreaterThan(0);
      for (const heading of found) {
        expect(heading).not.toContain('-');
      }
    }
  });

  test('revoked root shows the branch invalidated on the overview', async () => {
    const chain = makeDemoChain();
    const base = await startApp(chain, { revocations: new Set([chain.root.fingerprint]) });
    const res = await fetch(`${base}/`);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('Revoked');
    expect(html).toContain('Invalidated by ancestor');
  });

  test('unknown agent returns 404', async () => {
    const base = await startApp();
    const res = await fetch(`${base}/agent/0900000000000000`);
    expect(res.status).toBe(404);
  });
});
