/**
 * ROOTLINE dashboard. ARCHITECTURE.md sections 7 and 9, BUILD_PLAN.md Day 6.
 *
 * An Express app serving the dashboard. Data comes from a PassportSource
 * plus a verify function passed in by the caller. This module never calls
 * the chain directly. If no verify function is passed in, or the one
 * passed in throws, decisions fall back to a local check over the stored
 * passports (permitted and prohibited lists, revocation, expiry).
 *
 * Visible copy rule: no hyphens or dashes anywhere in headings, labels,
 * buttons or body copy. Numbers, code and URLs keep theirs.
 */
import express, { type Express } from 'express';
import { buildGraph, type GraphNode } from '../graph/simulator.js';
import { RegistryClient } from '../registry/client.js';
import { parseStrictIso8601Utc } from '../passport/dates.js';
import {
  loadPassportsFromStore,
  loadRevocationSenderFromEnv,
} from '../verifier/mcp.js';
import { registerVerifierRoutes } from '../verifier/rest.js';
import type {
  Passport,
  ReasonCode,
  TokenAddress,
  VerifyDecision,
} from '../passport/types.js';

/** Minimal passport store shape, as used by the dashboard. */
export interface PassportSource {
  get(fingerprint: string): Passport | undefined;
  all(): Passport[];
}

export type DashboardVerifyFn = (
  leafAgent: TokenAddress,
  action: string,
  facts: {
    chain: Passport[];
    anchors: Map<string, boolean>;
    revocations: Map<string, { revokedBy: string; revokedAt: string }>;
    registryStatus: Map<string, 'active' | 'revoked'>;
    rootAccountKeys: string[];
    revocationDataAsOf: string;
  },
) => VerifyDecision | Promise<VerifyDecision>;

export interface DashboardDeps {
  /** Passport store. Either source or passports must be given. */
  source?: PassportSource;
  passports?: Passport[];
  rootFingerprint: string;
  rootPrincipal?: string;
  verify?: DashboardVerifyFn;
  revocations?: Set<string>;
  /** Verifier clock, ISO 8601 UTC. Defaults to now. */
  now?: string;
  /** Display name per agent token id. Defaults are set by depth. */
  agentNames?: Record<string, string>;
  /** Price of the demo dataset in test CCD. Defaults to 1. */
  datasetPriceCcd?: number;
}

const MONTHS = [
  'January', 'February', 'March', 'April', 'May', 'June',
  'July', 'August', 'September', 'October', 'November', 'December',
];

function esc(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/** Render an ISO timestamp as plain words, with no hyphens. */
function formatTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  const day = date.getUTCDate();
  const month = MONTHS[date.getUTCMonth()];
  const year = date.getUTCFullYear();
  const hours = String(date.getUTCHours()).padStart(2, '0');
  const minutes = String(date.getUTCMinutes()).padStart(2, '0');
  return `${day} ${month} ${year} at ${hours}:${minutes} UTC`;
}

function statusLabel(status: GraphNode['status']): string {
  if (status === 'valid') return 'Valid';
  if (status === 'expired') return 'Expired';
  if (status === 'revoked') return 'Revoked';
  return 'Invalidated by ancestor';
}

function defaultAgentName(passport: Passport): string {
  if (passport.depth === 0) return 'Procurement Agent';
  if (passport.depth === 1) return 'Research Agent';
  if (passport.depth === 2) return 'Price Comparison Agent';
  return `Agent ${passport.agent.tokenId}`;
}

function page(title: string, heading: string, body: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<style>
* { box-sizing: border-box; }
body { margin: 0; padding: 16px; font-family: system-ui, sans-serif; background: #0b1f14; color: #e8f5ec; line-height: 1.5; }
main { max-width: 640px; margin: 0 auto; }
h1 { font-size: 26px; margin: 0 0 8px; }
h2 { font-size: 19px; margin: 24px 0 8px; }
p { margin: 8px 0; }
a { color: #7ee2a0; }
.card { background: #12291c; border: 1px solid #2c5a3d; border-radius: 10px; padding: 14px; margin: 12px 0; }
.badge { display: inline-block; background: #1d7a44; color: #ffffff; border-radius: 999px; padding: 4px 12px; font-size: 14px; }
.badge.bad { background: #a83232; }
.badge.warn { background: #8a6d1a; }
code { background: #0a1a10; border: 1px solid #2c5a3d; border-radius: 4px; padding: 1px 6px; font-size: 14px; word-break: break-all; }
ul { padding-left: 20px; }
li { margin: 4px 0; }
nav a { margin-right: 16px; }
.tree ul { list-style: none; border-left: 2px solid #2c5a3d; margin: 8px 0 8px 8px; padding-left: 16px; }
.small { color: #a9c6b2; font-size: 14px; }
</style>
</head>
<body>
<main>
<nav><a href="/">Overview</a><a href="/graph">Graph</a><a href="/merchant">Merchant</a></nav>
<h1>${esc(heading)}</h1>
${body}
</main>
</body>
</html>`;
}

function permissionChips(list: readonly string[]): string {
  if (list.length === 0) return '<p class="small">None listed</p>';
  return `<p>${list.map((item) => `<code>${esc(item)}</code>`).join(' ')}</p>`;
}

/** What narrowed at this hop relative to the parent passport. */
export function narrowedAtHop(parent: Passport, child: Passport): string[] {
  const narrowed: string[] = [];
  for (const permission of parent.permitted) {
    if (!child.permitted.includes(permission)) {
      narrowed.push(`Removed ${permission} from permitted actions`);
    }
  }
  for (const permission of child.prohibited) {
    if (!parent.prohibited.includes(permission)) {
      narrowed.push(`Added ${permission} to prohibited actions`);
    }
  }
  const childExpiryMs = parseStrictIso8601Utc(child.expiry);
  const parentExpiryMs = parseStrictIso8601Utc(parent.expiry);
  if (childExpiryMs !== null && parentExpiryMs !== null && childExpiryMs < parentExpiryMs) {
    narrowed.push('Expiry moved earlier');
  }
  const parentSpend = parent.constraints?.maxSpendCcd;
  const childSpend = child.constraints?.maxSpendCcd;
  if (parentSpend !== undefined && childSpend !== undefined && childSpend < parentSpend) {
    narrowed.push('Spend limit lowered');
  }
  if (parentSpend === undefined && childSpend !== undefined) {
    narrowed.push('Spend limit added');
  }
  if (narrowed.length === 0) narrowed.push('No change in authority at this hop');
  return narrowed;
}

function chainToRoot(source: PassportSource, leaf: Passport): Passport[] {
  const chain: Passport[] = [leaf];
  const seen = new Set<string>([leaf.fingerprint]);
  let current = leaf;
  while (current.parentPassportHash !== null) {
    const parent = source.get(current.parentPassportHash);
    if (!parent || seen.has(parent.fingerprint)) break;
    seen.add(parent.fingerprint);
    chain.push(parent);
    current = parent;
  }
  return chain;
}

export function createDashboardApp(deps: DashboardDeps): Express {
  const app = express();
  const source: PassportSource = deps.source ?? {
    get: (fingerprint: string) => (deps.passports ?? []).find((p) => p.fingerprint === fingerprint),
    all: () => [...(deps.passports ?? [])],
  };
  const revocations = deps.revocations ?? new Set<string>();
  const nowIso = deps.now ?? new Date().toISOString();
  const agentNames = deps.agentNames ?? {};
  const datasetPriceCcd = deps.datasetPriceCcd ?? 1;

  const nameFor = (passport: Passport): string =>
    agentNames[passport.agent.tokenId] ?? defaultAgentName(passport);

  const rootPrincipal =
    deps.rootPrincipal ?? source.get(deps.rootFingerprint)?.rootPrincipal ?? 'Unknown root principal';

  const statuses = (): Map<string, GraphNode['status']> => {
    const map = new Map<string, GraphNode['status']>();
    try {
      const graph = buildGraph(source.all(), deps.rootFingerprint, { revocations, now: nowIso });
      const walk = (node: GraphNode): void => {
        map.set(node.passport.fingerprint, node.status);
        for (const child of node.children) walk(child);
      };
      walk(graph);
    } catch {
      for (const passport of source.all()) map.set(passport.fingerprint, 'valid');
    }
    return map;
  };

  /** Local decision over stored passports, used when no verify fn is given. */
  const localDecide = (leaf: Passport, action: string): { reason: ReasonCode; explanation: string } => {
    const chain = chainToRoot(source, leaf);
    for (let i = 0; i < chain.length; i += 1) {
      const passport = chain[i]!;
      if (revocations.has(passport.fingerprint)) {
        if (i === 0) return { reason: 'REVOKED', explanation: 'This passport has been revoked.' };
        return { reason: 'REVOKED_ANCESTOR', explanation: 'An ancestor passport has been revoked, so the whole branch is invalid.' };
      }
      // Fail closed: an unparseable expiry or clock denies, never passes.
      const expiryMs = parseStrictIso8601Utc(passport.expiry);
      const nowMs = parseStrictIso8601Utc(nowIso);
      if (expiryMs === null || nowMs === null || nowMs > expiryMs) {
        return { reason: 'EXPIRED', explanation: 'A passport in the chain is past its expiry, or its expiry cannot be read.' };
      }
    }
    if (!leaf.permitted.includes(action as never)) {
      return { reason: 'ACTION_NOT_PERMITTED', explanation: `The agent was never granted ${action}.` };
    }
    if (leaf.prohibited.includes(action as never)) {
      return { reason: 'ACTION_PROHIBITED', explanation: `The agent was never granted ${action}. It is on the prohibited list.` };
    }
    return { reason: 'ALLOW', explanation: 'Chain valid. Action inside authority.' };
  };

  const decide = async (
    leaf: Passport,
    action: string,
  ): Promise<{ reason: ReasonCode; explanation: string }> => {
    if (deps.verify) {
      try {
        const chain = chainToRoot(source, leaf);
        const facts = {
          chain,
          anchors: new Map(chain.map((p) => [p.fingerprint, true] as [string, boolean])),
          revocations: new Map(
            [...revocations].map((fp) => [fp, { revokedBy: rootPrincipal, revokedAt: nowIso }] as [string, { revokedBy: string; revokedAt: string }]),
          ),
          registryStatus: new Map(chain.map((p) => [p.agent.tokenId, 'active' as const])),
          rootAccountKeys: [] as string[],
          revocationDataAsOf: nowIso,
        };
        const decision = await deps.verify(leaf.agent, action, facts);
        return { reason: decision.reason, explanation: decision.explanation };
      } catch {
        return localDecide(leaf, action);
      }
    }
    return localDecide(leaf, action);
  };

  const agentCard = (passport: Passport): string => {
    const status = statuses().get(passport.fingerprint) ?? 'valid';
    const badgeClass = status === 'valid' ? 'badge' : status === 'revoked' || status === 'invalidated-by-ancestor' ? 'badge bad' : 'badge warn';
    return `<div class="card">
<h2>${esc(nameFor(passport))}</h2>
<p><span class="${badgeClass}">${esc(statusLabel(status))}</span></p>
<p>Passport ${esc(passport.passportId)}</p>
<p>Depth ${passport.depth} of 3</p>
<p>Expiry ${esc(formatTime(passport.expiry))}</p>
<p>Permitted</p>
${permissionChips(passport.permitted)}
<p>Prohibited</p>
${permissionChips(passport.prohibited)}
<p><a href="/agent/${esc(passport.agent.tokenId)}">View agent</a></p>
</div>`;
  };

  app.get('/', (_req, res) => {
    let graph: GraphNode | null = null;
    try {
      graph = buildGraph(source.all(), deps.rootFingerprint, { revocations, now: nowIso });
    } catch {
      graph = null;
    }
    const passports = [...source.all()].sort((a, b) => a.depth - b.depth);
    const body = `<p>One human root. Three agents. One verifiable chain of authority.</p>
<p>Root principal <code>${esc(rootPrincipal)}</code></p>
<p>Registry contract 12802 subindex 0</p>
${graph ? `<p>Chain status ${esc(statusLabel(graph.status))}</p>` : ''}
${passports.map(agentCard).join('')}`;
    res.type('html').send(page('ROOTLINE Dashboard', 'Authority chain overview', body));
  });

  app.get('/agent/:tokenId', (req, res) => {
    const leaf = source.all().find((p) => p.agent.tokenId === req.params.tokenId);
    if (!leaf) {
      res.status(404).type('html').send(page('Agent not found', 'Agent not found', '<p>No passport in the store names this agent.</p><p><a href="/">Back to overview</a></p>'));
      return;
    }
    const chain = chainToRoot(source, leaf).reverse();
    const status = statuses().get(leaf.fingerprint) ?? 'valid';
    const badgeClass = status === 'valid' ? 'badge' : status === 'revoked' || status === 'invalidated-by-ancestor' ? 'badge bad' : 'badge warn';
    const hops = chain.map((passport, index) => {
      const parent = index === 0 ? null : chain[index - 1]!;
      const narrowed = parent ? narrowedAtHop(parent, passport) : ['Root passport granted by the human root principal'];
      const hopStatus = statuses().get(passport.fingerprint) ?? 'valid';
      return `<div class="card">
<h2>Hop ${index}: ${esc(nameFor(passport))}</h2>
<p><span class="${badgeClass}">${esc(statusLabel(hopStatus))}</span></p>
<p>Passport ${esc(passport.passportId)}</p>
<p>Expiry ${esc(formatTime(passport.expiry))}</p>
<p>What narrowed at this hop</p>
<ul>${narrowed.map((item) => `<li>${esc(item)}</li>`).join('')}</ul>
<p>Permitted</p>
${permissionChips(passport.permitted)}
<p>Prohibited</p>
${permissionChips(passport.prohibited)}
</div>`;
    }).join('');
    const body = `<p><span class="${badgeClass}">${esc(nameFor(leaf))} ${esc(statusLabel(status))}</span></p>
<p>Root principal <code>${esc(leaf.rootPrincipal)}</code></p>
<p>Passport ${esc(leaf.passportId)}</p>
<p>Expiry ${esc(formatTime(leaf.expiry))}</p>
${hops}
<p><a href="/">Back to overview</a></p>`;
    res.type('html').send(page(`${nameFor(leaf)}`, `${nameFor(leaf)}`, body));
  });

  app.get('/graph', (_req, res) => {
    let graph: GraphNode;
    try {
      graph = buildGraph(source.all(), deps.rootFingerprint, { revocations, now: nowIso });
    } catch {
      res.status(404).type('html').send(page('Graph', 'Authority graph', '<p>No root passport found in the store.</p><p><a href="/">Back to overview</a></p>'));
      return;
    }
    const renderNode = (node: GraphNode): string => {
      const children = node.children.map(renderNode).join('');
      return `<li><strong>${esc(nameFor(node.passport))}</strong> ${esc(statusLabel(node.status))}<br>
<span class="small">Passport ${esc(node.passport.passportId)} · Expiry ${esc(formatTime(node.passport.expiry))}</span>
${permissionChips(node.passport.permitted)}
${children ? `<ul>${children}</ul>` : ''}</li>`;
    };
    const body = `<p>Tree view from the human root. Each branch shows what each agent may do and whether its passport is still valid.</p>
<div class="tree"><ul>${renderNode(graph)}</ul></div>
<p><a href="/">Back to overview</a></p>`;
    res.type('html').send(page('Authority graph', 'Authority graph', body));
  });

  app.get('/merchant', async (_req, res) => {
    const leaf = [...source.all()].sort((a, b) => b.depth - a.depth)[0];
    if (!leaf) {
      res.status(404).type('html').send(page('Merchant', 'Dataset request', '<p>No agent passports in the store yet.</p><p><a href="/">Back to overview</a></p>'));
      return;
    }
    const allow = await decide(leaf, 'READ_DATA');
    const deny = await decide(leaf, 'MAKE_PURCHASE');
    const body = `<p>Dataset request page. The merchant checks authority before serving a dataset or charging for it.</p>
<div class="card">
<h2>Allow screen</h2>
<p>${esc(nameFor(leaf))} requests the authorised dataset.</p>
<p>Action <code>READ_DATA</code></p>
<p>Decision <span class="badge">${esc(allow.reason)}</span></p>
<p>${esc(allow.explanation)}</p>
${allow.reason === 'ALLOW' ? `<p>Merchant issues a 402 for ${datasetPriceCcd} test CCD. Payment completes.</p>` : '<p>No 402 is issued.</p>'}
</div>
<div class="card">
<h2>Deny screen</h2>
<p>${esc(nameFor(leaf))} requests a dataset purchase.</p>
<p>Action <code>MAKE_PURCHASE</code></p>
<p>Decision <span class="badge bad">${esc(deny.reason)}</span></p>
<p>${esc(deny.explanation)}</p>
<p>No 402 is issued.</p>
</div>
<p><a href="/">Back to overview</a></p>`;
    res.type('html').send(page('Merchant', 'Dataset request', body));
  });

  return app;
}

const isMain = process.argv[1] !== undefined && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop() ?? '');
if (isMain) {
  const port = Number(process.env.PORT ?? 3108);
  const storeDir = process.env.ROOTLINE_STORE_DIR ?? './state';
  let passports: Passport[] = [];
  try {
    passports = loadPassportsFromStore(storeDir);
  } catch (error) {
    console.error(`[rootline-dashboard] could not load passports from ${storeDir}: ${error instanceof Error ? error.message : String(error)}`);
  }
  const rootFingerprint =
    process.env.ROOTLINE_ROOT_FINGERPRINT ??
    passports.find((p) => p.depth === 0)?.fingerprint ??
    passports[0]?.fingerprint ??
    '';
  const app = createDashboardApp({
    passports,
    rootFingerprint,
  });
  // The verifier REST surface (POST /verify-authority, /trace-authority,
  // /check-attenuation, /revoke-delegation, /simulate-revocation) shares
  // the same deps and store as the MCP verifier, so the dashboard pages
  // and the API answer from the same facts.
  const byFingerprint = new Map(passports.map((p) => [p.fingerprint, p]));
  registerVerifierRoutes(app, {
    client: new RegistryClient(),
    passports: {
      get: (fingerprint) => byFingerprint.get(fingerprint),
      all: () => [...byFingerprint.values()],
    },
    revocationSender: loadRevocationSenderFromEnv(),
  });
  app.listen(port, () => {
    console.log(`ROOTLINE dashboard listening on port ${port}`);
  });
}
