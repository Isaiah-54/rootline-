/**
 * Example merchant server protected by ROOTLINE authorize().
 *
 * A third party shop that sells a resource only to agents the public
 * verifier allows. It accepts POST /buy with {agent, action,
 * amountCcd, passports}, calls authorize(), serves the resource on
 * ALLOW and answers 403 with the reason on DENY.
 *
 * Node builtins only. No keys, no wallet, no payment is taken here:
 * the server only asks the already deployed public verifier whether
 * the agent may act, and the demo never calls merchant pay.
 *
 * Run: npm run build, then node examples/authorize-merchant/server.mjs
 */
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import { authorize } from '../../dist/src/client/authorize.js';

const PORT = Number(process.env.PORT ?? 8787);

/** The protected resource. Served only when the verifier allows. */
export const RESOURCE = {
  resource: 'price feed snapshot',
  market: 'demo market',
  priceCcd: 1.25,
  note: 'Served because the public verifier allowed this agent for READ_DATA.',
};

function sendJson(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(payload),
  });
  res.end(payload);
}

async function readBody(req) {
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
  }
  return raw;
}

/**
 * Build the request handler. authorizeFn defaults to the real
 * authorize() and is injectable so tests can stub the verifier.
 */
export function createBuyHandler(authorizeFn = authorize) {
  return async (req, res) => {
    if (req.method === 'GET' && req.url === '/') {
      sendJson(res, 200, {
        service: 'rootline authorize merchant example',
        buy: 'POST /buy with {agent, action, amountCcd, passports}',
      });
      return;
    }
    if (req.method !== 'POST' || req.url !== '/buy') {
      sendJson(res, 404, { error: 'NOT_FOUND', note: 'Use POST /buy.' });
      return;
    }

    let body;
    try {
      body = JSON.parse(await readBody(req));
    } catch {
      sendJson(res, 400, { error: 'INVALID_JSON', note: 'Request body must be JSON.' });
      return;
    }

    let result;
    try {
      result = await authorizeFn({
        agent: body.agent,
        action: body.action,
        amountCcd: body.amountCcd,
        passports: body.passports,
      });
    } catch (error) {
      sendJson(res, 502, {
        error: 'VERIFIER_UNAVAILABLE',
        note: `The verifier could not be reached or rejected the request: ${
          error instanceof Error ? error.message : String(error)
        }`,
      });
      return;
    }

    if (result.decision === 'ALLOW') {
      sendJson(res, 200, { decision: 'ALLOW', ...RESOURCE });
      return;
    }
    sendJson(res, 403, {
      decision: 'DENY',
      reason: result.reason,
      explanation: result.explanation,
    });
  };
}

/** Build the server. authorizeFn is injectable for tests. */
export function createServer(authorizeFn) {
  return http.createServer(createBuyHandler(authorizeFn));
}

if (fileURLToPath(import.meta.url) === process.argv[1]) {
  const server = createServer();
  server.listen(PORT, () => {
    console.log(`Authorize merchant example listening on http://localhost:${PORT}`);
    console.log('POST /buy with {agent, action, amountCcd, passports} to buy the resource.');
  });
}
