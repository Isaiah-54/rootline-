/**
 * Demo client for the authorize merchant example.
 *
 * Fetches the live public passports, then asks the local example
 * server to sell to the price agent twice: once for READ_DATA and
 * once for MAKE_PURCHASE. No payment is taken and no wallet is used:
 * the server only asks the public verifier whether the agent may act.
 *
 * Run the server first: node examples/authorize-merchant/server.mjs
 * Then run this file: node examples/authorize-merchant/demo.mjs
 */

const PASSPORTS_URL = 'https://isaiah-54.github.io/rootline-/app/live-passports.json';
const SERVER_URL = process.env.MERCHANT_URL ?? 'http://localhost:8787';

/** The price agent, token 1705. Its chain is 1705, 1704, 1703. */
const PRICE_AGENT = {
  registryContract: { index: 12802, subindex: 0 },
  tokenId: 'a906000000000000',
};

/** Flatten one public passport entry into the flat passport the verifier takes. */
function flatten(entry) {
  return {
    ...entry.body,
    passportId: entry.passportId,
    signature: entry.signature,
    fingerprint: entry.fingerprint,
  };
}

async function buy(action, amountCcd) {
  const res = await fetch(`${SERVER_URL}/buy`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      agent: PRICE_AGENT,
      action,
      amountCcd,
      passports: buy.passports,
    }),
  });
  return { status: res.status, body: await res.json() };
}

const published = await fetch(PASSPORTS_URL).then((res) => {
  if (!res.ok) throw new Error(`Could not fetch the public passports: ${res.status}`);
  return res.json();
});

const byNumber = new Map(published.agents.map((entry) => [entry.tokenNumber, entry]));
buy.passports = [1705, 1704, 1703].map((tokenNumber) => flatten(byNumber.get(tokenNumber)));

const read = await buy('READ_DATA');
console.log(`READ_DATA: ${read.status} ${read.body.decision} ${read.body.reason ?? ''}`);
if (read.body.resource) console.log(`Resource served: ${read.body.resource}`);

const purchase = await buy('MAKE_PURCHASE', 1);
console.log(`MAKE_PURCHASE: ${purchase.status} ${purchase.body.decision} ${purchase.body.reason ?? ''}`);
if (purchase.body.explanation) console.log(`Reason: ${purchase.body.explanation}`);
