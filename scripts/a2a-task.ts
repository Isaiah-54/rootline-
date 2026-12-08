/**
 * A2A task client: discover, send, get rejected, all against the
 * live ROOTLINE A2A endpoint. No seed, no payment, no account.
 *
 *   1. Fetches the Agent Card from the well known URL.
 *   2. Sends an authorised READ_DATA task as procurement token 1703.
 *      Expect a completed task with the decision artifact.
 *   3. Sends a delegation task as research token 1704, chain
 *      [1704, 1703]. Expect completed, with attenuation in the
 *      artifact.
 *   4. Sends a MAKE_PURCHASE task as price token 1705, chain
 *      [1705, 1704, 1703]. Expect a rejected task,
 *      ACTION_NOT_PERMITTED, no payment asked.
 *
 * Run from a clone after npm install:
 *   npx tsx scripts/a2a-task.ts
 * Optional: ROOTLINE_BASE=https://rootline-fawn.vercel.app
 */
const BASE = process.env.ROOTLINE_BASE ?? 'https://rootline-fawn.vercel.app';

const cardRes = await fetch(`${BASE}/.well-known/agent-card.json`);
if (!cardRes.ok) throw new Error(`agent card fetch failed: ${cardRes.status}`);
const card = (await cardRes.json()) as { name: string; url: string; skills: Array<{ id: string }> };
console.log('Agent Card:', card.name, 'endpoint:', card.url);
console.log('Skills:', card.skills.map((s) => s.id).join(', '));

const passportsRes = await fetch(`${BASE}/app/live-passports.json`);
if (!passportsRes.ok) throw new Error(`live-passports fetch failed: ${passportsRes.status}`);
const live = (await passportsRes.json()) as {
  agents: Array<{ body: Record<string, unknown>; passportId: string; signature: unknown; fingerprint: string }>;
};
const entry = (a: (typeof live.agents)[number]) => ({
  ...a.body,
  passportId: a.passportId,
  signature: a.signature,
  fingerprint: a.fingerprint,
});
const chain1703 = [entry(live.agents[0]!)];
const chain1704 = [entry(live.agents[1]!), entry(live.agents[0]!)];
const chain1705 = [entry(live.agents[2]!), entry(live.agents[1]!), entry(live.agents[0]!)];

async function sendTask(label: string, tokenId: string, action: string, passports: unknown[]) {
  const res = await fetch(`${BASE}/a2a`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: label,
      method: 'SendMessage',
      params: {
        message: {
          messageId: `a2a-task-${label}`,
          role: 'user',
          parts: [
            { kind: 'text', text: `Task: ${action}` },
            {
              kind: 'data',
              data: {
                agent: { registryContract: { index: 12802, subindex: 0 }, tokenId },
                action,
                passports,
              },
            },
          ],
        },
      },
    }),
  });
  const body = (await res.json()) as {
    result?: { status: { state: string; message?: { parts: Array<{ kind: string; text?: string }> } } };
    error?: { code: number; message: string };
  };
  const text = body.result?.status.message?.parts.find((p) => p.kind === 'text')?.text ?? '';
  console.log(`${label}: HTTP ${res.status}, task ${body.result?.status.state ?? 'error'} - ${text}`);
  if (body.error) console.log('  rpc error:', body.error.code, body.error.message);
  return body.result?.status.state;
}

const states = [
  await sendTask('procurement-read', 'a706000000000000', 'READ_DATA', chain1703),
  await sendTask('research-delegation', 'a806000000000000', 'READ_DATA', chain1704),
  await sendTask('price-purchase', 'a906000000000000', 'MAKE_PURCHASE', chain1705),
];
const expected = ['completed', 'completed', 'rejected'];
console.log('Expected:', expected.join(', '), '| Got:', states.join(', '));
if (states.join(',') !== expected.join(',')) process.exit(1);
console.log('A2A authority check proven: authorised tasks complete, unauthorised task rejected.');
