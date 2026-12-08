/**
 * A2A Agent Cards for the live ROOTLINE agents.
 *
 * A2A is the discovery and task layer: another agent fetches a card,
 * learns the skills and the JSON-RPC endpoint, and sends a task.
 * ROOTLINE is the authority layer underneath: before any task runs,
 * the caller's passport chain is verified against the live registry
 * (see src/a2a/handler.ts). The cards carry the passport fingerprint,
 * badge address and registry token as extensions so a caller can
 * check identity before it ever sends a task.
 *
 * These cards are separate from agent-cards/*.json. Those files are
 * the CIS-8004 registry cards whose SHA-256 is recorded on chain as
 * metadata_hash; changing them would break the badge check. The A2A
 * cards live under app/a2a/ as static files, generated from this
 * module so the hosted JSON and the code cannot drift (a test asserts
 * equality). The well known discovery URL rewrites to the ROOTLINE
 * service card in vercel.json.
 */
export const A2A_BASE = 'https://rootline-fawn.vercel.app';
export const A2A_ENDPOINT = `${A2A_BASE}/a2a`;
export const A2A_PROTOCOL_VERSION = '0.3.0';

export interface A2aAgentInfo {
  token: number;
  tokenIdHex: string;
  name: string;
  role: string;
  description: string;
  passportId: string;
  passportFingerprint: string;
  badge: string;
  permitted: string[];
  prohibited: string[];
  depth: number;
  maxDepth: number;
  maxSpendCcd: number | null;
}

const ROOT_PRINCIPAL = '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8';
const NETWORK = 'ccd:4221332d34e1694168c2a0c0b3fd0f27';

export const A2A_AGENTS: A2aAgentInfo[] = [
  {
    token: 1703,
    tokenIdHex: 'a706000000000000',
    name: 'ROOTLINE Procurement Agent',
    role: 'procurement',
    description:
      'Procurement agent on the Concordium testnet, registered as CIS-8004 token 1703 and owned by the human root wallet. Tasks are accepted only after ROOTLINE verifies the caller passport chain against the live registry. Testnet only.',
    passportId: 'rl_14d9c8dee5a14670',
    passportFingerprint: '14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64',
    badge: 'JyP9X3D6timub2z8EBXhg',
    permitted: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'MAKE_PURCHASE', 'CREATE_SUBAGENTS'],
    prohibited: [],
    depth: 0,
    maxDepth: 3,
    maxSpendCcd: null,
  },
  {
    token: 1704,
    tokenIdHex: 'a806000000000000',
    name: 'ROOTLINE Research Agent',
    role: 'research',
    description:
      'Research agent on the Concordium testnet, registered as CIS-8004 token 1704, delegated from procurement with narrower authority. It may not make purchases. Tasks are accepted only after ROOTLINE verifies the caller passport chain against the live registry. Testnet only.',
    passportId: 'rl_ed39512499a283a6',
    passportFingerprint: 'ed39512499a283a6b52d1de0a75207cac433767c2742444d0533aae048219622',
    badge: 'JyP9X4JapkGqRADtmDW4F',
    permitted: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'CREATE_SUBAGENTS'],
    prohibited: [],
    depth: 1,
    maxDepth: 2,
    maxSpendCcd: null,
  },
  {
    token: 1705,
    tokenIdHex: 'a906000000000000',
    name: 'ROOTLINE Price Comparison Agent',
    role: 'price comparison',
    description:
      'Price comparison agent on the Concordium testnet, registered as CIS-8004 token 1705. It may only read data and query price APIs, with a 0 CCD spend cap. A purchase task sent as this agent is rejected with DENY ACTION_NOT_PERMITTED before any payment. Testnet only.',
    passportId: 'rl_0f157c3faa5f21c0',
    passportFingerprint: '0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b',
    badge: 'JyP9X5Q4kmmmFHTkYhrqE',
    permitted: ['READ_DATA', 'QUERY_PRICE_API'],
    prohibited: ['MAKE_PURCHASE', 'TRANSFER_FUNDS'],
    depth: 2,
    maxDepth: 1,
    maxSpendCcd: 0,
  },
  {
    token: 1754,
    tokenIdHex: 'da06000000000000',
    name: 'ROOTLINE Research Agent (child of 1703)',
    role: 'research',
    description:
      'Research child delegated live from the procurement agent on 4 Dec 2026, registered as CIS-8004 token 1754. Delegation depth 1 with less remaining depth than its parent. Tasks are accepted only after ROOTLINE verifies the caller passport chain against the live registry. Testnet only.',
    passportId: 'rl_913459a0e719fcfb',
    passportFingerprint: '913459a0e719fcfb3daaeaea48540b80f77fd7c613f4655ebeaa9c400eaffffc',
    badge: 'JyP9Y12fQ3DEuQ6wU3Qn1',
    permitted: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'MAKE_PURCHASE', 'CREATE_SUBAGENTS'],
    prohibited: [],
    depth: 1,
    maxDepth: 2,
    maxSpendCcd: null,
  },
];

const SKILL_BY_ACTION: Record<string, { id: string; name: string; description: string; tags: string[] }> = {
  READ_DATA: {
    id: 'read-data',
    name: 'Read data',
    description: 'Read data the root principal has authorised, subject to ROOTLINE passport verification.',
    tags: ['data', 'read'],
  },
  SEARCH_WEB: {
    id: 'search-web',
    name: 'Search the web',
    description: 'Search the web for information to support the root principal task.',
    tags: ['search', 'web'],
  },
  QUERY_PRICE_API: {
    id: 'query-price-api',
    name: 'Query price APIs',
    description: 'Query price APIs for current prices.',
    tags: ['price', 'api'],
  },
  MAKE_PURCHASE: {
    id: 'make-purchase',
    name: 'Make a purchase',
    description: 'Make a purchase on behalf of the root principal, subject to ROOTLINE passport verification and budget limits.',
    tags: ['purchase', 'payment'],
  },
  CREATE_SUBAGENTS: {
    id: 'create-subagents',
    name: 'Create subagents',
    description: 'Delegate work to a child agent under a narrower passport.',
    tags: ['delegation', 'subagents'],
  },
};

export function buildAgentCard(agent: A2aAgentInfo): Record<string, unknown> {
  return {
    name: agent.name,
    description: agent.description,
    url: A2A_ENDPOINT,
    protocolVersion: A2A_PROTOCOL_VERSION,
    version: '1.0.0',
    provider: { organization: 'ROOTLINE', url: `${A2A_BASE}/app/` },
    capabilities: {
      streaming: false,
      pushNotifications: false,
      stateTransitionHistory: false,
      extensions: [
        {
          uri: 'https://docs.concordium.com/a2a-extensions/concordium-badge/v1',
          description: 'Verified by Concordium badge, on chain agent identity in a CIS-8004 registry.',
          required: false,
          params: {
            tokenAddress: `${NETWORK}/cis-2:${agent.badge}`,
            badge: agent.badge,
            owner: { account: `${NETWORK}:${ROOT_PRINCIPAL}` },
            verification: {
              service: 'Concordium Agent Registry',
              verifyUrl: `https://agent-registry-mcp.concordium.com/v1/badge-check/${agent.badge}`,
            },
          },
        },
        {
          uri: 'https://isaiah-54.github.io/rootline-/extensions/rootline-passport/v1',
          description:
            'ROOTLINE delegation passport. Send a task with a data part carrying {agent, action, passports} and the endpoint verifies the chain against the live registry before accepting. Denied authority returns a rejected task with the reason.',
          required: false,
          params: {
            network: 'testnet',
            registry: `${NETWORK}:12802.0`,
            registryContract: { index: 12802, subindex: 0 },
            tokenId: agent.token,
            tokenIdHex: agent.tokenIdHex,
            role: agent.role,
            passportId: agent.passportId,
            passportFingerprint: agent.passportFingerprint,
            rootPrincipal: ROOT_PRINCIPAL,
            permittedActions: agent.permitted,
            prohibitedActions: agent.prohibited,
            delegationDepth: agent.depth,
            maxDepth: agent.maxDepth,
            spendCapCCD: agent.maxSpendCcd,
            verifyAuthority: `${A2A_BASE}/api/verify-authority`,
            publicPassports: `${A2A_BASE}/app/live-passports.json`,
          },
        },
      ],
    },
    defaultInputModes: ['text/plain', 'application/json'],
    defaultOutputModes: ['text/plain', 'application/json'],
    skills: agent.permitted
      .map((action) => SKILL_BY_ACTION[action])
      .filter((skill): skill is NonNullable<typeof skill> => skill !== undefined),
    registrations: [{ agentId: agent.token, agentRegistry: `${NETWORK}:12802.0` }],
  };
}

/** Service card served at the well known discovery URL. */
export function buildServiceCard(): Record<string, unknown> {
  const procurement = A2A_AGENTS[0]!;
  const card = buildAgentCard(procurement);
  return {
    ...card,
    name: 'ROOTLINE',
    description:
      'ROOTLINE is the authority and spending control layer for AI agents on Concordium. This A2A endpoint accepts tasks only after verifying the caller passport chain against the live Agent Registry. Authorised tasks complete with the verifier decision as an artifact. Unauthorised tasks are rejected with the reason, before any payment. Per agent cards live under /app/a2a/. Testnet pilot.',
  };
}
