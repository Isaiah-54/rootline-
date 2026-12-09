/**
 * Identity page and evidence identity section: pure parsing and
 * rendering. No DOM, no network, no wallet. src/frontend/app.ts
 * fetches the identity status endpoint and hands the result here.
 *
 * The claim ceiling is fixed: a ZK attribute proof against a
 * testnet identity. The root credential was issued without real
 * world document verification, and every rendering says so. A
 * verified proof shows the holder controls the root credential.
 * It never shows a real world identity.
 *
 * Copy rule: no hyphens or dashes in visible copy in this module.
 * Code, URLs, hashes and API field names keep theirs.
 */
import { badge, esc, formatTime } from './live-agents.js';

export const IDENTITY_ROOT_ACCOUNT =
  '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8';
export const IDENTITY_ROOT_ISSUER = 3;
export const IDENTITY_ROOT_ISSUER_NAME = 'Digital Trust Solutions TestNet';
export const IDENTITY_ROOT_CRED_ID =
  '8a94c3e8da85e430ec309ca031aff167bc96dc3358190a5ccaa4aa7fe57914f2f1b00b14d8407ea19205235ab904e529';

export interface IdentityProofRecordView {
  account: string;
  agent: string | null;
  issuer: number;
  credId: string;
  validTo: string;
  revealedAttribute: string;
  revealedValue: string | null;
  provedAt: string;
}

export interface IdentityStatusView {
  account: string;
  credId: string;
  ipIdentity: number;
  issuerName: string | null;
  validTo: string;
  createdAt: string;
  commitmentCount: number;
  proofRecord: IdentityProofRecordView | null;
  recordStoreConfigured: boolean;
}

export type IdentityStatusParse =
  | { ok: true; value: IdentityStatusView }
  | { ok: false; error: string };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseProofRecord(raw: unknown): IdentityProofRecordView | null {
  if (!isRecord(raw)) return null;
  if (
    typeof raw.account !== 'string' ||
    typeof raw.credId !== 'string' ||
    typeof raw.provedAt !== 'string' ||
    typeof raw.issuer !== 'number' ||
    typeof raw.validTo !== 'string' ||
    typeof raw.revealedAttribute !== 'string'
  ) {
    return null;
  }
  return {
    account: raw.account,
    agent: typeof raw.agent === 'string' ? raw.agent : null,
    issuer: raw.issuer,
    credId: raw.credId,
    validTo: raw.validTo,
    revealedAttribute: raw.revealedAttribute,
    revealedValue: typeof raw.revealedValue === 'string' ? raw.revealedValue : null,
    provedAt: raw.provedAt,
  };
}

/**
 * Parse the identity status answer. The credential must be the
 * recorded root credential: same account, same credential id,
 * same issuer. Anything else is a failed check with the reason,
 * never a state shown as live.
 */
export function parseIdentityStatus(data: unknown): IdentityStatusParse {
  if (!isRecord(data) || !isRecord(data.rootCredential)) {
    return { ok: false, error: 'The identity status answer did not carry the root credential.' };
  }
  const root = data.rootCredential;
  if (
    root.account !== IDENTITY_ROOT_ACCOUNT ||
    typeof root.credId !== 'string' ||
    typeof root.ipIdentity !== 'number' ||
    typeof root.validTo !== 'string' ||
    typeof root.createdAt !== 'string'
  ) {
    return { ok: false, error: 'The identity status answer did not name the human root credential.' };
  }
  if (root.credId !== IDENTITY_ROOT_CRED_ID) {
    return {
      ok: false,
      error: 'The live first credential of the root account is not the recorded root credential.',
    };
  }
  if (root.ipIdentity !== IDENTITY_ROOT_ISSUER) {
    return {
      ok: false,
      error: 'The live root credential issuer is not the recorded identity provider.',
    };
  }
  return {
    ok: true,
    value: {
      account: root.account,
      credId: root.credId,
      ipIdentity: root.ipIdentity,
      issuerName: typeof root.issuerName === 'string' ? root.issuerName : null,
      validTo: root.validTo,
      createdAt: root.createdAt,
      commitmentCount: Array.isArray(root.commitmentAttributes)
        ? root.commitmentAttributes.length
        : 0,
      proofRecord: parseProofRecord(data.proofRecord),
      recordStoreConfigured: data.recordStoreConfigured === true,
    },
  };
}

/** YYYYMM policy month as plain words, for example December 2031. */
export function formatPolicyMonth(yyyymm: string): string {
  const match = /^(\d{4})(\d{2})$/.exec(yyyymm);
  if (match === null) return yyyymm;
  const months = [
    'January', 'February', 'March', 'April', 'May', 'June',
    'July', 'August', 'September', 'October', 'November', 'December',
  ];
  const month = months[Number(match[2]) - 1];
  return month === undefined ? yyyymm : `${month} ${match[1]}`;
}

function proofRecordHtml(record: IdentityProofRecordView): string {
  const revealed =
    record.revealedValue === null
      ? ''
      : `<div class="row"><span class="k">Revealed first name</span><span class="v">${esc(record.revealedValue)}</span></div>`;
  const agent =
    record.agent === null
      ? ''
      : `<div class="row"><span class="k">Bound agent</span><span class="v mono">${esc(record.agent)}</span></div>`;
  return `<p>${badge('PROOF RECORDED', 'ok')} A ZK attribute proof against this testnet identity was verified by the ROOTLINE backend and recorded. It proves the holder controls the root credential. The credential was issued without real world document verification, so it does not prove a real world identity.</p>
    <div class="row"><span class="k">Proved at</span><span class="v">${esc(formatTime(record.provedAt))}</span></div>
    <div class="row"><span class="k">Issuer</span><span class="v">${esc(IDENTITY_ROOT_ISSUER_NAME)} (provider ${record.issuer})</span></div>
    <div class="row"><span class="k">Credential</span><span class="v mono">${esc(record.credId.slice(0, 16))}…</span></div>
    ${revealed}${agent}
    <p class="small">Run the proof again any time on the <a href="./identity.html">identity page</a>. Each run uses a fresh single use challenge, and the backend verifies the presentation and binds it to this credential read live.</p>`;
}

function noProofHtml(recordStoreConfigured: boolean): string {
  if (!recordStoreConfigured) {
    return `<p>The proof record store could not be read just now, so this page claims no recorded proof state. The credential above was still read live from the chain.</p>`;
  }
  return `<p>No identity proof has been recorded yet. The credential is on chain and the proof flow is live on the <a href="./identity.html">identity page</a>. The record appears here once the root holder approves the proof in the Concordium Wallet for Testnet and the backend verifies it.</p>`;
}

/**
 * Evidence identity section body from a parsed status, or the
 * failed state with the reason when the live read did not answer.
 */
export function evidenceIdentityHtml(
  parsed: IdentityStatusParse | null,
  fetchError?: string,
): string {
  if (parsed === null || !parsed.ok) {
    const reason = fetchError ?? (parsed !== null && !parsed.ok ? parsed.error : 'The identity status could not be read just now.');
    return `<p>${badge('FAILED', 'bad')} ${esc(reason)} No credential state is claimed.</p>`;
  }
  const value = parsed.value;
  const proof =
    value.proofRecord === null
      ? noProofHtml(value.recordStoreConfigured)
      : proofRecordHtml(value.proofRecord);
  return `<p>${badge('LIVE', 'ok')} The human root account holds an identity credential on chain, read live just now. It was issued by ${esc(value.issuerName ?? IDENTITY_ROOT_ISSUER_NAME)}, identity provider ${value.ipIdentity}, without real world document verification. Testnet identities are issued without verification, so this credential alone proves no real world identity.</p>
    <div class="row"><span class="k">Root account</span><span class="v mono">${esc(value.account)}</span></div>
    <div class="row"><span class="k">Credential</span><span class="v mono">${esc(value.credId.slice(0, 16))}…</span></div>
    <div class="row"><span class="k">Valid to</span><span class="v">${esc(formatPolicyMonth(value.validTo))}</span></div>
    <div class="row"><span class="k">Attribute commitments</span><span class="v">${value.commitmentCount} on chain, none revealed</span></div>
    ${proof}`;
}

/** Identity page status panel body. Same facts, same ceiling. */
export function identityStatusHtml(
  parsed: IdentityStatusParse | null,
  fetchError?: string,
): string {
  return evidenceIdentityHtml(parsed, fetchError);
}

/**
 * Extract the presentation from a wallet result. The mobile wallet
 * answers with verifiablePresentationJson; accept a bare string or
 * a nested object as well, and return null when nothing usable is
 * present so the page can say so plainly.
 */
export function presentationFromWalletResult(result: unknown): string | null {
  if (typeof result === 'string') {
    return result.trim().startsWith('{') ? result : null;
  }
  if (!isRecord(result)) return null;
  const direct = result.verifiablePresentationJson;
  if (typeof direct === 'string' && direct.trim().startsWith('{')) return direct;
  if (isRecord(direct)) return JSON.stringify(direct);
  if (isRecord(result.verifiablePresentation)) {
    return JSON.stringify(result.verifiablePresentation);
  }
  if (Array.isArray(result.verifiableCredential)) return JSON.stringify(result);
  return null;
}

/**
 * Tappable wallet deep link for a pairing URI, same phone safe.
 * The Android wallet registers the cryptox-wc scheme, not the
 * legacy concordiumwallettest scheme, which is why the old link
 * did nothing on the root holder phone. Both the mainnet and
 * testnet Android builds register cryptox-wc, so the primary
 * link is a package pinned intent for the testnet build, with
 * this page as the browser fallback. It must be a real tappable
 * anchor: Chrome only honours intent links from a user tap.
 */
export const IDENTITY_PAGE_URL =
  'https://rootline-fawn.vercel.app/app/identity.html';
export const CONCORDIUM_WALLET_TESTNET_PACKAGE =
  'com.pioneeringtechventures.wallet.testnet';

export function walletDeepLink(pairingUri: string): string {
  return (
    `intent://wc?uri=${encodeURIComponent(pairingUri)}&go_back=true` +
    `#Intent;scheme=cryptox-wc;package=${CONCORDIUM_WALLET_TESTNET_PACKAGE};` +
    `S.browser_fallback_url=${encodeURIComponent(IDENTITY_PAGE_URL)};end`
  );
}

/** Backup deep link in the plain scheme form the wallet registers. */
export function walletDeepLinkBackup(pairingUri: string): string {
  return `cryptox-wc://wc?uri=${encodeURIComponent(pairingUri)}&go_back=true`;
}

/**
 * Relay hosts in the order the identity page tries them. The sign
 * client library defaults to the org host. Reown documents the com
 * host as the active relay, and the org host has reported DNS
 * failures on some mobile networks, so the page names the com host
 * first and falls back to the org host once. See the research note
 * in the workspace research notes folder for sources.
 */
export const WALLET_CONNECT_RELAY_URLS = [
  'wss://relay.walletconnect.com',
  'wss://relay.walletconnect.org',
] as const;

/**
 * Session namespace from the official Concordium wallet connectors
 * tutorial: the presentation method only, the account change event
 * only, testnet only. Asking for more than the page uses can make
 * the wallet refuse the whole proposal.
 */
export const IDENTITY_WALLET_CONNECT_CHAINS = ['ccd:testnet'] as const;
export const IDENTITY_WALLET_CONNECT_METHODS = [
  'request_verifiable_presentation',
] as const;
export const IDENTITY_WALLET_CONNECT_EVENTS = ['accounts_changed'] as const;

/** Host part of a relay URL, for status and log wording. */
export function relayHost(relayUrl: string): string {
  try {
    return new URL(relayUrl).host;
  } catch {
    return relayUrl;
  }
}

/**
 * Safe pairing reference for the connection log: a short prefix of
 * the pairing topic only. The full pairing link carries a symmetric
 * key and must never be written to the log.
 */
export function pairingUriPrefix(pairingUri: string): string {
  const topic = pairingUri.replace(/^wc:/, '').split('@')[0] ?? '';
  return `wc:${topic.slice(0, 8)}`;
}

/** Approval countdown wording, for example 4 minutes 59 seconds. */
export function formatCountdown(totalSeconds: number): string {
  const seconds = Math.max(0, Math.floor(totalSeconds));
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  if (minutes === 0) return `${rest} ${rest === 1 ? 'second' : 'seconds'}`;
  return `${minutes} ${minutes === 1 ? 'minute' : 'minutes'} ${rest} ${
    rest === 1 ? 'second' : 'seconds'
  }`;
}

/** Clock time for one connection log line, for example 12:04:31. */
export function connectionLogTime(date: Date): string {
  const pad = (value: number): string => String(value).padStart(2, '0');
  return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

/** Result panel after the backend answers a verify call. */
export function identityVerifyResultHtml(data: unknown): string {
  if (!isRecord(data)) {
    return `<p>${badge('FAILED', 'bad')} The verify endpoint answer could not be read. Nothing was recorded.</p>`;
  }
  if (data.verified === true) {
    const record = parseProofRecord(data.record);
    if (data.recorded === false) {
      return `<p>${badge('PROOF VERIFIED', 'ok')} The backend verified the presentation against the root credential read live. The proof record store is unavailable just now, so the record below is signed by the backend but not yet stored. Screenshot this panel. It proves control of the root testnet credential, issued without real world document verification.</p>${record !== null ? proofRecordHtml(record) : ''}`;
    }
    if (record !== null) return proofRecordHtml(record);
    return `<p>${badge('PROOF RECORDED', 'ok')} The backend verified the presentation and recorded the proof. It proves control of the root testnet credential, issued without real world document verification.</p>`;
  }
  const explanation =
    typeof data.explanation === 'string'
      ? data.explanation
      : 'The presentation did not verify.';
  return `<p>${badge('NOT VERIFIED', 'bad')} ${esc(explanation)} Nothing was recorded. Request a fresh challenge and try again.</p>`;
}

/**
 * Time box a WalletConnect step so the page always reports back.
 * SignClient init resolving only means the library loaded. The
 * pairing request travels over the relay websocket, and when that
 * socket never comes up the connect call can sit pending forever
 * with no error. That silent hang is the stuck Preparing failure
 * seen on the root holder phone, so every step here is bounded.
 */
export function withConnectTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  label: string,
): Promise<T> {
  return Promise.race([
    promise,
    new Promise<T>((_resolve, reject) => {
      setTimeout(() => reject(new Error(label)), timeoutMs);
    }),
  ]);
}

export type WalletConnectFailureKind =
  | 'relay'
  | 'rejected'
  | 'expired'
  | 'wrong-account'
  | 'cancelled'
  | 'library'
  | 'proof-timeout'
  | 'other';

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Sort a wallet failure into the case the page must name. Relay
 * transport trouble, a refusal in the wallet, an expired pairing
 * and the wrong account each need different wording and a
 * different next step, so they are never folded into one message.
 */
export function classifyWalletConnectFailure(
  error: unknown,
): WalletConnectFailureKind {
  const message = errorText(error);
  if (message === 'cancelled' || /cancelled by|canceled by/i.test(message)) {
    return 'cancelled';
  }
  if (message === 'wrong-account') return 'wrong-account';
  if (message === 'library-load-timeout' || message === 'library-load-failed') {
    return 'library';
  }
  if (message === 'proof-timeout') return 'proof-timeout';
  if (
    message === 'relay-unreachable' ||
    message === 'pairing-timeout' ||
    message === 'init-timeout' ||
    /socket|websocket|relay|wss:\/\//i.test(message)
  ) {
    return 'relay';
  }
  if (/expired/i.test(message)) return 'expired';
  if (/rejected|declined|denied/i.test(message)) return 'rejected';
  return 'other';
}

/**
 * True when the failure looks like the relay socket never came up.
 * Only this case earns an automatic retry on the second relay host,
 * and only before a pairing link exists.
 */
export function isRelaySocketFailure(error: unknown): boolean {
  return classifyWalletConnectFailure(error) === 'relay';
}

/**
 * Plain failure wording for the connect flow. The relay case names
 * the host or hosts tried and the fix that works on the root holder
 * phone: on that carrier the WalletConnect relay only connects
 * with Cloudflare WARP on, the same finding recorded on the live
 * run page. The exact error text goes to the connection log, not
 * into this sentence.
 */
export function walletConnectFailureMessage(
  error: unknown,
  relayHosts?: string,
): string {
  const message = errorText(error);
  const hosts = relayHosts ?? 'relay.walletconnect.com';
  const kind = classifyWalletConnectFailure(error);
  if (kind === 'relay') {
    if (message === 'pairing-timeout') {
      return `The WalletConnect relay at ${hosts} never returned a pairing link. Your carrier may be blocking that relay host. Switch Cloudflare WARP on in the 1.1.1.1 app, then tap Connect wallet again.`;
    }
    if (message === 'init-timeout') {
      return `WalletConnect setup never finished while contacting the relay at ${hosts}. Your carrier may be blocking that relay host. Switch Cloudflare WARP on in the 1.1.1.1 app, then tap Connect wallet again.`;
    }
    return `The WalletConnect relay at ${hosts} did not connect, so no pairing link could be created. Your carrier may be blocking that relay host. Switch Cloudflare WARP on in the 1.1.1.1 app, then tap Connect wallet again.`;
  }
  if (kind === 'library') {
    return 'The WalletConnect library could not load from either content network. Check the connection, switch Cloudflare WARP on in the 1.1.1.1 app, reload this page, then tap Connect wallet again.';
  }
  if (kind === 'proof-timeout') {
    return 'The wallet did not answer the proof request in time, so the challenge has expired. Nothing was recorded. Tap Request identity proof for a fresh challenge and approve it promptly in the wallet app.';
  }
  if (kind === 'expired') {
    return 'That pairing expired. Pairings live about five minutes. Tap Connect wallet for a fresh one and approve it promptly in the wallet app.';
  }
  if (kind === 'rejected') {
    return 'The request was declined in the wallet app. Nothing was connected and nothing was recorded. Tap Connect wallet to try again and approve the request there.';
  }
  if (kind === 'wrong-account') {
    return 'Your account connected fine. This identity proof belongs to the ROOTLINE root credential, so it cannot run for your account. Nothing is wrong and nothing was recorded. Your demo agents stay yours. The recorded root proof is shown below.';
  }
  if (kind === 'cancelled') {
    return 'This attempt was cancelled on this page. Nothing was connected. Tap Connect wallet when you are ready to try again.';
  }
  return 'Connection failed. Nothing was connected. The connection log below shows the exact error. Tap Connect wallet to try again.';
}

/**
 * Browser extension route: Concordium Wallet for Web.
 *
 * Official docs (wallet connectors tutorial, docs.concordium.com)
 * and the browser wallet API helpers package describe the same
 * surface: the extension injects its API at window.concordium,
 * connect or requestAccounts prompts the user to choose accounts,
 * and requestVerifiablePresentation(challenge, credentialStatements)
 * asks the wallet to produce the zero knowledge presentation.
 * Detection here is structural and honest: a provider counts only
 * when both documented methods are present as functions. Anything
 * else is reported as no extension found, never faked.
 */
export interface BrowserExtensionWalletProvider {
  requestAccounts: () => Promise<unknown>;
  requestVerifiablePresentation: (
    challenge: string,
    credentialStatements: unknown,
  ) => Promise<unknown>;
  getMostRecentlySelectedAccount?: () => Promise<unknown>;
  on?: (event: string, listener: (payload?: unknown) => void) => void;
}

export function browserExtensionProvider(
  windowLike: unknown,
): BrowserExtensionWalletProvider | null {
  if (!isRecord(windowLike)) return null;
  const provider = windowLike.concordium;
  if (!isRecord(provider)) return null;
  if (
    typeof provider.requestAccounts !== 'function' ||
    typeof provider.requestVerifiablePresentation !== 'function'
  ) {
    return null;
  }
  return provider as unknown as BrowserExtensionWalletProvider;
}

/**
 * Account chosen in the extension connect prompt. The documented
 * requestAccounts answer is a list of account addresses and the
 * list may be empty when the user connects none.
 */
export function extensionAccountFromResult(result: unknown): string | null {
  if (typeof result === 'string' && result !== '') return result;
  if (!Array.isArray(result)) return null;
  const first = result.find(
    (entry): entry is string => typeof entry === 'string' && entry !== '',
  );
  return first ?? null;
}

/** Plain wording when no extension is present in this browser. */
export const EXTENSION_ABSENT_MESSAGE =
  'No Concordium Wallet for Web extension was found in this browser. On a phone that is expected. Use the app barcode route below instead. On a desktop browser, install the extension, restore the root account there, then reload this page.';

/** Plain failure wording for the extension route. */
export function extensionFailureMessage(error: unknown): string {
  const kind = classifyWalletConnectFailure(error);
  if (kind === 'rejected') {
    return 'The request was declined in the browser extension. Nothing was connected and nothing was recorded. Tap Connect with browser extension to try again and approve the request there.';
  }
  if (kind === 'wrong-account') {
    return 'Your account connected fine. This identity proof belongs to the ROOTLINE root credential, so it cannot run for your account. Nothing is wrong and nothing was recorded. Your demo agents stay yours. The recorded root proof is shown below.';
  }
  if (kind === 'proof-timeout') {
    return 'The browser extension did not answer the proof request in time, so the challenge has expired. Nothing was recorded. Tap Request identity proof for a fresh challenge and approve it promptly in the extension.';
  }
  return 'The browser extension connection failed. Nothing was connected. The connection log below shows the exact error. Tap Connect with browser extension to try again, or use the app barcode route below.';
}
