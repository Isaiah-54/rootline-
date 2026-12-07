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

/** Tappable wallet deep link for a pairing URI, same phone safe. */
export function walletDeepLink(pairingUri: string): string {
  return `concordiumwallettest://wc?uri=${encodeURIComponent(pairingUri)}`;
}

/** Result panel after the backend answers a verify call. */
export function identityVerifyResultHtml(data: unknown): string {
  if (!isRecord(data)) {
    return `<p>${badge('FAILED', 'bad')} The verify endpoint answer could not be read. Nothing was recorded.</p>`;
  }
  if (data.verified === true) {
    const record = parseProofRecord(data.record);
    if (record !== null) return proofRecordHtml(record);
    return `<p>${badge('PROOF RECORDED', 'ok')} The backend verified the presentation and recorded the proof. It proves control of the root testnet credential, issued without real world document verification.</p>`;
  }
  const explanation =
    typeof data.explanation === 'string'
      ? data.explanation
      : 'The presentation did not verify.';
  return `<p>${badge('NOT VERIFIED', 'bad')} ${esc(explanation)} Nothing was recorded. Request a fresh challenge and try again.</p>`;
}
