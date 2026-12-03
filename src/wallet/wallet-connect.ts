/**
 * WalletConnect session for the ROOTLINE live run.
 * See docs/wallet-signing-diagnosis.md.
 *
 * The human root account lives in the Concordium Wallet app on Isaiah's
 * phone; its signing key never leaves the phone. This module pairs with
 * the wallet over WalletConnect v2 (public Concordium project ID, no
 * signup) and asks it to sign + submit the stage-3 transactions and to
 * sign the root passport body. Everything else (payload construction,
 * finalisation checks, passport issuance) stays local.
 *
 * Protocol, verified against @concordium/wallet-connectors source
 * (concordium-node-sdk-js, packages/wallet-connectors):
 *  - namespace `ccd`, chain `ccd:testnet`, methods
 *    `sign_and_send_transaction` + `sign_message`, events
 *    `accounts_changed` + `chain_changed`.
 *  - `sign_and_send_transaction` params: `{ type, sender, payload,
 *    schema }` where `type` is the lowercase kind string (`update`,
 *    `registerData`), `payload` is the JSON string produced by
 *    `accountTransactionPayloadToJson` (the library's own serializer:
 *    domain types unwrapped, bigints as numbers, Buffers as hex), and
 *    `schema` is null when no contract schema is supplied (the wallet
 *    then shows the raw parameter hex for approval).
 *  - `sign_message` params for a string message: `{ message: <text> }`.
 *    The wallet signs the UTF-8 bytes of the string; the canonical
 *    passport body IS a JSON string, so the signature is over exactly
 *    the canonical bytes. The result is normalised by
 *    `normalizeSignMessageResult` and verified locally against the
 *    account's on-chain keys before the passport is issued.
 *  - Pairing: `client.connect()` returns `{ uri, approval }`. The URI
 *    is printed as `PAIRING_URI=<uri>` (machine-parseable), as an ASCII
 *    QR code, and as a deep link the phone can tap
 *    (`concordiumwallettest://wc?uri=<encoded>`). The pairing proposal
 *    lives on the relay for 5 minutes, so scan promptly; the session
 *    itself lasts 7 days.
 *
 * This module never handles a key or seed. It prints only public data:
 * the pairing URI, account addresses, transaction hashes, token ids.
 */
import { appendFileSync } from 'node:fs';
// Named import, not the default: under Node ESM this package resolves to
// its CJS build, whose default export is the whole module namespace
// (no .init on it), while the named SignClient is the class. The default
// import works under vitest (ESM build) and fails at runtime with
// "SignClient.init is not a function", which is how the first live run died.
import { SignClient } from '@walletconnect/sign-client';
import type { SessionTypes } from '@walletconnect/types';
import qrcode from 'qrcode-terminal';
import {
  AccountTransactionType,
  CcdAmount,
  DataBlob,
  Parameter,
  getTransactionKindString,
  jsonUnwrapStringify,
  toBuffer,
} from '@concordium/web-sdk';

/** Concordium's public WalletConnect Cloud project ID (no signup needed). */
export const WALLET_CONNECT_PROJECT_ID = '76324905a70fe5c388bab46d3e0564dc';
export const WALLET_CONNECT_NAMESPACE = 'ccd';
export const WALLET_CONNECT_CHAIN_ID = 'ccd:testnet';
export const WALLET_CONNECT_METHODS = ['sign_and_send_transaction', 'sign_message'];
export const WALLET_CONNECT_EVENTS = ['accounts_changed', 'chain_changed'];
/** How long the wallet has to answer one request (5 min minimum, 7 days maximum). */
export const REQUEST_EXPIRY_SECONDS = 3600;
/** Deep-link scheme of the Concordium Wallet (testnet) on Android/iOS. */
export const CONCORDIUM_WALLET_TESTNET_SCHEME = 'concordiumwallettest://';

/**
 * Serialize a transaction payload exactly as @concordium/wallet-connectors
 * does in `accountTransactionPayloadToJson`: domain types unwrapped,
 * bigints as JSON numbers, Buffers as hex strings.
 */
export function accountTransactionPayloadToJson(data: unknown): string {
  // BigintFormatType is a const enum (Integer = 0), erased at runtime, so
  // esbuild/vitest leaves the import undefined; pass the literal 0.
  return jsonUnwrapStringify(data, 0, (_key, value) => {
    if (value?.type === 'Buffer') {
      return toBuffer(value.data).toString('hex');
    }
    return value;
  });
}

/** JSON-RPC params for `sign_and_send_transaction`, as the wallet expects them. */
export interface SignAndSendParams {
  /** Lowercase kind string: `update`, `registerData`, ... */
  type: string;
  sender: string;
  /** Payload JSON string from accountTransactionPayloadToJson. */
  payload: string;
  /** Null: no contract schema, the wallet shows the raw parameter hex. */
  schema: null;
}

/**
 * Params for a contract Update (register, setMetadata, ...). The message
 * is the raw parameter bytes as hex; no schema is supplied.
 */
export function buildUpdateParams(input: {
  sender: string;
  contractIndex: bigint;
  contractSubindex: bigint;
  receiveName: string;
  messageHex: string;
  maxContractExecutionEnergy: bigint;
}): SignAndSendParams {
  const payload = {
    amount: CcdAmount.fromMicroCcd(0n),
    address: { index: input.contractIndex, subindex: input.contractSubindex },
    receiveName: input.receiveName,
    message: Parameter.fromHexString(input.messageHex),
    maxContractExecutionEnergy: input.maxContractExecutionEnergy,
  };
  return {
    type: getTransactionKindString(AccountTransactionType.Update),
    sender: input.sender,
    payload: accountTransactionPayloadToJson(payload),
    schema: null,
  };
}

/** Params for a RegisterData transaction carrying `data` bytes. */
export function buildRegisterDataParams(input: { sender: string; data: Buffer }): SignAndSendParams {
  const payload = { data: new DataBlob(Uint8Array.from(input.data).buffer) };
  return {
    type: getTransactionKindString(AccountTransactionType.RegisterData),
    sender: input.sender,
    payload: accountTransactionPayloadToJson(payload),
    schema: null,
  };
}

/**
 * Normalise a `sign_message` result to a 128-char lowercase hex Ed25519
 * signature. The wallet may return the signature as a bare hex string
 * or as an AccountTransactionSignature map
 * (`{ credentialIndex: { keyIndex: hex } }`); a `{ signature }` object
 * is accepted too. Anything else throws.
 */
export function normalizeSignMessageResult(result: unknown): string {
  const check = (value: unknown): string | null => {
    if (typeof value !== 'string') return null;
    const hex = value.replace(/^0x/, '');
    return /^[0-9a-fA-F]{128}$/.test(hex) ? hex.toLowerCase() : null;
  };
  const direct = check(result);
  if (direct !== null) return direct;
  if (result !== null && typeof result === 'object') {
    const obj = result as Record<string, unknown>;
    const named = check(obj.signature);
    if (named !== null) return named;
    for (const credential of Object.values(obj)) {
      if (credential !== null && typeof credential === 'object') {
        for (const signature of Object.values(credential as Record<string, unknown>)) {
          const found = check(signature);
          if (found !== null) return found;
        }
      }
    }
  }
  throw new Error(
    `sign_message returned an unrecognised result (expected a 128-hex-char signature, a { signature } object, or a credential/key signature map): ${JSON.stringify(result)?.slice(0, 200)}`,
  );
}

/** Deep link that opens the Concordium Wallet (testnet) straight into pairing. */
export function pairingDeepLink(uri: string): string {
  return `${CONCORDIUM_WALLET_TESTNET_SCHEME}wc?uri=${encodeURIComponent(uri)}`;
}

/**
 * Print a pairing URI every way the phone can consume it: the raw URI
 * (also as a machine-parseable `PAIRING_URI=` line), an ASCII QR code,
 * and a tappable deep link. When running in GitHub Actions the deep link
 * is also appended to the step summary so it is tappable on the run page.
 * The pairing proposal lives on the relay for 5 minutes: scan promptly.
 */
export function printPairing(uri: string): void {
  console.log(`PAIRING_URI=${uri}`);
  console.log('');
  console.log('Pair with the Concordium Wallet app (QR icon, top right) within 5 minutes:');
  console.log('  - scan the QR code below, or');
  console.log('  - tap the pairing link on the phone:');
  console.log('');
  qrcode.generate(uri, { small: true });
  console.log('');
  const link = pairingDeepLink(uri);
  console.log(`PAIRING_LINK=${link}`);
  const summary = process.env.GITHUB_STEP_SUMMARY;
  if (summary) {
    try {
      appendFileSync(
        summary,
        `\n## Pair with the Concordium Wallet\n\n[Tap here to open the wallet and approve the connection](${link})\n\nIf the link does not open the wallet, copy the pairing URI into the wallet app:\n\n\`${uri}\`\n`,
      );
    } catch {
      // The step summary is best-effort; the log lines above are the source of truth.
    }
  }
}

/** A live WalletConnect session to one wallet account. */
export class WalletConnectSession {
  readonly chainId = WALLET_CONNECT_CHAIN_ID;
  private client: InstanceType<typeof SignClient> | null = null;
  private session: SessionTypes.Struct | null = null;

  /**
   * Pair with the wallet. Prints the pairing URI and waits for Isaiah to
   * approve the session on his phone. Returns the connected account.
   */
  async connect(): Promise<{ uri: string; account: string }> {
    this.client = await SignClient.init({
      projectId: WALLET_CONNECT_PROJECT_ID,
      metadata: {
        name: 'ROOTLINE live run',
        description: 'Register the ROOTLINE demo agents on Concordium testnet',
        url: 'https://github.com/Isaiah-54/rootline',
        icons: [],
      },
      logger: 'error',
    });
    const { uri, approval } = await this.client.connect({
      requiredNamespaces: {
        [WALLET_CONNECT_NAMESPACE]: {
          chains: [WALLET_CONNECT_CHAIN_ID],
          methods: WALLET_CONNECT_METHODS,
          events: WALLET_CONNECT_EVENTS,
        },
      },
    });
    if (!uri) {
      throw new Error(
        'WalletConnect returned no pairing URI (reusing an existing pairing is not supported by this script)',
      );
    }
    printPairing(uri);
    console.log('Waiting for the wallet to approve the session...');
    this.session = await approval();
    const account = this.connectedAccount();
    console.log(`WalletConnect session approved for account ${account}`);
    return { uri, account };
  }

  /** The account the wallet associated with this session. */
  connectedAccount(): string {
    if (this.session === null) throw new Error('no WalletConnect session yet');
    const accounts = this.session.namespaces[WALLET_CONNECT_NAMESPACE]?.accounts ?? [];
    const first = accounts[0];
    if (!first) throw new Error('WalletConnect session has no accounts');
    return first.substring(first.lastIndexOf(':') + 1);
  }

  /**
   * Ask the wallet to sign + submit one transaction. Resolves with the
   * transaction hash once the wallet submits it. A rejection in the
   * wallet (error code 500) becomes a plain 'transaction rejected in
   * wallet' error.
   */
  async signAndSendTransaction(params: SignAndSendParams): Promise<string> {
    if (this.client === null || this.session === null) {
      throw new Error('no WalletConnect session: call connect() first');
    }
    let result: unknown;
    try {
      result = await this.client.request({
        topic: this.session.topic,
        chainId: this.chainId,
        request: { method: 'sign_and_send_transaction', params },
        expiry: REQUEST_EXPIRY_SECONDS,
      });
    } catch (error) {
      if ((error as { code?: unknown } | null)?.code === 500) {
        throw new Error('transaction rejected in wallet');
      }
      throw error;
    }
    const hash = (result as { hash?: unknown } | null)?.hash;
    if (typeof hash !== 'string' || !/^[0-9a-fA-F]{64}$/.test(hash)) {
      throw new Error(
        `sign_and_send_transaction returned an unrecognised result (expected { hash }): ${JSON.stringify(result)?.slice(0, 200)}`,
      );
    }
    return hash.toLowerCase();
  }

  /**
   * Ask the wallet to sign a text message. Returns the raw result; pass
   * it through normalizeSignMessageResult and verify it before trusting it.
   */
  async signMessage(messageText: string): Promise<unknown> {
    if (this.client === null || this.session === null) {
      throw new Error('no WalletConnect session: call connect() first');
    }
    try {
      return await this.client.request({
        topic: this.session.topic,
        chainId: this.chainId,
        request: { method: 'sign_message', params: { message: messageText } },
        expiry: REQUEST_EXPIRY_SECONDS,
      });
    } catch (error) {
      if ((error as { code?: unknown } | null)?.code === 500) {
        throw new Error('message signing rejected in wallet');
      }
      throw error;
    }
  }

  /** Close the session. Best-effort: never throws. */
  async disconnect(): Promise<void> {
    if (this.client !== null && this.session !== null) {
      try {
        await this.client.disconnect({
          topic: this.session.topic,
          reason: { code: 1, message: 'live run done' },
        });
      } catch {
        // Best effort: the session expires on its own.
      }
    }
    this.session = null;
  }
}
