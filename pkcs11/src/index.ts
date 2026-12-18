import { createHash, createPublicKey, verify } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { endianness } from 'node:os';
import pkcs11js from 'pkcs11js';
import type { Handle, PKCS11, Template } from 'pkcs11js';
import type { ExternalSigner } from 'plenipo';
import { p256Jwk, uncompressedPoint } from './point.js';

export interface Pkcs11SignerOptions {
  /** Path of the PKCS#11 library of the HSM or token, for example `/usr/lib/softhsm/libsofthsm2.so`. */
  module: string;
  /** Label of the token that holds the key. */
  token: string;
  /**
   * User PIN of the token. Read it from where you keep secrets: never from a file in the repository. When
   * another session of this process is already logged in to the token, the token does not check it again.
   */
  pin: string;
  /** `CKA_LABEL` of the key. Give `keyLabel`, `keyId` or both; the key must be the only one that matches. */
  keyLabel?: string;
  /** `CKA_ID` of the key, in hex, as `pkcs11-tool --id` takes it (`01`, `a1b2`). */
  keyId?: string;
  /** The `kid` put in the JWS header, when the call site does not set one. None by default. */
  kid?: string;
}

export interface Pkcs11Signer extends ExternalSigner {
  readonly publicJwk: NonNullable<ExternalSigner['publicJwk']>;
  /**
   * Closes the signer's session, after the signatures already asked for. A closed signer refuses to sign.
   * The library stays initialized for the life of the process, so other signers and other code that use it
   * are not affected.
   */
  close(): Promise<void>;
}

const P256_OID = Buffer.from('06082a8648ce3d030107', 'hex'); // DER of 1.2.840.10045.3.1.7, the curve P-256

/**
 * One loaded library per file, whatever path names it. It is never finalized: C_Finalize ends every session
 * of the process on that library, including those of code that is not ours.
 */
const loaded = new Map<string, PKCS11>();

function initialize(lib: PKCS11): void {
  try {
    // Signatures run on worker threads (C_SignAsync): the library must lock its own state.
    lib.C_Initialize({ flags: pkcs11js.CKF_OS_LOCKING_OK });
  } catch (e) {
    // Initialized elsewhere in this process: the library is shared, use it as it is.
    if (!isCode(e, pkcs11js.CKR_CRYPTOKI_ALREADY_INITIALIZED)) throw e;
  }
}

function openModule(path: string): PKCS11 {
  const file = realpathSync(path);
  const known = loaded.get(file);
  if (known) return known;
  const lib = new pkcs11js.PKCS11();
  lib.load(file);
  try {
    initialize(lib);
  } catch (e) {
    lib.close();
    throw e;
  }
  loaded.set(file, lib);
  return lib;
}

/** What C_CloseSession returns when the session is already gone: token removed, library finalized. */
const SESSION_GONE = [
  pkcs11js.CKR_SESSION_HANDLE_INVALID,
  pkcs11js.CKR_SESSION_CLOSED,
  pkcs11js.CKR_CRYPTOKI_NOT_INITIALIZED,
  pkcs11js.CKR_DEVICE_REMOVED,
  pkcs11js.CKR_TOKEN_NOT_PRESENT,
];

function isCode(e: unknown, code: number): boolean {
  return e instanceof Error && (e as { code?: unknown }).code === code;
}

function findOne(lib: PKCS11, session: Handle, template: Template, what: string): Handle {
  lib.C_FindObjectsInit(session, template);
  let found: Handle[];
  try {
    found = lib.C_FindObjects(session, 2);
  } finally {
    lib.C_FindObjectsFinal(session);
  }
  if (found.length === 0) throw new Error(`no ${what}`);
  if (found.length > 1) throw new Error(`more than one ${what}: give keyLabel and keyId to tell them apart`);
  return found[0];
}

function attribute(lib: PKCS11, session: Handle, object: Handle, type: number): Buffer {
  return lib.C_GetAttributeValue(session, object, [{ type }])[0].value;
}

/** A CK_BBOOL attribute that older tokens may not know: absent counts as false. */
function optionalFlag(lib: PKCS11, session: Handle, object: Handle, type: number): boolean {
  try {
    return attribute(lib, session, object, type).readUInt8(0) !== 0;
  } catch (e) {
    if (isCode(e, pkcs11js.CKR_ATTRIBUTE_TYPE_INVALID)) return false;
    throw e;
  }
}

/** A CK_ULONG attribute, in the byte order and width of this machine. */
function ulong(value: Buffer): number {
  const le = endianness() === 'LE';
  if (value.length === 8) return Number(le ? value.readBigUInt64LE() : value.readBigUInt64BE());
  return le ? value.readUInt32LE() : value.readUInt32BE();
}

/**
 * An ES256 signer for a P-256 key held in an HSM or token reached through PKCS#11, accepted wherever Plenipo
 * signs: delegations, invocations, request objects, status lists, audit log records.
 *
 * Opens one session on the token and logs in with the PIN, finds the private key and its public key by label
 * and/or id, and refuses any key that is not EC on P-256, cannot sign, or needs the PIN again for each
 * signature (`CKA_ALWAYS_AUTHENTICATE`). The public key is read once, from `CKA_EC_POINT`, and declared as
 * `publicJwk`, so Plenipo checks every signature against it; one test signature when the signer is built
 * checks that the two keys are a pair. Each signature is `CKM_ECDSA` over the SHA-256 digest of the signing
 * input, computed here; the token returns r‖s, the JWS form. Signatures on one signer run one at a time,
 * since a PKCS#11 session holds one operation. A signer whose session is lost (token removed, HSM failover)
 * keeps failing: build a new one.
 */
export async function pkcs11Signer(opts: Pkcs11SignerOptions): Promise<Pkcs11Signer> {
  if (opts.keyLabel === undefined && opts.keyId === undefined) throw new Error('give keyLabel, keyId or both');
  if (opts.keyId !== undefined && !/^(?:[0-9a-fA-F]{2})+$/.test(opts.keyId)) throw new Error('keyId must be hex');
  const key = [opts.keyLabel !== undefined && `label "${opts.keyLabel}"`, opts.keyId !== undefined && `id ${opts.keyId}`]
    .filter(Boolean).join(' and ');
  const select = (cls: number): Template => [
    { type: pkcs11js.CKA_CLASS, value: cls },
    ...(opts.keyLabel !== undefined ? [{ type: pkcs11js.CKA_LABEL, value: opts.keyLabel }] : []),
    ...(opts.keyId !== undefined ? [{ type: pkcs11js.CKA_ID, value: Buffer.from(opts.keyId, 'hex') }] : []),
  ];

  const lib = openModule(opts.module);
  let slotList: Handle[];
  try {
    slotList = lib.C_GetSlotList(true);
  } catch (e) {
    // Other code in the process finalized the library: initialize it again.
    if (!isCode(e, pkcs11js.CKR_CRYPTOKI_NOT_INITIALIZED)) throw e;
    initialize(lib);
    slotList = lib.C_GetSlotList(true);
  }
  // The label is padded to 32 bytes: with spaces, as PKCS#11 says, or with NULs by some tools.
  const slots = slotList.filter((s) => lib.C_GetTokenInfo(s).label.replace(/[ \0]+$/, '') === opts.token);
  if (slots.length === 0) throw new Error(`no token labelled "${opts.token}" in ${opts.module}`);
  if (slots.length > 1) throw new Error(`more than one token labelled "${opts.token}" in ${opts.module}`);

  const session = lib.C_OpenSession(slots[0], pkcs11js.CKF_SERIAL_SESSION);
  let queue: Promise<unknown> = Promise.resolve();
  const signDigest = (priv: Handle, digest: Buffer): Promise<Uint8Array> => {
    const run = async () => {
      lib.C_SignInit(session, { mechanism: pkcs11js.CKM_ECDSA }, priv);
      return new Uint8Array(await lib.C_SignAsync(session, digest, Buffer.alloc(64)));
    };
    const next = queue.then(run, run);
    queue = next.catch(() => undefined);
    return next;
  };

  try {
    try {
      lib.C_Login(session, pkcs11js.CKU_USER, opts.pin);
    } catch (e) {
      // Login is per token and application: another session of this process may have logged in already.
      if (!isCode(e, pkcs11js.CKR_USER_ALREADY_LOGGED_IN)) throw e;
    }

    const priv = findOne(lib, session, select(pkcs11js.CKO_PRIVATE_KEY), `private key with ${key} on token "${opts.token}"`);
    const pub = findOne(lib, session, select(pkcs11js.CKO_PUBLIC_KEY), `public key with ${key} on token "${opts.token}"`);
    for (const [object, which] of [[priv, 'private'], [pub, 'public']] as const) {
      if (ulong(attribute(lib, session, object, pkcs11js.CKA_KEY_TYPE)) !== pkcs11js.CKK_EC
        || !attribute(lib, session, object, pkcs11js.CKA_EC_PARAMS).equals(P256_OID)) {
        throw new Error(`the ${which} key with ${key} is not a P-256 key; Plenipo signs ES256`);
      }
    }
    if (!attribute(lib, session, priv, pkcs11js.CKA_SIGN).readUInt8(0)) {
      throw new Error(`the private key with ${key} does not allow signing (CKA_SIGN is false)`);
    }
    if (optionalFlag(lib, session, priv, pkcs11js.CKA_ALWAYS_AUTHENTICATE)) {
      throw new Error(`the private key with ${key} needs the PIN for each signature (CKA_ALWAYS_AUTHENTICATE), which this signer does not support`);
    }
    const publicJwk = p256Jwk(uncompressedPoint(attribute(lib, session, pub, pkcs11js.CKA_EC_POINT)));

    // The two keys are found apart: check they are a pair now, not at the first signature Plenipo asks for.
    const probe = Buffer.from('plenipo-pkcs11 key pair check');
    const sig = await signDigest(priv, createHash('sha256').update(probe).digest());
    if (!verify('sha256', probe, { key: createPublicKey({ key: publicJwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, sig)) {
      throw new Error(`the private and public keys with ${key} are not a pair`);
    }

    let closed = false;
    let closing: Promise<void> | undefined;
    return {
      alg: 'ES256',
      kid: opts.kid,
      publicJwk,
      sign(signingInput: Uint8Array): Promise<Uint8Array> {
        if (closed) return Promise.reject(new Error('the PKCS#11 signer is closed'));
        return signDigest(priv, createHash('sha256').update(signingInput).digest());
      },
      close() {
        closed = true;
        closing ??= queue.then(() => {
          try {
            lib.C_CloseSession(session);
          } catch (e) {
            // Nothing left to close: the session ended with the token or the library.
            if (!SESSION_GONE.some((code) => isCode(e, code))) throw e;
          }
        });
        return closing;
      },
    };
  } catch (e) {
    await queue;
    try {
      lib.C_CloseSession(session);
    } catch {
      // the error that matters is the one being thrown
    }
    throw e;
  }
}
