/**
 * burgess-receipt-v1: one happy path and every NULL path.
 * All data is made up (Jane Doe, Example Ltd, INV-0042).
 */

import { createHash, generateKeyPairSync, sign as cryptoSign } from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import {
  generateKeyPair,
  createReceipt,
  signReceiptBody,
  ed25519Signer,
  webAuthnSigner,
  verify,
  verifyBurgessReceipt,
  hashFacts,
  hashAction,
  receiptChallenge,
  InMemoryNonceStore,
  canonicalize,
} from '../index';
import type { BurgessReceipt, BurgessReceiptBody, TrustedReceiptKey, WebAuthnAssertion } from '../index';

const ORG = 'did:web:example.co.uk';
const KEY_ID = `${ORG}#jane-doe`;
const reviewer = { name: 'Jane Doe', role: 'Finance Manager', authority: 'Approves supplier payments up to GBP 10,000' };
const subject = { kind: 'invoice_payment', ref: 'INV-0042' };
const facts = {
  invoice: { ref: 'INV-0042', supplier: 'Example Supplies Ltd', amount: '4800.00', currency: 'GBP' },
  attachments: ['invoice.pdf', 'purchase-order.pdf', 'delivery-note.pdf'],
  buyer: 'Example Ltd',
};
const instruction = { amount: '4800.00', currency: 'GBP', payeeAccountEnding: '1234', reference: 'INV-0042' };

const issuedAt = '2027-01-12T14:02:11.000Z';
const reviewedAt = '2027-01-12T14:02:00.000Z';
const expiresAt = '2027-01-12T18:02:11.000Z';
const now = new Date('2027-01-12T14:05:00.000Z');
const executedAt = '2027-01-12T14:05:40.000Z';

const keys = generateKeyPair();
const trustedKeys: Record<string, TrustedReceiptKey> = { [KEY_ID]: { alg: 'Ed25519', publicKey: keys.publicKey } };

async function makeReceipt(overrides: Record<string, unknown> = {}): Promise<BurgessReceipt> {
  return createReceipt({
    org: ORG,
    reviewer,
    subject,
    facts,
    action: instruction,
    signer: ed25519Signer(KEY_ID, keys),
    reviewedAt,
    issuedAt,
    expiresAt,
    ...overrides,
  });
}

const action = { hash: hashAction(instruction), executedAt };
const codes = (r: { reasons: { code: string }[] }) => r.reasons.map((x) => x.code);

describe('burgess-receipt-v1: happy path', () => {
  it('returns SOVEREIGN when a named person approved these facts and this action before it happened', async () => {
    const receipt = await makeReceipt();
    const r = await verify(receipt, { trustedKeys, action, facts, now, nonceStore: new InMemoryNonceStore() });
    expect(r.result).toBe('SOVEREIGN');
    expect(r.reasons).toEqual([]);
    expect(r.receiptId).toBe(receipt.body.receiptId);
  });

  it('hashes facts with canonical JSON, so key order does not matter', () => {
    const reordered = { buyer: 'Example Ltd', attachments: facts.attachments, invoice: { currency: 'GBP', amount: '4800.00', supplier: 'Example Supplies Ltd', ref: 'INV-0042' } };
    expect(hashFacts(reordered)).toBe(hashFacts(facts));
    expect(hashFacts(facts)).toBe(createHash('sha256').update(canonicalize(facts)).digest('hex'));
  });

  it('returns SOVEREIGN for a decision receipt with no action binding', async () => {
    const receipt = await makeReceipt({ action: undefined });
    const r = await verify(receipt, { trustedKeys, now });
    expect(r.result).toBe('SOVEREIGN');
  });

  it('produces a receipt that has every field the JSON Schema requires', async () => {
    const schema = JSON.parse(fs.readFileSync(path.join(__dirname, '../../schemas/burgess-receipt-v1.schema.json'), 'utf8'));
    const receipt = await makeReceipt();
    for (const field of schema.properties.body.required as string[]) {
      expect(receipt.body).toHaveProperty(field);
    }
    for (const field of Object.keys(receipt.body)) {
      expect(schema.properties.body.properties).toHaveProperty(field);
    }
    expect(receipt.body.factsHash).toMatch(new RegExp(schema.properties.body.properties.factsHash.pattern));
    expect(receipt.body.nonce).toMatch(new RegExp(schema.properties.body.properties.nonce.pattern));
  });
});

describe('burgess-receipt-v1: every NULL path', () => {
  it('bad signature: a changed amount after signing gives NULL', async () => {
    const receipt = await makeReceipt();
    const tampered: BurgessReceipt = { ...receipt, body: { ...receipt.body, subject: { kind: 'invoice_payment', ref: 'INV-0099' } } };
    const r = await verify(tampered, { trustedKeys, action, now });
    expect(r.result).toBe('NULL');
    expect(codes(r)).toContain('BAD_SIGNATURE');
  });

  it('unknown key: a key the checker does not trust gives NULL', async () => {
    const stranger = generateKeyPair();
    const receipt = await makeReceipt({ signer: ed25519Signer(KEY_ID, stranger) });
    const r1 = await verify(receipt, { trustedKeys, action, now });
    expect(codes(r1)).toContain('BAD_SIGNATURE');
    const r2 = await verify(receipt, { trustedKeys: {}, action, now });
    expect(r2.result).toBe('NULL');
    expect(codes(r2)).toContain('UNKNOWN_KEY');
  });

  it('unknown key: a key from a different organisation gives NULL', async () => {
    const body: BurgessReceiptBody = { ...(await makeReceipt()).body, keyId: 'did:web:other.example#jane-doe' };
    const receipt = await signReceiptBody(body, ed25519Signer('did:web:other.example#jane-doe', keys));
    const r = await verify(receipt, { trustedKeys: { 'did:web:other.example#jane-doe': trustedKeys[KEY_ID] }, action, now });
    expect(codes(r)).toContain('UNKNOWN_KEY');
  });

  it('expired: checking after expiry gives NULL', async () => {
    const receipt = await makeReceipt();
    const r = await verify(receipt, { trustedKeys, action: { ...action, executedAt: '2027-01-12T19:00:00.000Z' }, now: new Date('2027-01-12T19:00:01.000Z') });
    expect(r.result).toBe('NULL');
    expect(codes(r)).toContain('EXPIRED');
  });

  it('nonce replay: the second use of the same receipt gives NULL', async () => {
    const receipt = await makeReceipt();
    const store = new InMemoryNonceStore();
    expect((await verify(receipt, { trustedKeys, action, now, nonceStore: store })).result).toBe('SOVEREIGN');
    const second = await verify(receipt, { trustedKeys, action, now, nonceStore: store });
    expect(second.result).toBe('NULL');
    expect(codes(second)).toEqual(['NONCE_REPLAY']);
  });

  it('nonce is not burned by a receipt that fails other checks', async () => {
    const receipt = await makeReceipt();
    const store = new InMemoryNonceStore();
    await verify(receipt, { trustedKeys, action: { ...action, hash: hashAction({ ...instruction, amount: '8400.00' }) }, now, nonceStore: store });
    expect((await verify(receipt, { trustedKeys, action, now, nonceStore: store })).result).toBe('SOVEREIGN');
  });

  it('action hash mismatch: paying a different amount gives NULL', async () => {
    const receipt = await makeReceipt();
    const r = await verify(receipt, { trustedKeys, action: { ...action, hash: hashAction({ ...instruction, amount: '8400.00' }) }, now });
    expect(r.result).toBe('NULL');
    expect(codes(r)).toContain('ACTION_HASH_MISMATCH');
  });

  it('action not bound: using a decision-only receipt to release a payment gives NULL', async () => {
    const receipt = await makeReceipt({ action: undefined });
    const r = await verify(receipt, { trustedKeys, action, now });
    expect(codes(r)).toContain('ACTION_NOT_BOUND');
  });

  it('action not supplied: an action-bound receipt checked without the action gives NULL', async () => {
    const receipt = await makeReceipt();
    const r = await verify(receipt, { trustedKeys, now });
    expect(codes(r)).toContain('ACTION_NOT_SUPPLIED');
  });

  it('review after the action: signing after the payment went gives NULL', async () => {
    const receipt = await makeReceipt();
    const r = await verify(receipt, { trustedKeys, action: { ...action, executedAt: '2027-01-12T09:10:00.000Z' }, now });
    expect(r.result).toBe('NULL');
    expect(codes(r)).toContain('REVIEW_AFTER_ACTION');
  });

  it('review after the action: a missing execution time gives NULL', async () => {
    const receipt = await makeReceipt();
    const r = await verify(receipt, { trustedKeys, action: { hash: action.hash, executedAt: 'not a time' }, now });
    expect(codes(r)).toContain('REVIEW_AFTER_ACTION');
  });

  it('missing named human: createReceipt refuses, and a hand-built receipt gives NULL', async () => {
    await expect(makeReceipt({ reviewer: { name: '', role: 'Finance Manager' } })).rejects.toThrow(/named reviewer/);
    const body: BurgessReceiptBody = { ...(await makeReceipt()).body, reviewer: { name: ' ', role: '' } };
    const receipt = await signReceiptBody(body, ed25519Signer(KEY_ID, keys));
    const r = await verify(receipt, { trustedKeys, action, now });
    expect(r.result).toBe('NULL');
    expect(codes(r)).toContain('MISSING_NAMED_HUMAN');
  });

  it('facts mismatch: facts that differ from what was shown give NULL', async () => {
    const receipt = await makeReceipt();
    const r = await verify(receipt, { trustedKeys, action, now, facts: { ...facts, buyer: 'Someone Else Ltd' } });
    expect(codes(r)).toContain('FACTS_MISMATCH');
  });

  it('not yet valid: a receipt dated in the future gives NULL', async () => {
    const receipt = await makeReceipt();
    const r = await verify(receipt, { trustedKeys, action, now: new Date('2027-01-12T13:00:00.000Z') });
    expect(codes(r)).toContain('NOT_YET_VALID');
  });

  it('malformed: something that is not a receipt gives NULL', async () => {
    const r = await verify({ body: { v: 'other' } } as unknown as BurgessReceipt, { trustedKeys, now });
    expect(r.result).toBe('NULL');
    expect(codes(r)).toEqual(['MALFORMED']);
  });
});

// ---------------------------------------------------------------------------
// Passkey (WebAuthn) signer, with a simulated authenticator
// ---------------------------------------------------------------------------

const RP_ID = 'certify.example.co.uk';
const ORIGIN = 'https://certify.example.co.uk';

function simulatedAuthenticator(userVerified: boolean) {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const credentialId = Buffer.from('jane-doe-phone').toString('base64url');
  const getAssertion = (challenge: Buffer): WebAuthnAssertion => {
    const flags = 0x01 | (userVerified ? 0x04 : 0);
    const authData = Buffer.concat([createHash('sha256').update(RP_ID).digest(), Buffer.from([flags]), Buffer.from([0, 0, 0, 7])]);
    const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: challenge.toString('base64url'), origin: ORIGIN }));
    const signature = cryptoSign('sha256', Buffer.concat([authData, createHash('sha256').update(clientDataJSON).digest()]), privateKey);
    return {
      credentialId,
      authenticatorData: authData.toString('base64url'),
      clientDataJSON: clientDataJSON.toString('base64url'),
      signature: signature.toString('base64url'),
    };
  };
  const trusted: TrustedReceiptKey = {
    alg: 'WebAuthn-ES256',
    publicKey: (publicKey.export({ type: 'spki', format: 'der' }) as Buffer).toString('hex'),
    credentialId,
  };
  return { getAssertion, trusted };
}

describe('burgess-receipt-v1: passkey signer', () => {
  it('returns SOVEREIGN for a passkey receipt with face or PIN check', async () => {
    const auth = simulatedAuthenticator(true);
    let seenChallenge: Buffer | undefined;
    const receipt = await makeReceipt({
      signer: webAuthnSigner(KEY_ID, (c: Buffer) => {
        seenChallenge = c;
        return auth.getAssertion(c);
      }),
    });
    expect(seenChallenge?.equals(receiptChallenge(receipt.body))).toBe(true);
    const r = await verifyBurgessReceipt(receipt, { trustedKeys: { [KEY_ID]: auth.trusted }, action, now, webauthn: { rpId: RP_ID, origins: [ORIGIN] } });
    expect(r.result).toBe('SOVEREIGN');
  });

  it('returns NULL when the passkey was used without user verification', async () => {
    const auth = simulatedAuthenticator(false);
    const receipt = await makeReceipt({ signer: webAuthnSigner(KEY_ID, auth.getAssertion) });
    const r = await verify(receipt, { trustedKeys: { [KEY_ID]: auth.trusted }, action, now, webauthn: { rpId: RP_ID, origins: [ORIGIN] } });
    expect(codes(r)).toContain('USER_NOT_VERIFIED');
  });

  it('returns NULL for a passkey assertion from the wrong site', async () => {
    const auth = simulatedAuthenticator(true);
    const receipt = await makeReceipt({ signer: webAuthnSigner(KEY_ID, auth.getAssertion) });
    const r = await verify(receipt, { trustedKeys: { [KEY_ID]: auth.trusted }, action, now, webauthn: { rpId: 'evil.example', origins: [ORIGIN] } });
    expect(codes(r)).toContain('BAD_SIGNATURE');
  });

  it('returns NULL when a passkey receipt is tampered with', async () => {
    const auth = simulatedAuthenticator(true);
    const receipt = await makeReceipt({ signer: webAuthnSigner(KEY_ID, auth.getAssertion) });
    const tampered = { ...receipt, body: { ...receipt.body, expiresAt: '2027-12-31T00:00:00.000Z' } };
    const r = await verify(tampered, { trustedKeys: { [KEY_ID]: auth.trusted }, action, now, webauthn: { rpId: RP_ID, origins: [ORIGIN] } });
    expect(codes(r)).toContain('BAD_SIGNATURE');
  });
});
