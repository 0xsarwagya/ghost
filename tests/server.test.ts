import { describe, expect, it } from "vitest";

import { isGhostError } from "../src/errors.js";
import { encodeBase64Url } from "../src/protocol/encoding.js";
import { createRecoverySecret } from "../src/protocol/identity.js";
import type { GhostChallenge } from "../src/protocol/challenge.js";
import type { GhostProof } from "../src/protocol/proof.js";
import { createChallenge, deriveChallengeKey } from "../src/server/challenge.js";
import {
  InMemoryChallengeStore,
  InMemoryGhostCredentialStore,
  type GhostCredential,
} from "../src/server/store.js";
import { verifyGhostProof, type VerifyGhostProofOptions } from "../src/server/verify.js";
import {
  BOUND_CHALLENGE,
  BOUND_SIGNATURE_HEX,
  FIXTURE_CREDENTIAL_ID,
  FIXTURE_GHOST_ID,
  FIXTURE_PUBLIC_KEY_BASE64URL,
  hexToBytes,
  UNBOUND_CHALLENGE,
  UNBOUND_SIGNATURE_HEX,
} from "./protocol-vectors.js";

const AUDIENCE = "https://ghost.test";

function validProof(): GhostProof {
  return {
    version: 1,
    algorithm: "ed25519",
    ghostId: FIXTURE_GHOST_ID,
    credentialId: FIXTURE_CREDENTIAL_ID,
    publicKey: FIXTURE_PUBLIC_KEY_BASE64URL,
    challenge: { ...UNBOUND_CHALLENGE },
    signature: encodeBase64Url(hexToBytes(UNBOUND_SIGNATURE_HEX)),
  };
}

async function storeWithIssued(
  ...challenges: GhostChallenge[]
): Promise<InMemoryChallengeStore> {
  const store = new InMemoryChallengeStore();
  for (const challenge of challenges) {
    const challengeKey = await deriveChallengeKey(challenge, globalThis.crypto.subtle);
    await store.issue(challengeKey, challenge.expiresAt);
  }
  return store;
}

async function options(
  overrides: Partial<VerifyGhostProofOptions> = {},
): Promise<VerifyGhostProofOptions> {
  return {
    expectedAudience: AUDIENCE,
    challengeStore: await storeWithIssued(UNBOUND_CHALLENGE, BOUND_CHALLENGE),
    ...overrides,
  };
}

async function expectRejection(
  proof: unknown,
  code: string,
  overrides: Partial<VerifyGhostProofOptions> = {},
): Promise<void> {
  const result = await verifyGhostProof(proof, await options(overrides));
  expect(result.ok).toBe(false);
  if (!result.ok) {
    expect(result.code).toBe(code);
  }
}

describe("verifyGhostProof", () => {
  it("accepts a valid proof", async () => {
    const result = await verifyGhostProof(validProof(), await options());
    expect(result).toEqual({
      ok: true,
      ghostId: FIXTURE_GHOST_ID,
      credentialId: FIXTURE_CREDENTIAL_ID,
      publicKey: FIXTURE_PUBLIC_KEY_BASE64URL,
      action: "login",
    });
  });

  it("accepts a proof for an identity-bound challenge", async () => {
    const proof = validProof();
    proof.challenge = { ...BOUND_CHALLENGE };
    proof.signature = encodeBase64Url(hexToBytes(BOUND_SIGNATURE_HEX));
    const result = await verifyGhostProof(
      proof,
      await options({ expectedAction: "delete-note", expectedGhostId: FIXTURE_GHOST_ID }),
    );
    expect(result.ok).toBe(true);
  });

  it("refuses a validly signed challenge this server never issued", async () => {
    await expectRejection(validProof(), "CHALLENGE_REUSED", {
      challengeStore: new InMemoryChallengeStore(),
    });
  });

  it.each<[string, Partial<GhostChallenge>]>([
    ["audience", { audience: "https://other.test" }],
    ["action", { action: "read" }],
    ["expiry", { expiresAt: UNBOUND_CHALLENGE.expiresAt - 1 }],
    ["ghost ID", { ghostId: FIXTURE_GHOST_ID }],
  ])("refuses a challenge issued with a different %s", async (_field, issuedFields) => {
    await expectRejection(validProof(), "CHALLENGE_REUSED", {
      challengeStore: await storeWithIssued({ ...UNBOUND_CHALLENGE, ...issuedFields }),
    });
  });

  it("throws GhostError for a store that only tracks used nonces", async () => {
    const usedNonces = new Set<string>();
    const usedNonceStore = {
      consume: async (nonce: string) =>
        !usedNonces.has(nonce) && usedNonces.add(nonce) !== undefined,
    } as unknown as InMemoryChallengeStore;
    await expect(
      verifyGhostProof(validProof(), await options({ challengeStore: usedNonceStore })),
    ).rejects.toSatisfy(isGhostError);
  });

  it("rejects a replayed nonce with CHALLENGE_REUSED", async () => {
    const shared = await options();
    expect((await verifyGhostProof(validProof(), shared)).ok).toBe(true);
    const replayed = await verifyGhostProof(validProof(), shared);
    expect(replayed.ok).toBe(false);
    if (!replayed.ok) {
      expect(replayed.code).toBe("CHALLENGE_REUSED");
    }
  });

  it("does not burn the nonce when verification fails", async () => {
    const shared = await options();
    const tampered = validProof();
    tampered.challenge.action = "admin";
    const failed = await verifyGhostProof(tampered, shared);
    expect(failed.ok).toBe(false);
    expect((await verifyGhostProof(validProof(), shared)).ok).toBe(true);
  });

  it("rejects a tampered signature", async () => {
    const sig = hexToBytes(UNBOUND_SIGNATURE_HEX);
    const first = sig[0];
    if (first !== undefined) {
      sig[0] = first ^ 0xff;
    }
    const proof = validProof();
    proof.signature = encodeBase64Url(sig);
    await expectRejection(proof, "INVALID_SIGNATURE");
  });

  it("rejects a tampered challenge field", async () => {
    const proof = validProof();
    proof.challenge.nonce = `${proof.challenge.nonce.slice(0, -1)}X`;
    await expectRejection(proof, "INVALID_SIGNATURE");
  });

  it("rejects an expired challenge", async () => {
    await expectRejection(validProof(), "CHALLENGE_EXPIRED", {
      now: () => UNBOUND_CHALLENGE.expiresAt + 1,
    });
  });

  it("rejects a foreign audience", async () => {
    await expectRejection(validProof(), "AUDIENCE_MISMATCH", {
      expectedAudience: "https://other.test",
    });
  });

  it("rejects an unexpected action", async () => {
    await expectRejection(validProof(), "INVALID_CHALLENGE", {
      expectedAction: "delete-note",
    });
  });

  it("rejects an unexpected identity", async () => {
    await expectRejection(validProof(), "INVALID_CHALLENGE", {
      expectedGhostId: `ghost_1_${"a".repeat(32)}`,
    });
  });

  it("rejects a challenge bound to a different identity", async () => {
    const proof = validProof();
    proof.challenge.ghostId = `ghost_1_${"a".repeat(32)}`;
    await expectRejection(proof, "INVALID_CHALLENGE");
  });

  it("rejects a ghost ID that does not match the public key without a registry", async () => {
    const proof = validProof();
    proof.ghostId = `ghost_1_${"a".repeat(32)}`;
    await expectRejection(proof, "INVALID_SIGNATURE");
  });

  it("rejects a credential ID that does not match the public key", async () => {
    const proof = validProof();
    proof.credentialId = `cred_1_${"a".repeat(32)}`;
    await expectRejection(proof, "INVALID_SIGNATURE");
  });

  it("rejects unsupported versions and algorithms", async () => {
    const wrongVersion = { ...validProof(), version: 2 };
    await expectRejection(wrongVersion, "UNSUPPORTED_VERSION");
    const wrongAlgorithm = { ...validProof(), algorithm: "p256" };
    await expectRejection(wrongAlgorithm, "UNSUPPORTED_VERSION");
  });

  it("rejects malformed proofs without throwing", async () => {
    for (const proof of [null, "proof", {}, { version: 1 }]) {
      await expectRejection(proof, "INVALID_CHALLENGE");
    }
  });

  it("rejects undecodable or wrong-length key material", async () => {
    const badKey = { ...validProof(), publicKey: "not base64url!!" };
    await expectRejection(badKey, "INVALID_SIGNATURE");
    const shortKey = { ...validProof(), publicKey: encodeBase64Url(new Uint8Array(16)) };
    await expectRejection(shortKey, "INVALID_SIGNATURE");
    const shortSig = { ...validProof(), signature: encodeBase64Url(new Uint8Array(10)) };
    await expectRejection(shortSig, "INVALID_SIGNATURE");
  });

  it("throws GhostError on caller misconfiguration", async () => {
    await expect(
      verifyGhostProof(validProof(), {} as VerifyGhostProofOptions),
    ).rejects.toSatisfy(isGhostError);
    await expect(
      verifyGhostProof(validProof(), {
        expectedAudience: AUDIENCE,
      } as VerifyGhostProofOptions),
    ).rejects.toSatisfy(isGhostError);
  });
});

describe("verifyGhostProof with a credential store and a key-derived ghost ID", () => {
  function storeWith(
    status: NonNullable<GhostCredential["status"]>,
  ): InMemoryGhostCredentialStore {
    const credentials = new InMemoryGhostCredentialStore();
    credentials.register({
      ghostId: FIXTURE_GHOST_ID,
      credentialId: FIXTURE_CREDENTIAL_ID,
      publicKey: FIXTURE_PUBLIC_KEY_BASE64URL,
      status,
    });
    return credentials;
  }

  it("accepts an active credential", async () => {
    const result = await verifyGhostProof(
      validProof(),
      await options({ credentialStore: storeWith("active") }),
    );
    expect(result.ok).toBe(true);
  });

  it("refuses a credential revoked after registration", async () => {
    const credentialStore = storeWith("active");
    credentialStore.revoke(FIXTURE_GHOST_ID, FIXTURE_CREDENTIAL_ID);
    await expectRejection(validProof(), "INVALID_SIGNATURE", { credentialStore });
  });

  it("refuses a superseded credential", async () => {
    await expectRejection(validProof(), "INVALID_SIGNATURE", {
      credentialStore: storeWith("superseded"),
    });
  });

  it("refuses an unregistered credential", async () => {
    await expectRejection(validProof(), "INVALID_SIGNATURE", {
      credentialStore: new InMemoryGhostCredentialStore(),
    });
  });
});

describe("createChallenge", () => {
  const challengeStore = new InMemoryChallengeStore();
  const input = { audience: AUDIENCE, action: "login", challengeStore };

  it("creates a well-formed challenge with fresh nonces", async () => {
    const first = await createChallenge(input);
    const second = await createChallenge(input);
    expect(first.version).toBe(1);
    expect(first.audience).toBe(AUDIENCE);
    expect(first.action).toBe("login");
    expect(first.nonce).toHaveLength(43); // 32 bytes of base64url
    expect(first.nonce).not.toBe(second.nonce);
    expect(first.ghostId).toBeUndefined();
  });

  it("records the challenge so it can be consumed once", async () => {
    const challenge = await createChallenge(input);
    const challengeKey = await deriveChallengeKey(challenge, globalThis.crypto.subtle);
    expect(await challengeStore.consume(challengeKey)).toBe(true);
  });

  it("applies ttl relative to the injected clock", async () => {
    const challenge = await createChallenge({
      ...input,
      ttlMs: 5_000,
      now: () => 1_000_000,
    });
    expect(challenge.expiresAt).toBe(1_005_000);
  });

  it("binds to an identity when asked", async () => {
    const challenge = await createChallenge({ ...input, ghostId: FIXTURE_GHOST_ID });
    expect(challenge.ghostId).toBe(FIXTURE_GHOST_ID);
  });

  it("rejects bad input with GhostError", async () => {
    const bad = [
      { ...input, audience: "" },
      { ...input, action: "" },
      { ...input, ghostId: "ghost_1_nope" },
      { ...input, ttlMs: 0 },
      { ...input, ttlMs: 1.5 },
      { audience: AUDIENCE, action: "login" } as typeof input,
    ];
    for (const badInput of bad) {
      await expect(createChallenge(badInput)).rejects.toSatisfy(isGhostError);
    }
  });
});

describe("InMemoryChallengeStore", () => {
  it("consumes an issued challenge exactly once under concurrency", async () => {
    const store = new InMemoryChallengeStore();
    await store.issue("key", Date.now() + 60_000);
    const results = await Promise.all(
      Array.from({ length: 50 }, () => store.consume("key")),
    );
    expect(results.filter(Boolean)).toHaveLength(1);
  });

  it("refuses a challenge it never issued", async () => {
    expect(await new InMemoryChallengeStore().consume("key")).toBe(false);
  });

  it("refuses an expired challenge", async () => {
    let now = 1_000;
    const store = new InMemoryChallengeStore({ now: () => now });
    await store.issue("key", 2_000);
    now = 2_001;
    expect(await store.consume("key")).toBe(false);
  });

  it("sweeps expired entries", async () => {
    let now = 1_000;
    const store = new InMemoryChallengeStore({ now: () => now });
    await store.issue("a", 2_000);
    await store.issue("b", 5_000);
    now = 3_000;
    await store.issue("c", 5_000);
    expect(store.size).toBe(2); // "a" swept, "b" and "c" remain
  });
});

describe("server-side recovery verification", () => {
  it("exposes deriveRecoveryAuthorityId from the server entry", async () => {
    const server = await import("../src/server.js");
    const secret = createRecoverySecret(globalThis.crypto);
    const authorityId = await server.deriveRecoveryAuthorityId(secret);
    expect(authorityId).toMatch(/^recauth_1_[a-z2-7]{32}$/);
    // Deterministic: the browser-side setup and the server check agree.
    expect(await server.deriveRecoveryAuthorityId(secret)).toBe(authorityId);
    // A different secret never matches.
    const other = createRecoverySecret(globalThis.crypto);
    expect(await server.deriveRecoveryAuthorityId(other)).not.toBe(authorityId);
  });

  it("rejects malformed recovery secrets with RECOVERY_FAILED", async () => {
    const server = await import("../src/server.js");
    for (const bad of ["", "wrong_prefix_abc", "ghost_recovery_1_@@@", "ghost_recovery_1_dG9vc2hvcnQ"]) {
      await expect(server.deriveRecoveryAuthorityId(bad)).rejects.toSatisfy(
        (error: unknown) => isGhostError(error) && error.code === "RECOVERY_FAILED",
      );
    }
  });
});
