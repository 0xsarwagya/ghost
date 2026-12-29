/**
 * The challenges this server has issued and not yet seen answered. A
 * `challengeKey` is an opaque digest of every signed field, so matching the
 * key matches the whole challenge.
 */
export interface ChallengeStore {
  /** Record an issued challenge. It may be dropped once `expiresAt` passes. */
  issue(challengeKey: string, expiresAt: number): Promise<void>;
  /**
   * Atomically remove an issued, unexpired challenge. Returns false when
   * there is none: never issued, already consumed, or expired.
   */
  consume(challengeKey: string): Promise<boolean>;
}

export interface GhostCredential {
  ghostId: string;
  credentialId: string;
  publicKey: string;
  status?: "active" | "superseded" | "revoked";
}

export interface BrowserGhostCredential {
  id: string;
  credentialId: string;
  publicKey: string;
  status?: "active" | "superseded" | "revoked";
}

export interface GhostCredentialStore {
  isCredentialActive(
    ghostId: string,
    credentialId: string,
    publicKey: string,
  ): Promise<boolean>;
}

/**
 * Single-process challenge state. Suitable for one server process, tests,
 * and demos. Behind a load balancer or across restarts you need a shared
 * store (Redis, a database table) — implement ChallengeStore against it.
 */
export class InMemoryChallengeStore implements ChallengeStore {
  private readonly issued = new Map<string, number>();
  private readonly now: () => number;

  constructor(options: { now?: () => number } = {}) {
    this.now = options.now ?? Date.now;
  }

  issue(challengeKey: string, expiresAt: number): Promise<void> {
    this.sweep();
    this.issued.set(challengeKey, expiresAt);
    return Promise.resolve();
  }

  // Synchronous read-then-delete — atomic on a single JS event loop.
  consume(challengeKey: string): Promise<boolean> {
    const expiresAt = this.issued.get(challengeKey);
    this.issued.delete(challengeKey);
    return Promise.resolve(expiresAt !== undefined && this.now() <= expiresAt);
  }

  get size(): number {
    return this.issued.size;
  }

  private sweep(): void {
    const now = this.now();
    for (const [challengeKey, expiresAt] of this.issued) {
      if (expiresAt < now) {
        this.issued.delete(challengeKey);
      }
    }
  }
}

export class InMemoryGhostCredentialStore implements GhostCredentialStore {
  private readonly credentials = new Map<string, GhostCredential>();

  register(credential: GhostCredential | BrowserGhostCredential): void {
    const normalized =
      "ghostId" in credential
        ? credential
        : { ...credential, ghostId: credential.id };
    this.credentials.set(this.key(normalized.ghostId, normalized.credentialId), {
      ...normalized,
      status: credential.status ?? "active",
    });
  }

  revoke(ghostId: string, credentialId: string): void {
    const key = this.key(ghostId, credentialId);
    const credential = this.credentials.get(key);
    if (credential !== undefined) {
      this.credentials.set(key, { ...credential, status: "revoked" });
    }
  }

  isCredentialActive(
    ghostId: string,
    credentialId: string,
    publicKey: string,
  ): Promise<boolean> {
    const credential = this.credentials.get(this.key(ghostId, credentialId));
    return Promise.resolve(
      credential !== undefined &&
        credential.publicKey === publicKey &&
        (credential.status ?? "active") === "active",
    );
  }

  private key(ghostId: string, credentialId: string): string {
    return `${ghostId}\u0000${credentialId}`;
  }
}
