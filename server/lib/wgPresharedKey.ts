import { createHash } from "crypto";

export type WgPresharedKeyMode = "off" | "when_supported";

const KEM_PUBLIC_KEY_BYTES = 1184; // ML-KEM-768 encapsulation key
const KEM_CIPHERTEXT_BYTES = 1088;

function base64Length(value: unknown): number | undefined {
    if (typeof value !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) {
        return undefined;
    }
    return Buffer.from(value, "base64").length;
}

export function isKemPublicKey(value: unknown): value is string {
    return base64Length(value) === KEM_PUBLIC_KEY_BYTES;
}

/** Matches Newt's kemKeyId: the first 16 bytes of SHA-256 over the raw key, in hex. */
export function kemKeyId(kemPublicKey: string): string {
    return createHash("sha256")
        .update(Buffer.from(kemPublicKey, "base64"))
        .digest("hex")
        .slice(0, 32);
}

export type KemCiphertextDecision =
    { kind: "use"; ciphertext: string } | { kind: "none" } | { kind: "stale" };

/**
 * Picks the ciphertext Newt encapsulated for the exit node Pangolin chose.
 *
 * - "use": relay it to Gerbil, which decapsulates it into the preshared key.
 * - "none": no preshared key for this tunnel (feature off, Gerbil or Newt
 *   without support).
 * - "stale": Newt encapsulated against a KEM key the Gerbil no longer holds,
 *   or sent garbage; it has to fetch the exit nodes again.
 */
export function chooseKemCiphertext(
    mode: WgPresharedKeyMode,
    exitNode: { exitNodeId: number; kemPublicKey: string | null },
    kemCiphertexts: unknown
): KemCiphertextDecision {
    if (mode !== "when_supported" || !exitNode.kemPublicKey) {
        return { kind: "none" };
    }
    if (!Array.isArray(kemCiphertexts)) {
        return { kind: "none" };
    }
    const entry = kemCiphertexts.find(
        (e) => e?.exitNodeId === exitNode.exitNodeId
    );
    if (!entry) {
        return { kind: "none" };
    }
    if (
        entry.kemKeyId !== kemKeyId(exitNode.kemPublicKey) ||
        base64Length(entry.ciphertext) !== KEM_CIPHERTEXT_BYTES
    ) {
        return { kind: "stale" };
    }
    return { kind: "use", ciphertext: entry.ciphertext };
}

/**
 * Whether a running tunnel's preshared key came from a KEM key the exit node's
 * Gerbil no longer holds. Newt reports the key ID each time its websocket
 * reconnects, which catches a Gerbil restart whose reconnect request never
 * reached it.
 */
export function isTunnelKemKeyStale(
    mode: WgPresharedKeyMode,
    exitNode: { kemPublicKey: string | null },
    tunnelKemKeyId: unknown
): boolean {
    if (mode !== "when_supported" || typeof tunnelKemKeyId !== "string") {
        return false;
    }
    if (!tunnelKemKeyId) {
        return false;
    }
    return (
        !exitNode.kemPublicKey ||
        tunnelKemKeyId !== kemKeyId(exitNode.kemPublicKey)
    );
}
