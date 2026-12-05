import { hkdfSync } from "crypto";

export type WgPresharedKeyMode = "off" | "when_supported";

const HKDF_SALT = "pangolin-wg-psk-v1";
const REDACTED = "[redacted]";

/**
 * Derives the WireGuard preshared key for a site's tunnel to Gerbil from the
 * site and its Newt's current public key, so every path that configures the
 * peer gets the same key without storing it.
 */
export function deriveWgPresharedKey(
    secret: string,
    siteId: number,
    publicKey: string
): string {
    const key = hkdfSync(
        "sha256",
        secret,
        HKDF_SALT,
        `${siteId}:${publicKey}`,
        32
    );
    return Buffer.from(key).toString("base64");
}

/**
 * The presharedKey to send for a site's peer:
 * - the derived key when the feature is on and both the site's Newt and its
 *   exit node's Gerbil support one,
 * - "" (clear any key) for other newt sites,
 * - undefined for sites that are not newt tunnels.
 */
export function wgPresharedKeyForSite(
    mode: WgPresharedKeyMode,
    secret: string | undefined,
    site: {
        siteId: number;
        type: string;
        pubKey: string | null;
        wgPskCapable: boolean;
    },
    exitNode: { wgPskCapable: boolean }
): string | undefined {
    if (site.type !== "newt" || !site.pubKey) {
        return undefined;
    }
    if (
        mode !== "when_supported" ||
        !site.wgPskCapable ||
        !exitNode.wgPskCapable
    ) {
        return "";
    }
    if (!secret) {
        throw new Error(
            "gerbil.wg_preshared_keys needs gerbil.wg_psk_secret or server.secret"
        );
    }
    return deriveWgPresharedKey(secret, site.siteId, site.pubKey);
}

export function redactPresharedKeys<
    T extends { peers: { presharedKey?: string }[] }
>(config: T): T {
    return {
        ...config,
        peers: config.peers.map((peer) =>
            peer.presharedKey ? { ...peer, presharedKey: REDACTED } : peer
        )
    };
}
