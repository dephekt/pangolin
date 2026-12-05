import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
    deriveWgPresharedKey,
    redactPresharedKeys,
    wgPresharedKeyForSite
} from "./wgPresharedKey";

const secret = "0123456789abcdef0123456789abcdef";
const pubKey = "Hj8xGQ4o3nqx0m4Pcf8y5Vf2y6JX0m9aV1w0D5bq0Fc=";
const site = { siteId: 7, type: "newt", pubKey, wgPskCapable: true };
const capableExitNode = { wgPskCapable: true };

describe("deriveWgPresharedKey", () => {
    it("derives a 32-byte key deterministically", () => {
        const key = deriveWgPresharedKey(secret, 7, pubKey);
        assert.equal(Buffer.from(key, "base64").length, 32);
        assert.equal(deriveWgPresharedKey(secret, 7, pubKey), key);
    });

    it("changes with the site, the Newt public key and the secret", () => {
        const key = deriveWgPresharedKey(secret, 7, pubKey);
        assert.notEqual(deriveWgPresharedKey(secret, 8, pubKey), key);
        assert.notEqual(
            deriveWgPresharedKey(secret, 7, "AAAA" + pubKey.slice(4)),
            key
        );
        assert.notEqual(
            deriveWgPresharedKey(secret.toUpperCase(), 7, pubKey),
            key
        );
    });
});

describe("wgPresharedKeyForSite", () => {
    it("gives a capable newt site on a capable exit node the derived key", () => {
        assert.equal(
            wgPresharedKeyForSite(
                "when_supported",
                secret,
                site,
                capableExitNode
            ),
            deriveWgPresharedKey(secret, 7, pubKey)
        );
    });

    it("clears the key when the mode is off", () => {
        assert.equal(
            wgPresharedKeyForSite("off", secret, site, capableExitNode),
            ""
        );
    });

    it("clears the key when the Newt does not support one", () => {
        assert.equal(
            wgPresharedKeyForSite(
                "when_supported",
                secret,
                { ...site, wgPskCapable: false },
                capableExitNode
            ),
            ""
        );
    });

    it("clears the key when the exit node's Gerbil does not support one", () => {
        assert.equal(
            wgPresharedKeyForSite("when_supported", secret, site, {
                wgPskCapable: false
            }),
            ""
        );
    });

    it("leaves sites that are not newt tunnels alone", () => {
        assert.equal(
            wgPresharedKeyForSite(
                "when_supported",
                secret,
                { ...site, type: "wireguard" },
                capableExitNode
            ),
            undefined
        );
        assert.equal(
            wgPresharedKeyForSite(
                "when_supported",
                secret,
                { ...site, pubKey: null },
                capableExitNode
            ),
            undefined
        );
    });

    it("throws when enabled without a secret", () => {
        assert.throws(() =>
            wgPresharedKeyForSite(
                "when_supported",
                undefined,
                site,
                capableExitNode
            )
        );
    });
});

describe("redactPresharedKeys", () => {
    it("hides keys without changing the input or other fields", () => {
        const config = {
            listenPort: 51820,
            peers: [
                { publicKey: "a", allowedIps: [], presharedKey: "secret" },
                { publicKey: "b", allowedIps: [], presharedKey: "" },
                { publicKey: "c", allowedIps: [] }
            ]
        };

        const redacted = redactPresharedKeys(config);

        assert.equal(redacted.listenPort, 51820);
        assert.equal(redacted.peers[0].presharedKey, "[redacted]");
        assert.equal(redacted.peers[1].presharedKey, "");
        assert.equal(redacted.peers[2].presharedKey, undefined);
        assert.equal(config.peers[0].presharedKey, "secret");
    });
});
