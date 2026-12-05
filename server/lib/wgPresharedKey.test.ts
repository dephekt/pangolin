import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "crypto";
import {
    chooseKemCiphertext,
    isKemPublicKey,
    kemKeyId
} from "./wgPresharedKey";

const kemPublicKey = randomBytes(1184).toString("base64");
const ciphertext = randomBytes(1088).toString("base64");
const exitNode = { exitNodeId: 1, kemPublicKey };
const entry = { exitNodeId: 1, kemKeyId: kemKeyId(kemPublicKey), ciphertext };

describe("isKemPublicKey", () => {
    it("accepts only base64 ML-KEM-768 encapsulation keys", () => {
        assert.equal(isKemPublicKey(kemPublicKey), true);
        assert.equal(isKemPublicKey(randomBytes(32).toString("base64")), false);
        assert.equal(isKemPublicKey("not base64!"), false);
        assert.equal(isKemPublicKey(undefined), false);
    });
});

describe("kemKeyId", () => {
    it("is 32 hex characters and changes with the key", () => {
        assert.match(kemKeyId(kemPublicKey), /^[0-9a-f]{32}$/);
        assert.notEqual(
            kemKeyId(randomBytes(1184).toString("base64")),
            kemKeyId(kemPublicKey)
        );
    });
});

describe("chooseKemCiphertext", () => {
    it("uses the ciphertext encapsulated against the exit node's current key", () => {
        assert.deepEqual(
            chooseKemCiphertext("when_supported", exitNode, [
                { ...entry, exitNodeId: 2 },
                entry
            ]),
            { kind: "use", ciphertext }
        );
    });

    it("skips the key when the mode is off or a side lacks support", () => {
        assert.deepEqual(chooseKemCiphertext("off", exitNode, [entry]), {
            kind: "none"
        });
        assert.deepEqual(
            chooseKemCiphertext(
                "when_supported",
                { exitNodeId: 1, kemPublicKey: null },
                [entry]
            ),
            { kind: "none" }
        );
        assert.deepEqual(
            chooseKemCiphertext("when_supported", exitNode, undefined),
            { kind: "none" }
        );
        assert.deepEqual(
            chooseKemCiphertext("when_supported", exitNode, [
                { ...entry, exitNodeId: 2 }
            ]),
            { kind: "none" }
        );
    });

    it("flags a ciphertext for an old key or of the wrong size as stale", () => {
        assert.deepEqual(
            chooseKemCiphertext("when_supported", exitNode, [
                { ...entry, kemKeyId: "0".repeat(32) }
            ]),
            { kind: "stale" }
        );
        assert.deepEqual(
            chooseKemCiphertext("when_supported", exitNode, [
                { ...entry, ciphertext: randomBytes(10).toString("base64") }
            ]),
            { kind: "stale" }
        );
    });
});
