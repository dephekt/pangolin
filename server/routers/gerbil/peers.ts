import logger from "@server/logger";
import { db } from "@server/db";
import { exitNodes } from "@server/db";
import { eq } from "drizzle-orm";
import { sendToExitNode } from "#dynamic/lib/exitNodes";
import config from "@server/lib/config";
import { wgPresharedKeyForSite } from "@server/lib/wgPresharedKey";

export function sitePresharedKey(
    site: Parameters<typeof wgPresharedKeyForSite>[2],
    exitNode: Parameters<typeof wgPresharedKeyForSite>[3]
): string | undefined {
    const gerbil = config.getRawConfig().gerbil;
    return wgPresharedKeyForSite(
        gerbil.wg_preshared_keys,
        gerbil.wg_psk_secret ?? config.getRawConfig().server.secret,
        site,
        exitNode
    );
}

export async function addPeer(
    exitNodeId: number,
    peer: {
        publicKey: string;
        allowedIps: string[];
        presharedKey?: string;
    }
) {
    logger.info(
        `Adding peer with public key ${peer.publicKey} to exit node ${exitNodeId}`
    );
    const [exitNode] = await db
        .select()
        .from(exitNodes)
        .where(eq(exitNodes.exitNodeId, exitNodeId))
        .limit(1);
    if (!exitNode) {
        throw new Error(`Exit node with ID ${exitNodeId} not found`);
    }

    return await sendToExitNode(exitNode, {
        remoteType: "remoteExitNode/peers/add",
        localPath: "/peer",
        method: "POST",
        data: peer
    });
}

export async function deletePeer(exitNodeId: number, publicKey: string) {
    logger.info(
        `Deleting peer with public key ${publicKey} from exit node ${exitNodeId}`
    );
    const [exitNode] = await db
        .select()
        .from(exitNodes)
        .where(eq(exitNodes.exitNodeId, exitNodeId))
        .limit(1);
    if (!exitNode) {
        throw new Error(`Exit node with ID ${exitNodeId} not found`);
    }

    return await sendToExitNode(exitNode, {
        remoteType: "remoteExitNode/peers/remove",
        localPath: "/peer",
        method: "DELETE",
        data: {
            publicKey: publicKey
        },
        queryParams: {
            public_key: publicKey
        }
    });
}
