import { db, sites } from "@server/db";
import config from "@server/lib/config";
import { MessageHandler } from "@server/routers/ws";
import { exitNodes, Newt } from "@server/db";
import logger from "@server/logger";
import { eq, inArray } from "drizzle-orm";
import { listExitNodes } from "#dynamic/lib/exitNodes";
import { calculateExitNodeWeight } from "@server/lib/exitNodes";

export const handleNewtExitNodesRequestMessage: MessageHandler = async (
    context
) => {
    const { message, client, sendToClient } = context;
    const newt = client as Newt;

    logger.info("Handling exit nodes request newt message!");

    if (!newt) {
        logger.warn("Newt not found");
        return;
    }

    // Get the newt's orgId through the site relationship
    if (!newt.siteId) {
        logger.warn("Newt siteId not found");
        return;
    }

    const [site] = await db
        .select({ orgId: sites.orgId })
        .from(sites)
        .where(eq(sites.siteId, newt.siteId))
        .limit(1);

    if (!site || !site.orgId) {
        logger.warn("Site not found");
        return;
    }

    const { noCloud, chainId } = message.data;

    const exitNodesList = await listExitNodes(
        site.orgId,
        true,
        noCloud || false,
        newt.siteId
    ); // filter for only the online ones

    let lastExitNodeId = null;
    if (newt.siteId) {
        const [lastExitNode] = await db
            .select()
            .from(sites)
            .where(eq(sites.siteId, newt.siteId))
            .limit(1);
        lastExitNodeId = lastExitNode?.exitNodeId || null;
    }

    const exitNodesPayload = await Promise.all(
        exitNodesList.map(async (node) => {
            const weight = await calculateExitNodeWeight(
                node.exitNodeId,
                node.maxConnections
            );

            if (weight === null) {
                return null;
            }

            return {
                exitNodeId: node.exitNodeId,
                exitNodeName: node.name,
                endpoint: node.endpoint,
                weight,
                wasPreviouslyConnected: node.exitNodeId === lastExitNodeId
            };
        })
    );

    // filter out null values
    const filteredExitNodes = exitNodesPayload.filter((node) => node !== null);

    if (
        config.getRawConfig().gerbil.wg_preshared_keys === "when_supported" &&
        filteredExitNodes.length > 0
    ) {
        const kemKeys = await db
            .select({
                exitNodeId: exitNodes.exitNodeId,
                kemPublicKey: exitNodes.kemPublicKey
            })
            .from(exitNodes)
            .where(
                inArray(
                    exitNodes.exitNodeId,
                    filteredExitNodes.map((node) => node.exitNodeId)
                )
            );
        for (const node of filteredExitNodes) {
            const kemPublicKey = kemKeys.find(
                (k) => k.exitNodeId === node.exitNodeId
            )?.kemPublicKey;
            if (kemPublicKey) {
                Object.assign(node, { kemPublicKey });
            }
        }
    }

    return {
        message: {
            type: "newt/ping/exitNodes",
            data: {
                exitNodes: filteredExitNodes,
                chainId: chainId
            }
        },
        broadcast: false, // Send to all clients
        excludeSender: false // Include sender in broadcast
    };
};
