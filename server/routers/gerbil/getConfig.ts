import { Request, Response, NextFunction } from "express";
import { z } from "zod";
import { sites, exitNodes, ExitNode, clients } from "@server/db";
import { db } from "@server/db";
import { eq, isNotNull, and } from "drizzle-orm";
import HttpCode from "@server/types/HttpCode";
import createHttpError from "http-errors";
import logger from "@server/logger";
import config from "@server/lib/config";
import { fromError } from "zod-validation-error";
import { getAllowedIps } from "../target/helpers";
import { createExitNode } from "#dynamic/routers/gerbil/createExitNode";
import { markExitNodeCheckedIn } from "@server/lib/exitNodes";
import { sitePresharedKey } from "./peers";
import { redactPresharedKeys } from "@server/lib/wgPresharedKey";

// Define Zod schema for request validation
const getConfigSchema = z.object({
    publicKey: z.string(),
    reachableAt: z.string().optional(),
    supportsPresharedKey: z.boolean().optional()
});

export type GetConfigResponse = {
    listenPort: number;
    relayPort: number;
    ipAddress: string;
    peers: {
        publicKey: string | null;
        allowedIps: string[];
        presharedKey?: string;
    }[];
};

export async function getConfig(
    req: Request,
    res: Response,
    next: NextFunction
): Promise<any> {
    try {
        // Validate request parameters
        const parsedParams = getConfigSchema.safeParse(req.body);
        if (!parsedParams.success) {
            return next(
                createHttpError(
                    HttpCode.BAD_REQUEST,
                    fromError(parsedParams.error).toString()
                )
            );
        }

        const { publicKey, reachableAt, supportsPresharedKey } =
            parsedParams.data;

        if (!publicKey) {
            return next(
                createHttpError(HttpCode.BAD_REQUEST, "publicKey is required")
            );
        }

        // clean up the public key - keep only valid base64 characters (A-Z, a-z, 0-9, +, /, =)
        const cleanedPublicKey = publicKey.replace(/[^A-Za-z0-9+/=]/g, "");

        const createdExitNode = await createExitNode(
            cleanedPublicKey,
            reachableAt
        );

        if (!createdExitNode) {
            return next(
                createHttpError(
                    HttpCode.INTERNAL_SERVER_ERROR,
                    "Failed to create exit node"
                )
            );
        }

        const [exitNode] = await db
            .update(exitNodes)
            .set({ wgPskCapable: supportsPresharedKey === true })
            .where(eq(exitNodes.exitNodeId, createdExitNode.exitNodeId))
            .returning();

        markExitNodeCheckedIn(exitNode.exitNodeId);

        const configResponse = await generateGerbilConfig(exitNode);

        logger.debug("Sending config: ", redactPresharedKeys(configResponse));

        return res.status(HttpCode.OK).send(configResponse);
    } catch (error) {
        logger.error(error);
        return next(
            createHttpError(
                HttpCode.INTERNAL_SERVER_ERROR,
                "An error occurred..."
            )
        );
    }
}

export async function generateGerbilConfig(exitNode: ExitNode) {
    const sitesRes = await db
        .select()
        .from(sites)
        .where(
            and(
                eq(sites.exitNodeId, exitNode.exitNodeId),
                isNotNull(sites.pubKey),
                isNotNull(sites.exitNodeSubnet)
            )
        );

    const clientsRes = await db
        .select()
        .from(clients)
        .where(
            and(
                eq(clients.exitNodeId, exitNode.exitNodeId),
                isNotNull(clients.pubKey),
                isNotNull(clients.exitNodeSubnet)
            )
        );

    let peers: GetConfigResponse["peers"] = [];

    const sitePeers = await Promise.all(
        sitesRes.map(async (site) => {
            if (site.type === "wireguard") {
                return {
                    publicKey: site.pubKey,
                    allowedIps: await getAllowedIps(site.siteId)
                };
            } else if (site.type === "newt") {
                return {
                    publicKey: site.pubKey,
                    allowedIps: [site.exitNodeSubnet!],
                    presharedKey: sitePresharedKey(site, exitNode)
                };
            }
            return {
                publicKey: null,
                allowedIps: []
            };
        })
    );

    const clientPeers = clientsRes.map((client) => {
        return {
            publicKey: client.pubKey,
            allowedIps: [client.exitNodeSubnet!]
        };
    });

    peers = [...sitePeers, ...clientPeers];

    const configResponse: GetConfigResponse = {
        listenPort: exitNode.listenPort || 51820,
        relayPort: exitNode.relayPort || 21820,
        ipAddress: exitNode.address,
        peers
    };

    return configResponse;
}
