import { db, newts, sites } from "@server/db";
import { sendToClient } from "#dynamic/routers/ws";
import logger from "@server/logger";
import { eq } from "drizzle-orm";

/**
 * Makes every Newt tunnelling through the exit node fetch the exit nodes and
 * register again. Used when the exit node's Gerbil comes back with a new KEM
 * key, so the Newts' preshared keys are renegotiated right away instead of
 * after their ping monitor gives up on the tunnel.
 */
export async function reconnectNewtsOnExitNode(exitNodeId: number) {
    const rows = await db
        .select({ newtId: newts.newtId })
        .from(newts)
        .innerJoin(sites, eq(newts.siteId, sites.siteId))
        .where(eq(sites.exitNodeId, exitNodeId));

    logger.info(
        `Asking ${rows.length} newt(s) on exit node ${exitNodeId} to reconnect`
    );

    await Promise.all(
        rows.map(({ newtId }) =>
            sendToClient(newtId, { type: "newt/wg/reconnect", data: {} }).catch(
                (error) =>
                    logger.warn(
                        `Failed to ask newt ${newtId} to reconnect: ${error}`
                    )
            )
        )
    );
}
