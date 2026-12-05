import { APP_PATH } from "@server/lib/consts";
import Database from "better-sqlite3";
import path from "path";

const version = "1.27.2-dephekt.1";

export default async function migration() {
    console.log(`Running setup script ${version}...`);

    const location = path.join(APP_PATH, "db", "db.sqlite");
    const db = new Database(location);

    try {
        db.transaction(() => {
            for (const table of ["sites", "exitNodes"]) {
                const columns = db
                    .prepare(`PRAGMA table_info('${table}')`)
                    .all() as { name: string }[];
                if (!columns.some((c) => c.name === "wgPskCapable")) {
                    db.prepare(
                        `ALTER TABLE '${table}' ADD 'wgPskCapable' integer DEFAULT false NOT NULL;`
                    ).run();
                }
            }
        })();

        console.log("Migrated database");
    } catch (e) {
        console.log("Failed to migrate db:", e);
        throw e;
    }

    console.log(`${version} migration complete`);
}
