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
            const columns = db
                .prepare(`PRAGMA table_info('exitNodes')`)
                .all() as { name: string }[];
            if (!columns.some((c) => c.name === "kemPublicKey")) {
                db.prepare(
                    `ALTER TABLE 'exitNodes' ADD 'kemPublicKey' text;`
                ).run();
            }
        })();

        console.log("Migrated database");
    } catch (e) {
        console.log("Failed to migrate db:", e);
        throw e;
    }

    console.log(`${version} migration complete`);
}
