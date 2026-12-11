/**
 * `npm run db:migrate` — apply the hand-written SQL migrations in
 * ./migrations (the same runner the API uses on boot). Useful before a
 * manual backup/restore or to pre-create a database file.
 *
 * (The previous version used drizzle-kit's migrator, which expects a
 * `meta/_journal.json` this project never generates, so it always threw.)
 */
import { pathToFileURL } from "node:url";
import { closeDb, getDatabasePath, getDb } from "./index.js";
import { runSqlMigrations } from "./sqlmigrate.js";

export function runMigrations(): void {
  getDb(); // creates the parent directory if needed
  runSqlMigrations();
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runMigrations();
  console.log(`Migrations applied at ${getDatabasePath()}`);
  closeDb();
}
