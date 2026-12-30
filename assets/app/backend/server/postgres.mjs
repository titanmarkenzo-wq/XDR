import "dotenv/config";
import fs from "node:fs";
import pg from "pg";

const { Pool } = pg;
const connectionString = process.env.DATABASE_URL?.trim();
const databaseSsl = process.env.DATABASE_SSL === "true"
  ? {
      rejectUnauthorized: process.env.DATABASE_SSL_REJECT_UNAUTHORIZED !== "false",
      ...(process.env.DATABASE_CA_FILE?.trim()
        ? { ca: fs.readFileSync(process.env.DATABASE_CA_FILE.trim()) }
        : {}),
    }
  : undefined;
const pool = connectionString
  ? new Pool({
      connectionString,
      max: Number(process.env.DATABASE_POOL_MAX || 10),
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: Number(process.env.DATABASE_CONNECT_TIMEOUT_MS || 5_000),
      ssl: databaseSsl,
    })
  : null;

let writeQueue = Promise.resolve();

export const postgresEnabled = Boolean(pool);

export async function queryPostgres(text, values = []) {
  if (!pool) return null;
  return pool.query(text, values);
}

export async function loadPostgresState() {
  if (!pool) return null;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS runtime_state (
      state_key text PRIMARY KEY,
      payload jsonb NOT NULL,
      updated_at timestamptz NOT NULL DEFAULT now()
    )
  `);
  const result = await pool.query(
    "SELECT payload FROM runtime_state WHERE state_key = $1",
    ["xdr"],
  );
  return result.rows[0]?.payload ?? null;
}

export function savePostgresState(payload) {
  if (!pool) return;
  writeQueue = writeQueue
    .catch(() => undefined)
    .then(() =>
      pool.query(
        `INSERT INTO runtime_state (state_key, payload, updated_at)
         VALUES ($1, $2::jsonb, now())
         ON CONFLICT (state_key)
         DO UPDATE SET payload = EXCLUDED.payload, updated_at = now()`,
        ["xdr", JSON.stringify(payload)],
      ),
    )
    .catch((error) => console.error("PostgreSQL state write failed:", error.message));
}

export async function flushPostgresWrites() {
  await writeQueue;
}

export async function closePostgres() {
  await pool?.end();
}
