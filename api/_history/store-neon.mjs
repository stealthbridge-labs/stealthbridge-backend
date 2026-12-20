// Postgres archive (Neon over HTTPS). Tables: migrations/202612130001_history_archive.sql.
import { neon } from "@neondatabase/serverless";

const toState = (r) => r && {
  startLedger: r.start_ledger,
  archivedThrough: r.archived_through,
  ready: r.ready,
  rpcOldest: r.rpc_oldest,
  rpcLatest: r.rpc_latest,
  updatedAt: new Date(r.updated_at).getTime(),
};

export function createNeonStore({ databaseUrl, key }) {
  if (!databaseUrl) throw new Error("DATABASE_URL is not configured");
  const sql = neon(databaseUrl);
  const q = (text, params) => sql.query(text, params);
  return {
    async state() {
      const rows = await q("SELECT start_ledger, archived_through, ready, rpc_oldest, rpc_latest, updated_at FROM history_archive_state WHERE deployment_key = $1", [key]);
      return toState(rows[0]) ?? null;
    },
    async pageFromLedger(ids, start, cutoff, limit) {
      const rows = await q(
        "SELECT event FROM history_archive_events WHERE contract_id = ANY($1::text[]) AND ledger >= $2::integer AND ledger < $3::integer ORDER BY id LIMIT $4::integer",
        [ids, start, cutoff, limit]);
      return rows.map((r) => r.event);
    },
    async pageAfterCursor(ids, cursor, cutoff, limit) {
      // Event ids sort in chain order, so `id > cursor` is upstream's
      // `(ledger, id) > (cursor ledger, cursor)`.
      const rows = await q(
        `WITH c AS (SELECT ledger FROM history_archive_events WHERE id = $2::text)
         SELECT c.ledger AS cursor_ledger, e.event FROM c LEFT JOIN LATERAL (
           SELECT event FROM history_archive_events
           WHERE contract_id = ANY($1::text[]) AND id > $2::text AND ledger < $3::integer ORDER BY id LIMIT $4::integer
         ) e ON true`,
        [ids, cursor, cutoff, limit]);
      if (!rows.length) return { cursorLedger: null, events: [] };
      return { cursorLedger: rows[0].cursor_ledger, events: rows.filter((r) => r.event).map((r) => r.event) };
    },
    async init(startLedger) {
      await q(
        `INSERT INTO history_archive_state (deployment_key, start_ledger, archived_through)
         VALUES ($1::text, $2::integer, $2::integer - 1) ON CONFLICT (deployment_key) DO NOTHING`,
        [key, startLedger]);
      return this.state();
    },
    async insertEvents(events) {
      if (!events.length) return 0;
      const rows = await q(
        `INSERT INTO history_archive_events (id, contract_id, ledger, event)
         SELECT e->>'id', e->>'contractId', (e->>'ledger')::integer, e FROM jsonb_array_elements($1::jsonb) AS e
         ON CONFLICT (id) DO NOTHING RETURNING id`,
        [JSON.stringify(events)]);
      return rows.length;
    },
    /** Pool transactions in the archive that nobody has looked up yet, oldest first. */
    async unclassified(pools, limit) {
      const rows = await q(
        `SELECT e.contract_id, e.event->>'txHash' AS tx_hash FROM history_archive_events e
         WHERE e.contract_id = ANY($1::text[]) AND NOT EXISTS (
           SELECT 1 FROM history_pool_transactions t WHERE t.contract_id = e.contract_id AND t.tx_hash = e.event->>'txHash')
         GROUP BY 1, 2 ORDER BY min(e.id) LIMIT $2::integer`,
        [pools, limit]);
      return rows.map((r) => ({ contractId: r.contract_id, txHash: r.tx_hash }));
    },
    async saveClassified(rows) {
      await q(
        `INSERT INTO history_pool_transactions (contract_id, tx_hash, is_deposit)
         SELECT r->>'contractId', r->>'txHash', (r->>'isDeposit')::boolean FROM jsonb_array_elements($1::jsonb) AS r
         ON CONFLICT DO NOTHING`,
        [JSON.stringify(rows)]);
    },
    async poolCounts(pools) {
      const rows = await q(
        `SELECT e.contract_id, count(DISTINCT e.tx) FILTER (WHERE t.is_deposit)::integer AS deposits,
                count(DISTINCT e.tx) FILTER (WHERE t.tx_hash IS NULL)::integer AS waiting
         FROM (SELECT contract_id, event->>'txHash' AS tx FROM history_archive_events WHERE contract_id = ANY($1::text[]) GROUP BY 1, 2) e
         LEFT JOIN history_pool_transactions t ON t.contract_id = e.contract_id AND t.tx_hash = e.tx
         GROUP BY 1`,
        [pools]);
      return rows.map((r) => ({ contractId: r.contract_id, deposits: r.deposits, waiting: r.waiting }));
    },
    /** Advances the checkpoint; concurrent runs each cover a contiguous range from a valid checkpoint, so the maximum stays gapless. */
    async advance({ archivedThrough, rpcOldest, rpcLatest, ready }) {
      await q(
        `UPDATE history_archive_state SET archived_through = GREATEST(archived_through, $2::integer),
           rpc_oldest = $3::integer, rpc_latest = $4::integer, ready = ready OR $5::boolean, updated_at = now()
         WHERE deployment_key = $1::text`,
        [key, archivedThrough, rpcOldest, rpcLatest, ready]);
    },
  };
}
