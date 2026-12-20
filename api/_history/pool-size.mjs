// How many deposits each pool has: the honest measure of how many payments a
// payment hides among. Pool events don't say what a transaction was, so each
// archived pool transaction is looked up once on Horizon: it is a deposit when
// tokens moved into the pool. Only that yes or no is stored.
export const HORIZON_URL = "https://horizon-testnet.stellar.org";
const PARALLEL = 8;

/** Whether the transaction's operations moved tokens to `pool`. Throws when the answer isn't a complete Horizon page. */
export function movedInto(pool, body) {
  const records = body?._embedded?.records;
  if (!Array.isArray(records) || !records.length) throw new Error("incomplete Horizon answer");
  return records.some((op) => (op.asset_balance_changes ?? []).some((c) => c.type === "transfer" && c.to === pool));
}

/** Classifies archived pool transactions that aren't yet. Stops at the deadline; the next run continues. */
export async function classifyPoolTransactions({ store, pools, deadline, horizonUrl = HORIZON_URL, fetchImpl = fetch, now = Date.now }) {
  let done = 0;
  while (now() < deadline) {
    const todo = await store.unclassified(pools, PARALLEL);
    if (!todo.length) break;
    const rows = await Promise.all(todo.map(async ({ contractId, txHash }) => {
      const res = await fetchImpl(`${horizonUrl}/transactions/${txHash}/operations?limit=100`, { signal: AbortSignal.timeout(15_000) });
      if (!res.ok) throw new Error(`Horizon: HTTP ${res.status}`);
      return { contractId, txHash, isDeposit: movedInto(contractId, await res.json()) };
    }));
    await store.saveClassified(rows);
    done += rows.length;
  }
  return done;
}
