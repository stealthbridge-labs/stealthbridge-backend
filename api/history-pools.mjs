// /v1/history/pools: how many deposits each private pool has, from public
// chain data. `complete` is false while newer transactions wait to be counted.
import { POOLS, TESTNET } from "./_history/config.mjs";
import { CORS, json } from "./_history/protocol.mjs";
import { createNeonStore } from "./_history/store-neon.mjs";

export async function poolSizes({ store, pools = POOLS }) {
  const state = await store.state();
  if (!state) return null;
  const counts = new Map((await store.poolCounts(pools)).map((c) => [c.contractId, c]));
  return {
    asOf: new Date(state.updatedAt).toISOString(),
    pools: pools.map((contractId) => {
      const c = counts.get(contractId) ?? { deposits: 0, waiting: 0 };
      return { contractId, deposits: c.deposits, complete: state.ready && c.waiting === 0 };
    }),
  };
}

export async function GET() {
  try {
    const body = await poolSizes({ store: createNeonStore({ databaseUrl: process.env.DATABASE_URL, key: TESTNET.key }) });
    if (!body) return json(503, { code: "POOL_SIZES_UNAVAILABLE" });
    const res = json(200, body);
    res.headers.set("cache-control", "public, s-maxage=300");
    return res;
  } catch { return json(503, { code: "POOL_SIZES_UNAVAILABLE" }); }
}
export const OPTIONS = () => new Response(null, { status: 204, headers: { ...CORS, "cache-control": "no-store" } });
