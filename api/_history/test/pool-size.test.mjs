import test from "node:test";
import assert from "node:assert/strict";
import { classifyPoolTransactions, movedInto } from "../pool-size.mjs";
import { poolSizes } from "../../history-pools.mjs";

const page = (...changes) => ({ _embedded: { records: [{ asset_balance_changes: changes }] } });

test("a deposit moves tokens into the pool; a withdrawal or a private payment doesn't", () => {
  assert.equal(movedInto("CPOOL", page({ type: "transfer", from: "GA", to: "CPOOL" })), true);
  assert.equal(movedInto("CPOOL", page({ type: "transfer", from: "CPOOL", to: "GA" })), false);
  assert.equal(movedInto("CPOOL", { _embedded: { records: [{ asset_balance_changes: null }] } }), false);
  assert.throws(() => movedInto("CPOOL", {}));
});

test("every transaction is looked up once, and a failed lookup saves nothing", async () => {
  const saved = [];
  let queue = [{ contractId: "CPOOL", txHash: "a" }, { contractId: "CPOOL", txHash: "b" }];
  const store = { unclassified: async () => queue, saveClassified: async (rows) => { saved.push(...rows); queue = []; } };
  const answer = (ok) => async (url) => ({ ok, status: ok ? 200 : 503, json: async () => page({ type: "transfer", from: "GA", to: url.includes("/a/") ? "CPOOL" : "GB" }) });
  await assert.rejects(classifyPoolTransactions({ store, pools: ["CPOOL"], deadline: Infinity, fetchImpl: answer(false) }));
  assert.deepEqual(saved, []);
  assert.equal(await classifyPoolTransactions({ store, pools: ["CPOOL"], deadline: Infinity, fetchImpl: answer(true) }), 2);
  assert.deepEqual(saved.map((r) => r.isDeposit), [true, false]);
});

test("a count is complete only when nothing waits and the archive is ready", async () => {
  const store = (ready, waiting) => ({ state: async () => ({ ready, updatedAt: 0 }), poolCounts: async () => [{ contractId: "A", deposits: 3, waiting }] });
  assert.deepEqual((await poolSizes({ store: store(true, 0), pools: ["A", "B"] })).pools, [{ contractId: "A", deposits: 3, complete: true }, { contractId: "B", deposits: 0, complete: true }]);
  assert.equal((await poolSizes({ store: store(true, 1), pools: ["A"] })).pools[0].complete, false);
  assert.equal((await poolSizes({ store: store(false, 0), pools: ["A"] })).pools[0].complete, false);
});
