import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { decodeLedgerEvents, eventId, ledgerCloseTime, ledgerKey, parseEventId } from "../lake.mjs";
import { createLakeRpc } from "../server.mjs";

const fixture = (n) => new URL(`./fixtures/${n}`, import.meta.url);
const USDC_POOL = "CAUNYGM7IKHPSSORJ2Z5WJMN27PWDTCXVLOWJIS4PVS7UXX3CF27O2QC";
const USDC_SAC = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
const rpcEvents = JSON.parse(readFileSync(fixture("6092073.rpc-events.json"), "utf8"));
const ledger = readFileSync(fixture("6092073.xdr.zst"));

test("a lake ledger decodes to exactly the events Stellar RPC returned for it", () => {
  const mine = decodeLedgerEvents(6092073, ledger, [USDC_POOL, USDC_SAC]);
  assert.equal(mine.length, rpcEvents.length);
  assert.deepEqual(mine, rpcEvents);
});

test("event ids round-trip, and match RPC's TOID layout", () => {
  for (const e of rpcEvents) {
    const p = parseEventId(e.id);
    assert.equal(p.ledger, e.ledger);
    assert.equal(eventId(p.ledger, p.tx, p.op, p.event), e.id);
  }
  assert.equal(parseEventId("nope"), null);
});

test("Galexie keys use the inverted-hex partition and file prefixes", () => {
  assert.equal(ledgerKey(6092073), "FFA339FF--6080000-6143999/FFA30AD6--6092073.xdr.zst");
});

/** A lake backed by the fixture for one ledger and empty ledgers around it. */
const fakeLake = (hits = new Set([6092073])) => ({
  calls: [],
  async events(seq, ids) { this.calls.push(seq); return hits.has(seq) ? decodeLedgerEvents(seq, ledger, ids) : []; },
});
const fakeRpc = (oldest, latest) => {
  const calls = [];
  const fetchImpl = async (_url, init) => {
    const body = JSON.parse(init.body); calls.push(body);
    if (body.method === "getHealth") return Response.json({ jsonrpc: "2.0", id: 1, result: { status: "healthy", oldestLedger: oldest, latestLedger: latest } });
    if (body.method === "getEvents") return Response.json({ jsonrpc: "2.0", id: 1, result: { events: [], cursor: "x", latestLedger: latest, oldestLedger: oldest } });
    return Response.json({ jsonrpc: "2.0", id: 1, result: { sequence: latest, closeTime: "1796716394" } });
  };
  return { calls, fetchImpl };
};
const params = (extra) => ({ filters: [{ type: "contract", contractIds: [USDC_POOL] }], pagination: { limit: 100 }, ...extra });

test("ranges older than the RPC window come from the lake, newer ones pass through", async () => {
  const lake = fakeLake(); const rpc = fakeRpc(6200000, 6300000);
  const app = createLakeRpc({ lake, rpcUrl: "http://rpc", floor: 6000000, fetchImpl: rpc.fetchImpl });
  const old = await app.handle({ jsonrpc: "2.0", id: 7, method: "getEvents", params: params({ startLedger: 6092070 }) });
  assert.equal(old.id, 7);
  assert.deepEqual(old.result.events.map((e) => e.id), rpcEvents.filter((e) => e.contractId === USDC_POOL).map((e) => e.id));
  assert.equal(old.result.oldestLedger, 6000000);
  assert.equal(rpc.calls.filter((c) => c.method === "getEvents").length, 0);
  const recent = await app.handle({ jsonrpc: "2.0", id: 8, method: "getEvents", params: params({ startLedger: 6250000 }) });
  assert.equal(recent.result.oldestLedger, 6000000);
  assert.equal(rpc.calls.filter((c) => c.method === "getEvents").length, 1);
});

test("pagination: a full page ends at its last event, the next page resumes after it", async () => {
  const lake = fakeLake(); const rpc = fakeRpc(6200000, 6300000);
  const app = createLakeRpc({ lake, rpcUrl: "http://rpc", floor: 6000000, fetchImpl: rpc.fetchImpl });
  const all = rpcEvents.filter((e) => e.contractId === USDC_POOL);
  const p1 = await app.getEvents(params({ startLedger: 6092073, pagination: { limit: 2 } }));
  assert.deepEqual(p1.result.events, all.slice(0, 2));
  assert.equal(p1.result.cursor, all[1].id);
  const p2 = await app.getEvents(params({ pagination: { limit: 100, cursor: p1.result.cursor } }));
  assert.deepEqual(p2.result.events, all.slice(2));
  // A short page ends at the first ledger not yet read, so the next request moves on.
  assert.equal(parseEventId(p2.result.cursor).ledger > 6092073, true);
});

test("refuses what it does not serve: no filters, topic filters, other methods, below the floor", async () => {
  const app = createLakeRpc({ lake: fakeLake(), rpcUrl: "http://rpc", floor: 6000000, fetchImpl: fakeRpc(6200000, 6300000).fetchImpl });
  assert.equal((await app.handle({ method: "getEvents", params: { startLedger: 6092073 } })).error.code, -32602);
  assert.equal((await app.handle({ method: "getEvents", params: params({ startLedger: 6092073, filters: [{ contractIds: [USDC_POOL], topics: [["*"]] }] }) })).error.code, -32602);
  assert.equal((await app.handle({ method: "sendTransaction", params: {} })).error.code, -32601);
  assert.equal((await app.handle({ method: "simulateTransaction", params: {} })).error.code, -32601);
  assert.equal((await app.handle({ method: "getEvents", params: params({ startLedger: 5999999 }) })).error.code, -32600);
});

test("a ledger missing from the lake is an error, never an empty answer", async () => {
  const lake = { async events() { return null; } };
  const app = createLakeRpc({ lake, rpcUrl: "http://rpc", floor: 6000000, fetchImpl: fakeRpc(6200000, 6300000).fetchImpl });
  const r = await app.handle({ method: "getEvents", params: params({ startLedger: 6092073 }) });
  assert.match(r.error.message, /not in the data lake/);
});

test("a slow lake returns a partial page within the time budget, with a cursor to resume", async () => {
  let t = 0;
  const lake = { async events() { t += 1000; return []; } };
  const app = createLakeRpc({ lake, rpcUrl: "http://rpc", floor: 6000000, fetchImpl: fakeRpc(6200000, 6300000).fetchImpl, now: () => t, budgetMs: 5000 });
  const r = await app.getEvents(params({ startLedger: 6092000 }));
  const resume = parseEventId(r.result.cursor).ledger;
  assert.ok(resume > 6092000 && resume < 6092000 + 2000, `resumes at ${resume}`);
});

test("accepts the bootnode's match-everything topic filter", async () => {
  const app = createLakeRpc({ lake: fakeLake(), rpcUrl: "http://rpc", floor: 6000000, fetchImpl: fakeRpc(6200000, 6300000).fetchImpl });
  const r = await app.handle({ method: "getEvents", params: params({ startLedger: 6092073, filters: [{ type: "contract", topics: [["**"]], contractIds: [USDC_POOL] }] }) });
  assert.equal(r.error, undefined);
  assert.ok(r.result.events.length > 0);
});

test("responses carry the close-time fields the bootnode requires", async () => {
  const lake = { ...fakeLake(), async closeTime() { return "1796000000"; } };
  const app = createLakeRpc({ lake, rpcUrl: "http://rpc", floor: 6000000, fetchImpl: fakeRpc(6200000, 6300000).fetchImpl });
  for (const startLedger of [6092073, 6250000]) {
    const r = await app.handle({ method: "getEvents", params: params({ startLedger }) });
    assert.equal(r.result.oldestLedgerCloseTime, "1796000000", `oldest at ${startLedger}`);
  }
  const old = await app.handle({ method: "getEvents", params: params({ startLedger: 6092073 }) });
  assert.equal(old.result.latestLedgerCloseTime, "1796716394");
  // The fixture ledger's close time matches its events' ledgerClosedAt.
  assert.equal(new Date(Number(ledgerCloseTime(ledger)) * 1000).toISOString().replace(".000Z", "Z"), rpcEvents[0].ledgerClosedAt);
});
