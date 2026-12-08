#!/usr/bin/env node
// Compares the lake decoder with the public RPC over a recent range both hold.
//   node test/live-compare.mjs [ledgers=200] [contractId ...]
import { Lake } from "../lake.mjs";
const RPC = process.env.RPC_URL ?? "https://soroban-testnet.stellar.org";
const [n = "200", ...ids] = process.argv.slice(2);
const contracts = ids.length ? ids : ["CAUNYGM7IKHPSSORJ2Z5WJMN27PWDTCXVLOWJIS4PVS7UXX3CF27O2QC", "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA"];
const call = async (method, params) => (await (await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) })).json()).result;
const health = await call("getHealth");
const end = health.latestLedger - 200; // the lake trails the network by a few minutes
const start = end - Number(n);
const lake = new Lake({ baseUrl: process.env.LAKE_URL ?? "https://aws-public-blockchain.s3.us-east-2.amazonaws.com/v1.1/stellar/ledgers/testnet/2025-12-18" });
await lake.init();
const fromRpc = [];
let cursor;
for (;;) {
  const r = await call("getEvents", { ...(cursor ? {} : { startLedger: start, endLedger: end }), filters: [{ type: "contract", contractIds: contracts }], pagination: { limit: 1000, ...(cursor ? { cursor } : {}) } });
  fromRpc.push(...r.events.filter((e) => e.ledger < end));
  if (!r.events.length || r.events.at(-1).ledger >= end || r.cursor === cursor) break;
  cursor = r.cursor;
}
const fromLake = [];
for (let s = start; s < end; s++) fromLake.push(...(await lake.events(s, contracts)));
const same = JSON.stringify(fromRpc) === JSON.stringify(fromLake);
console.log(`ledgers ${start}..${end - 1}: rpc ${fromRpc.length} events, lake ${fromLake.length}, identical: ${same}`);
process.exit(same ? 0 : 1);
