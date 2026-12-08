// Contract events from the public Stellar ledger data lake (Galexie format,
// AWS Open Data `aws-public-blockchain/v1.1/stellar/ledgers/<network>`), in
// exactly the shape Stellar RPC's getEvents returns. Public chain data only.
import { zstdDecompressSync } from "node:zlib";
import { StrKey, xdr } from "@stellar/stellar-sdk";

/** Galexie object key for one ledger (ledgersPerBatch 1, batchesPerPartition from the lake's .config.json). */
export function ledgerKey(seq, batchesPerPartition = 64000) {
  const hex = (n) => (0xffffffff - n).toString(16).toUpperCase().padStart(8, "0");
  const start = Math.floor(seq / batchesPerPartition) * batchesPerPartition;
  const end = start + batchesPerPartition - 1;
  return `${hex(start)}--${start}-${end}/${hex(seq)}--${seq}.xdr.zst`;
}

/** Stellar RPC event id: 19-digit TOID (ledger<<32 | tx<<12 | op), dash, 10-digit event index. */
export function eventId(ledger, tx, op, event) {
  const toid = (BigInt(ledger) << 32n) | (BigInt(tx) << 12n) | BigInt(op);
  return `${toid.toString().padStart(19, "0")}-${String(event).padStart(10, "0")}`;
}

/** Parses an RPC event id back into its parts (for cursors). */
export function parseEventId(id) {
  const m = /^(\d{19})-(\d{10})$/.exec(id ?? "");
  if (!m) return null;
  const toid = BigInt(m[1]);
  return { ledger: Number(toid >> 32n), tx: Number((toid >> 12n) & 0xfffffn), op: Number(toid & 0xfffn), event: Number(m[2]) };
}

/**
 * Operation-level contract events of one ledger, in apply order, as RPC would
 * index them (transaction index is 1-based apply order; fee and other
 * transaction-level events are not contract events of the requested contracts).
 */
/** Ledger close time (unix seconds, as a string like RPC's *CloseTime fields). */
export function ledgerCloseTime(compressed) {
  const batch = xdr.LedgerCloseMetaBatch.fromXDR(zstdDecompressSync(compressed));
  const lcm = batch.ledgerCloseMetas[0];
  const ct = (lcm.v2 ?? lcm.v1).ledgerHeader.header.scpValue.closeTime;
  return String(BigInt(String(ct?.value ?? ct)));
}

export function decodeLedgerEvents(seq, compressed, contractIds) {
  const batch = xdr.LedgerCloseMetaBatch.fromXDR(zstdDecompressSync(compressed));
  const wanted = contractIds ? new Set(contractIds) : null;
  const out = [];
  for (const lcm of batch.ledgerCloseMetas) {
    const v = lcm.v2 ?? lcm.v1;
    if (!v) throw new Error(`ledger ${seq}: unsupported LedgerCloseMeta ${lcm.type}`);
    const ct = v.ledgerHeader.header.scpValue.closeTime;
    const ledgerClosedAt = new Date(Number(BigInt(String(ct?.value ?? ct))) * 1000).toISOString().replace(".000Z", "Z");
    v.txProcessing.forEach((tp, i) => {
      const meta = tp.txApplyProcessing.v4;
      if (!meta) return; // events before protocol 23 live elsewhere; this network era is all v4
      const txHash = tp.result.transactionHash.toXDR("hex");
      meta.operations.forEach((op, opIndex) => {
        op.events.forEach((ev, evIndex) => {
          if (ev.type.name !== "contract" || !ev.contractId) return;
          const contractId = StrKey.encodeContract(Buffer.from(ev.contractId.toXDR("hex"), "hex"));
          if (wanted && !wanted.has(contractId)) return;
          const body = ev.body.v0;
          out.push({
            type: "contract", ledger: seq, ledgerClosedAt, contractId,
            id: eventId(seq, i + 1, opIndex, evIndex), operationIndex: opIndex, transactionIndex: i + 1,
            txHash, topic: body.topics.map((t) => t.toXDR("base64")), value: body.data.toXDR("base64"),
          });
        });
      });
    });
  }
  return out;
}

/** fetch with retries for network errors and 5xx/429 (1 s, 2 s, 4 s). */
export async function fetchRetry(fetchImpl, url, init, tries = 4) {
  for (let i = 0; ; i++) {
    try {
      const r = await fetchImpl(url, init);
      if ((r.status >= 500 || r.status === 429) && i < tries - 1) throw new Error(`HTTP ${r.status}`);
      return r;
    } catch (e) {
      if (i >= tries - 1) throw e;
      await new Promise((ok) => setTimeout(ok, 1000 * 2 ** i));
    }
  }
}

/** Reads ledgers from a data lake over HTTPS, with a small in-memory cache. */
export class Lake {
  constructor({ baseUrl, fetchImpl = fetch, cacheSize = 4096 }) {
    this.baseUrl = baseUrl.replace(/\/$/, "");
    this.fetch = fetchImpl;
    this.cache = new Map();
    this.cacheSize = cacheSize;
    this.config = null;
  }
  async init() {
    const r = await fetchRetry(this.fetch, `${this.baseUrl}/.config.json`);
    if (!r.ok) throw new Error(`lake config: HTTP ${r.status}`);
    this.config = await r.json();
    if (this.config.compression !== "zstd" || this.config.ledgersPerBatch !== 1) throw new Error("lake: only zstd, one ledger per file");
    return this.config;
  }
  /** Close time of one ledger (unix seconds string), or null if the lake does not have it. */
  async closeTime(seq) {
    const r = await fetchRetry(this.fetch, `${this.baseUrl}/${ledgerKey(seq, this.config.batchesPerPartition)}`);
    if (r.status === 404) return null;
    if (!r.ok) throw new Error(`lake ledger ${seq}: HTTP ${r.status}`);
    return ledgerCloseTime(Buffer.from(await r.arrayBuffer()));
  }
  async events(seq, contractIds) {
    let all = this.cache.get(seq);
    if (!all) {
      const r = await fetchRetry(this.fetch, `${this.baseUrl}/${ledgerKey(seq, this.config.batchesPerPartition)}`);
      if (r.status === 404) return null; // not in the lake (yet)
      if (!r.ok) throw new Error(`lake ledger ${seq}: HTTP ${r.status}`);
      all = decodeLedgerEvents(seq, Buffer.from(await r.arrayBuffer()));
      this.cache.set(seq, all);
      if (this.cache.size > this.cacheSize) this.cache.delete(this.cache.keys().next().value);
    }
    return contractIds ? all.filter((e) => contractIds.includes(e.contractId)) : all;
  }
}
