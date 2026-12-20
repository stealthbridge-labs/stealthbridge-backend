-- How many deposits each private pool has (frontend #68). One row per pool
-- transaction in the history archive, saying only whether it moved tokens into
-- the pool. Public chain facts; no account and no amount is kept. Additive.
CREATE TABLE IF NOT EXISTS history_pool_transactions (
    tx_hash TEXT NOT NULL,
    contract_id TEXT NOT NULL,
    is_deposit BOOLEAN NOT NULL,
    PRIMARY KEY (contract_id, tx_hash)
);
