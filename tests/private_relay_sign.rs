//! POST /v1/relay/private/sign against a mock Stellar RPC and PostgreSQL: what
//! is simulated before signing, and that the limits hold in parallel.
use axum::{routing::post, serve, Json, Router};
use reqwest::Client;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use stealthbridge_backend::{
    private_relay::{admit_account_relay, channel_address, channel_key, MAX_FEE, PRIVATE_POOLS},
    relayer::{b64, relayer_key, TESTNET_PASSPHRASE},
    server::{router, AppState},
};
use stellar_xdr::{
    AccountId, ContractId, Hash, HostFunction, Int256Parts, InvokeContractArgs,
    InvokeHostFunctionOp, LedgerFootprint, Limits, Memo, MuxedAccount, Operation, OperationBody,
    Preconditions, PublicKey, ScAddress, ScMap, ScMapEntry, ScSymbol, ScVal, SequenceNumber,
    SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
    SorobanCredentials, SorobanResources, SorobanTransactionData, SorobanTransactionDataExt,
    Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, WriteXdr,
};

const SECRET: &[u8] = b"isolated-ci-private-relay-sign-secret-32-b";
const LEASE: &str = "a-lease-token-of-this-test";
const FEE: u32 = 300_000;
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn simulated() -> Value {
    let data = SorobanTransactionData {
        ext: SorobanTransactionDataExt::V0,
        resources: SorobanResources {
            footprint: LedgerFootprint {
                read_only: vec![].try_into().unwrap(),
                read_write: vec![].try_into().unwrap(),
            },
            instructions: 1,
            disk_read_bytes: 0,
            write_bytes: 0,
        },
        resource_fee: 280_000,
    };
    json!({ "minResourceFee": "280000", "latestLedger": 1,
            "transactionData": b64(&data.to_xdr(Limits::none()).unwrap()) })
}

struct Ci {
    db: PgPool,
    base: String,
    channel: [u8; 32],
    address: String,
    /// What `simulateTransaction` answers; null: an RPC error.
    simulation: Arc<Mutex<Value>>,
    simulations: Arc<AtomicUsize>,
}

impl Ci {
    /// One leased channel, no jobs, and a daily budget in stroops.
    async fn start(budget: i64) -> Self {
        let simulation = Arc::new(Mutex::new(simulated()));
        let simulations = Arc::new(AtomicUsize::new(0));
        let (answer, count) = (simulation.clone(), simulations.clone());
        let rpc = Router::new().route(
            "/rpc",
            post(move |Json(req): Json<Value>| {
                let result = match req["method"].as_str() {
                    Some("getNetwork") => json!({ "passphrase": TESTNET_PASSPHRASE }),
                    Some("simulateTransaction") => {
                        count.fetch_add(1, Ordering::SeqCst);
                        answer.lock().unwrap().clone()
                    }
                    _ => Value::Null,
                };
                let mut body = json!({ "jsonrpc": "2.0", "id": "stealthbridge-observer" });
                if result.is_null() {
                    body["error"] = json!({ "code": -32603, "message": "unavailable" });
                } else {
                    body["result"] = result;
                }
                async move { Json(body) }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rpc_url = format!("http://{}/rpc", l.local_addr().unwrap());
        tokio::spawn(async move { serve(l, rpc).await.unwrap() });

        let db = PgPool::connect(&std::env::var("DATABASE_URL").expect("CI PostgreSQL"))
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        sqlx::query("TRUNCATE private_relay_jobs, private_relay_leases")
            .execute(&db)
            .await
            .unwrap();
        let secret =
            stellar_strkey::Unredacted(&stellar_strkey::ed25519::PrivateKey([7u8; 32])).to_string();
        let key = channel_key(&relayer_key(secret.as_str()).unwrap(), 0);
        let address = channel_address(&key);
        sqlx::query("INSERT INTO private_relay_leases (channel, lease_token, session_hash, leased_until) VALUES ($1, $2, $3, now() + interval '5 minutes')")
            .bind(&address)
            .bind(LEASE)
            .bind(hex::encode(Sha256::digest(format!("private-relay-lease\n{LEASE}"))))
            .execute(&db)
            .await
            .unwrap();
        for (name, value) in [
            ("STEALTHBRIDGE_ALLOW_LOCAL_NETWORK", "true"),
            ("STELLAR_RPC_URL", rpc_url.as_str()),
            ("STEALTHBRIDGE_RELAYER_SECRET", secret.as_str()),
            (
                "STEALTHBRIDGE_PRIVATE_RELAY_DAILY_BUDGET",
                &budget.to_string(),
            ),
        ] {
            std::env::set_var(name, value);
        }
        let app = router(AppState::from_env().await.unwrap());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { serve(l, app).await.unwrap() });
        Self {
            db,
            base,
            channel: key.verifying_key().to_bytes(),
            address,
            simulation,
            simulations,
        }
    }

    /// A hidden-sender transfer, unsigned, as upstream's client hands it over.
    fn transaction(&self, seq: i64, fee: u32) -> String {
        let sender = ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
            self.channel,
        ))));
        let ext_data = ScVal::Map(Some(ScMap(
            vec![ScMapEntry {
                key: ScVal::Symbol(ScSymbol("ext_amount".try_into().unwrap())),
                val: ScVal::I256(Int256Parts {
                    hi_hi: 0,
                    hi_lo: 0,
                    lo_hi: 0,
                    lo_lo: 0,
                }),
            }]
            .try_into()
            .unwrap(),
        )));
        let pool = stellar_strkey::Contract::from_string(PRIVATE_POOLS[0]).unwrap();
        let call = InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash(pool.0))),
            function_name: ScSymbol("transact".try_into().unwrap()),
            args: vec![ScVal::Void, ext_data, ScVal::Address(sender)]
                .try_into()
                .unwrap(),
        };
        let auth = SorobanAuthorizationEntry {
            credentials: SorobanCredentials::SourceAccount,
            root_invocation: SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(call.clone()),
                sub_invocations: vec![].try_into().unwrap(),
            },
        };
        let tx = Transaction {
            source_account: MuxedAccount::Ed25519(Uint256(self.channel)),
            fee,
            seq_num: SequenceNumber(seq),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                    host_function: HostFunction::InvokeContract(call),
                    auth: vec![auth].try_into().unwrap(),
                }),
            }]
            .try_into()
            .unwrap(),
            ext: TransactionExt::V0,
        };
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: vec![].try_into().unwrap(),
        });
        b64(&envelope.to_xdr(Limits::none()).unwrap())
    }

    async fn sign(&self, seq: i64, fee: u32) -> (u16, Value) {
        let res = Client::new()
            .post(format!("{}/v1/relay/private/sign", self.base))
            .json(&json!({
                "channel": self.address, "leaseToken": LEASE,
                "idempotencyKey": format!("{seq}-{fee}"), "transaction": self.transaction(seq, fee),
            }))
            .send()
            .await
            .unwrap();
        (res.status().as_u16(), res.json().await.unwrap())
    }

    async fn jobs(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM private_relay_jobs")
            .fetch_one(&self.db)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn only_a_transaction_that_simulates_for_its_fee_is_signed_and_counted() {
    let _guard = ONE_AT_A_TIME.lock().await;
    let ci = Ci::start(10_000_000_000).await;

    *ci.simulation.lock().unwrap() = json!({ "error": "HostError: Error(Contract, #7)" });
    let (status, body) = ci.sign(1, FEE).await;
    assert_eq!(
        (status, &body["error"]),
        (403, &json!("SIMULATION_REJECTED"))
    );
    *ci.simulation.lock().unwrap() = Value::Null;
    let (status, body) = ci.sign(1, FEE).await;
    assert_eq!((status, &body["error"]), (503, &json!("RELAY_UNAVAILABLE")));
    *ci.simulation.lock().unwrap() = simulated();
    let (status, body) = ci.sign(1, MAX_FEE).await;
    assert_eq!((status, &body["error"]), (403, &json!("FEE_TOO_HIGH")));
    assert_eq!(ci.jobs().await, 0, "a refusal charges nothing");

    let (status, signed) = ci.sign(1, FEE).await;
    assert_eq!(status, 200, "{signed}");
    assert_eq!(ci.jobs().await, 1);
    // A retry is signed again without another simulation: by now it may have
    // landed, and would no longer simulate.
    let before = ci.simulations.load(Ordering::SeqCst);
    assert_eq!(ci.sign(1, FEE).await, (200, signed));
    assert_eq!(ci.simulations.load(Ordering::SeqCst), before);
    assert_eq!(ci.jobs().await, 1);

    // A higher declared fee doesn't use up more of the budget than it would cost.
    let (status, body) = ci.sign(2, 430_000).await;
    assert_eq!(status, 200, "{body}");
    let counted: i64 = sqlx::query_scalar("SELECT max(fee) FROM private_relay_jobs")
        .fetch_one(&ci.db)
        .await
        .unwrap();
    assert_eq!(counted, 380_000);
}

#[tokio::test]
async fn parallel_requests_stay_within_a_budget_of_each_relays_own() {
    let _guard = ONE_AT_A_TIME.lock().await;
    let ci = Ci::start(3 * i64::from(FEE)).await;
    let admit = |i: usize| {
        let db = ci.db.clone();
        async move {
            let token = format!("token-{i}");
            admit_account_relay(&db, SECRET, &token, &format!("{i:064x}"), FEE.into()).await
        }
    };
    let tasks: Vec<_> = (0..10).map(|i| tokio::spawn(admit(i))).collect();
    let mut admitted = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(()) => admitted += 1,
            Err(code) => assert_eq!(code, "DAILY_BUDGET_EXHAUSTED"),
        }
    }
    assert_eq!(admitted, 3);

    // The account relay's budget is gone; the hidden-sender relay's is whole.
    let ci = Arc::new(ci);
    let tasks: Vec<_> = (1..=8)
        .map(|seq| {
            let ci = ci.clone();
            tokio::spawn(async move { ci.sign(seq, FEE).await })
        })
        .collect();
    let mut signed = 0;
    for t in tasks {
        let (status, body) = t.await.unwrap();
        match status {
            200 => signed += 1,
            _ => assert_eq!(body["error"], "DAILY_BUDGET_EXHAUSTED"),
        }
    }
    assert_eq!(signed, 3);

    // And the other way round.
    sqlx::query("DELETE FROM private_relay_jobs WHERE channel = 'account-relay'")
        .execute(&ci.db)
        .await
        .unwrap();
    assert_eq!(ci.sign(9, FEE).await.1["error"], "DAILY_BUDGET_EXHAUSTED");
    assert_eq!(
        admit_account_relay(&ci.db, SECRET, "other", &"c".repeat(64), FEE.into()).await,
        Ok(())
    );
}
