//! End-to-end HTTP + PostgreSQL tests of the Business workspace routes the
//! frontend BFF calls: organisation creation, team roles, invitations,
//! API credentials and webhooks. Every request is signed exactly as the BFF
//! signs it. Test-only HMAC secret and synthetic accounts.
use axum::serve;
use hmac::{Hmac, Mac};
use reqwest::{Client, Method, RequestBuilder, Response};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use stealthbridge_backend::server::{router, AppState};
use uuid::Uuid;

const SECRET: &[u8] = b"isolated-ci-business-workspace-bridge-secret-32b";

fn now() -> String {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string()
}

fn mac(text: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(SECRET).unwrap();
    mac.update(text.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// A fresh, valid G… account so concurrent tests never share fixtures.
fn account() -> String {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    stellar_strkey::ed25519::PublicKey(bytes)
        .to_string()
        .to_string()
}

struct Api {
    base: String,
    http: Client,
    db: PgPool,
}

impl Api {
    async fn start() -> Self {
        let db = PgPool::connect(&std::env::var("DATABASE_URL").expect("isolated CI PostgreSQL"))
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        std::env::set_var(
            "STEALTHBRIDGE_ACCOUNT_BRIDGE_SECRET",
            std::str::from_utf8(SECRET).unwrap(),
        );
        let app = router(AppState::from_env().await.unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { serve(listener, app).await.unwrap() });
        Self {
            base,
            http: Client::new(),
            db,
        }
    }

    /// Canonical account signature (`account_auth`): domain, method, path,
    /// account, timestamp, nonce (writes) and body digest (writes).
    fn canonical(
        &self,
        method: Method,
        domain: &str,
        path: &str,
        query: &str,
        who: &str,
        body: &str,
    ) -> RequestBuilder {
        let stamp = now();
        let get = method == Method::GET;
        let nonce = if get {
            String::new()
        } else {
            Uuid::new_v4().to_string()
        };
        let digest = if get {
            String::new()
        } else {
            hex::encode(Sha256::digest(body.as_bytes()))
        };
        let signature = mac(&format!(
            "{domain}\n{method}\n{path}\n{who}\n{stamp}\n{nonce}\n{digest}\n"
        ));
        let mut request = self
            .http
            .request(method, format!("{}{path}{query}", self.base))
            .header("x-stealthbridge-account", who)
            .header("x-stealthbridge-issued-at", stamp)
            .header("x-stealthbridge-signature", signature);
        if !get {
            request = request
                .header("x-stealthbridge-nonce", nonce)
                .header("content-type", "application/json")
                .body(body.to_owned());
        }
        request
    }

    /// Request-id signature (onboarding and invitations): the request id
    /// header takes the nonce's place; GET signs the query scope instead.
    fn with_request_id(
        &self,
        method: Method,
        domain: &str,
        path: &str,
        scope: &str,
        who: &str,
        body: &str,
    ) -> RequestBuilder {
        let stamp = now();
        let get = method == Method::GET;
        let request_id = if get {
            scope.to_owned()
        } else {
            Uuid::new_v4().to_string()
        };
        let digest = if get {
            String::new()
        } else {
            hex::encode(Sha256::digest(body.as_bytes()))
        };
        let signature = mac(&format!(
            "{domain}\n{method}\n{path}\n{who}\n{stamp}\n{request_id}\n{digest}\n"
        ));
        let query = if get && !scope.is_empty() {
            format!("?organization_id={scope}")
        } else {
            String::new()
        };
        let mut request = self
            .http
            .request(method, format!("{}{path}{query}", self.base))
            .header("x-stealthbridge-account", who)
            .header("x-stealthbridge-issued-at", stamp)
            .header("x-stealthbridge-signature", signature);
        if !get {
            request = request
                .header("x-stealthbridge-request-id", request_id)
                .header("content-type", "application/json")
                .body(body.to_owned());
        }
        request
    }

    async fn create_org(&self, owner: &str, name: &str) -> Uuid {
        let res = self
            .with_request_id(
                Method::POST,
                "stealthbridge-business-onboarding-v1",
                "/v1/account/business-onboarding",
                "",
                owner,
                &json!({ "display_name": name }).to_string(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 201);
        let body: Value = res.json().await.unwrap();
        assert_eq!(body["applications"][0]["status"], "active");
        assert_eq!(body["applications"][0]["role"], "owner");
        assert_eq!(body["organization_verified"], false);
        body["applications"][0]["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    }

    async fn team(&self, org: Uuid, who: &str) -> Response {
        let path = format!("/v1/account/organizations/{org}/team");
        let stamp = now();
        let signature = mac(&format!(
            "stealthbridge-organization-team-v1\nGET\n{path}\n{who}\n{stamp}\n"
        ));
        self.http
            .get(format!("{}{path}", self.base))
            .header("x-stealthbridge-account", who)
            .header("x-stealthbridge-issued-at", stamp)
            .header("x-stealthbridge-signature", signature)
            .send()
            .await
            .unwrap()
    }

    async fn change(&self, org: Uuid, who: &str, body: Value) -> Response {
        let path = format!("/v1/account/organizations/{org}/team");
        self.canonical(
            Method::POST,
            "stealthbridge-organization-team-v1",
            &path,
            "",
            who,
            &body.to_string(),
        )
        .send()
        .await
        .unwrap()
    }

    async fn add_member(&self, org: Uuid, who: &str, role: &str) {
        sqlx::query(
            "INSERT INTO organization_members(organization_id,subject,role) VALUES($1,$2,$3)",
        )
        .bind(org)
        .bind(who)
        .bind(role)
        .execute(&self.db)
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn owners_and_admins_manage_roles_within_their_limits() {
    let api = Api::start().await;
    let (owner, admin, member, other) = (account(), account(), account(), account());
    let org = api.create_org(&owner, "CI team roles").await;
    api.add_member(org, &admin, "admin").await;
    api.add_member(org, &member, "viewer").await;

    // The owner sees the whole roster and may invite.
    let team: Value = api.team(org, &owner).await.json().await.unwrap();
    assert_eq!(team["members"].as_array().unwrap().len(), 3);
    assert_eq!(team["organization"]["your_role"], "owner");
    assert_eq!(team["invitation_issuance_enabled"], true);
    // A viewer may not read the roster.
    assert_eq!(api.team(org, &member).await.status(), 403);

    // Owner promotes the viewer to approver.
    let res = api
        .change(
            org,
            &owner,
            json!({"action":"change_role","account_address":member,"role":"approver"}),
        )
        .await;
    assert_eq!(res.status(), 200);
    let body: Value = res.json().await.unwrap();
    assert_eq!(body["from_role"], "viewer");
    assert_eq!(body["role"], "approver");
    assert_eq!(body["action"], "role_changed");

    // Unchanged role: conflict. Unknown member: conflict. Bad role: 400.
    let same = json!({"action":"change_role","account_address":member,"role":"approver"});
    assert_eq!(api.change(org, &owner, same).await.status(), 409);
    let unknown = json!({"action":"change_role","account_address":other,"role":"viewer"});
    assert_eq!(api.change(org, &owner, unknown).await.status(), 409);
    let bad = json!({"action":"change_role","account_address":member,"role":"root"});
    assert_eq!(api.change(org, &owner, bad).await.status(), 400);

    // Admins manage operators/approvers/viewers only, never owners/admins,
    // and cannot grant admin.
    let to_operator = json!({"action":"change_role","account_address":member,"role":"operator"});
    assert_eq!(api.change(org, &admin, to_operator).await.status(), 200);
    let grant_admin = json!({"action":"change_role","account_address":member,"role":"admin"});
    assert_eq!(api.change(org, &admin, grant_admin).await.status(), 403);
    let demote_owner = json!({"action":"change_role","account_address":owner,"role":"viewer"});
    assert_eq!(api.change(org, &admin, demote_owner).await.status(), 403);
    // Nobody changes themselves.
    let self_change = json!({"action":"change_role","account_address":admin,"role":"viewer"});
    assert_eq!(api.change(org, &admin, self_change).await.status(), 403);
    // Members without a management role cannot change anyone.
    let by_member = json!({"action":"remove","account_address":admin});
    assert_eq!(api.change(org, &member, by_member).await.status(), 403);
    // Outsiders see nothing.
    let by_outsider = json!({"action":"remove","account_address":member});
    assert_eq!(api.change(org, &other, by_outsider).await.status(), 404);

    // Owner removes the admin; the admin loses access immediately.
    let remove = json!({"action":"remove","account_address":admin});
    let res = api.change(org, &owner, remove.clone()).await;
    assert_eq!(res.status(), 200);
    let body: Value = res.json().await.unwrap();
    assert_eq!(body["action"], "removed");
    assert!(body["role"].is_null());
    assert_eq!(api.team(org, &admin).await.status(), 404);
    assert_eq!(api.change(org, &owner, remove).await.status(), 409);

    // Every change is in the audit trail, keyed by the signed nonce.
    let events: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM organization_member_events WHERE organization_id=$1",
    )
    .bind(org)
    .fetch_one(&api.db)
    .await
    .unwrap();
    assert_eq!(events, 3);

    // A suspended organisation refuses every change.
    sqlx::query("UPDATE organizations SET status='suspended' WHERE id=$1")
        .bind(org)
        .execute(&api.db)
        .await
        .unwrap();
    let res = api
        .change(
            org,
            &owner,
            json!({"action":"change_role","account_address":member,"role":"viewer"}),
        )
        .await;
    assert_eq!(res.status(), 404);
}

#[tokio::test]
async fn unsigned_or_replayed_team_changes_are_refused() {
    let api = Api::start().await;
    let (owner, member) = (account(), account());
    let org = api.create_org(&owner, "CI team replay").await;
    api.add_member(org, &member, "viewer").await;
    let path = format!("/v1/account/organizations/{org}/team");
    let body =
        json!({"action":"change_role","account_address":member,"role":"approver"}).to_string();
    // Unsigned.
    let res = api
        .http
        .post(format!("{}{path}", api.base))
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 401);
    // Signed for another organisation's path.
    let wrong = format!("/v1/account/organizations/{}/team", Uuid::new_v4());
    let res = api
        .canonical(
            Method::POST,
            "stealthbridge-organization-team-v1",
            &wrong,
            "",
            &owner,
            &body,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 404);
    // Same signed request twice: the second is a replay.
    let first = api
        .canonical(
            Method::POST,
            "stealthbridge-organization-team-v1",
            &path,
            "",
            &owner,
            &body,
        )
        .build()
        .unwrap();
    let second = first.try_clone().unwrap();
    assert_eq!(api.http.execute(first).await.unwrap().status(), 200);
    assert_eq!(api.http.execute(second).await.unwrap().status(), 409);
}

impl Api {
    async fn invite(&self, who: &str, body: Value) -> Response {
        self.with_request_id(
            Method::POST,
            "stealthbridge-team-invites-v1",
            "/v1/account/team-invites",
            "",
            who,
            &body.to_string(),
        )
        .send()
        .await
        .unwrap()
    }

    async fn invites(&self, who: &str, org: Option<Uuid>) -> Value {
        let scope = org.map(|o| o.to_string()).unwrap_or_default();
        let res = self
            .with_request_id(
                Method::GET,
                "stealthbridge-team-invites-v1",
                "/v1/account/team-invites",
                &scope,
                who,
                "",
            )
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        res.json().await.unwrap()
    }
}

#[tokio::test]
async fn invitations_by_address_and_by_link_add_viewers() {
    let api = Api::start().await;
    let (owner, invitee, link_user, outsider) = (account(), account(), account(), account());
    let org = api.create_org(&owner, "CI invitations").await;

    // By Stellar address: owner invites, the invitee sees it and accepts.
    let create =
        json!({"action":"create","organization_id":org,"invited_account":invitee,"role":"viewer"});
    assert_eq!(api.invite(&owner, create.clone()).await.status(), 204);
    assert_eq!(api.invite(&owner, create).await.status(), 409);
    let received = api.invites(&invitee, None).await;
    let invitation = received["received"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(received["received"][0]["organization_id"], org.to_string());
    assert_eq!(received["received"][0]["peer_address"], owner);
    // Only the invited account can accept it.
    let accept = json!({"action":"accept","invitation_id":invitation});
    assert_eq!(api.invite(&outsider, accept.clone()).await.status(), 403);
    assert_eq!(api.invite(&invitee, accept.clone()).await.status(), 204);
    assert_eq!(api.invite(&invitee, accept).await.status(), 403);
    // A viewer cannot invite.
    let by_viewer = json!({"action":"create_link","organization_id":org});
    assert_eq!(api.invite(&invitee, by_viewer).await.status(), 403);

    // By link: the token is shown once, works once, for anyone signed in.
    let res = api
        .invite(
            &owner,
            json!({"action":"create_link","organization_id":org}),
        )
        .await;
    assert_eq!(res.status(), 201);
    let link: Value = res.json().await.unwrap();
    let token = link["token_once"].as_str().unwrap().to_owned();
    assert!(token.starts_with("sbinv_") && token.len() == 70);
    assert_eq!(link["role"], "viewer");
    let stored: String =
        sqlx::query_scalar("SELECT token_sha256 FROM organization_invite_links WHERE id=$1")
            .bind(
                link["invitation_id"]
                    .as_str()
                    .unwrap()
                    .parse::<Uuid>()
                    .unwrap(),
            )
            .fetch_one(&api.db)
            .await
            .unwrap();
    assert_eq!(stored, hex::encode(Sha256::digest(token.as_bytes())));
    // The creator cannot use their own link; a malformed token is invalid.
    let use_link = json!({"action":"accept_link","token":token});
    assert_eq!(api.invite(&owner, use_link.clone()).await.status(), 403);
    let forged = json!({"action":"accept_link","token":"sbinv_nothex"});
    assert_eq!(api.invite(&link_user, forged).await.status(), 400);
    let res = api.invite(&link_user, use_link.clone()).await;
    assert_eq!(res.status(), 200);
    assert_eq!(
        res.json::<Value>().await.unwrap()["organization_name"],
        "CI invitations"
    );
    assert_eq!(api.invite(&outsider, use_link).await.status(), 403);

    // The owner sees the link as accepted, by whom.
    let sent = api.invites(&owner, Some(org)).await;
    assert_eq!(sent["links_available"], true);
    assert_eq!(sent["links"][0]["status"], "accepted");
    assert_eq!(sent["links"][0]["accepted_by"], link_user);
    assert_eq!(sent["sent"][0]["status"], "accepted");

    // A revoked link cannot be used.
    let link: Value = api
        .invite(
            &owner,
            json!({"action":"create_link","organization_id":org}),
        )
        .await
        .json()
        .await
        .unwrap();
    let revoke = json!({"action":"revoke_link","invitation_id":link["invitation_id"]});
    assert_eq!(api.invite(&outsider, revoke.clone()).await.status(), 403);
    assert_eq!(api.invite(&owner, revoke).await.status(), 204);
    let late = json!({"action":"accept_link","token":link["token_once"]});
    assert_eq!(api.invite(&outsider, late).await.status(), 403);

    // Both newcomers are viewers on the roster.
    let team: Value = api.team(org, &owner).await.json().await.unwrap();
    let roles: Vec<(&str, &str)> = team["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["account_address"].as_str().unwrap(),
                m["role"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(roles.len(), 3);
    assert!(roles.contains(&(invitee.as_str(), "viewer")));
    assert!(roles.contains(&(link_user.as_str(), "viewer")));
}
