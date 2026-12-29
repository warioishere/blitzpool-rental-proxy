// SPDX-License-Identifier: AGPL-3.0-or-later

//! Stratum V1 wire format and pool client. SV1 is JSON-RPC over
//! newline-delimited TCP.
//!
//! The proxy mostly *relays* lines, so the wire type is one struct that can
//! represent both a request (`method` set) and a response (`result`/`error`
//! set) — only the messages the proxy acts on are interpreted further.
//!
//! [`connect_pool`] is the one SV1 pool handshake, used by the SV1 relay
//! (passthrough) and by the SV2 relay (an SV1 pool behind an SV2 miner).

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

use crate::proto::lines::{Lines, POOL_LINE};
use crate::proto::translate::{
    self, SV2_VERSION_ROLLING_MASK, UPSTREAM_PROBE_TIMEOUT, VERSION_ROLLING_MASK,
};
use crate::proto::LOGIN_TIMEOUT;
use crate::session::UpstreamTarget;

/// One JSON-RPC line on the wire (request or response).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
}

impl RpcMessage {
    /// Parse a single wire line (without the trailing newline).
    pub fn parse(line: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(line.trim())
    }

    /// `Ok` only for a `mining.authorize` answered with `true`. A pool that
    /// refuses the login can keep the connection open and reject every share,
    /// which from the outside looks like a rig delivering nothing.
    pub fn check_authorized(&self) -> anyhow::Result<()> {
        if matches!(self.result, Some(Value::Bool(true))) {
            return Ok(());
        }
        Err(crate::proto::LoginRefused(format!(
            "mining.authorize refused (result={}, error={})",
            self.result.as_ref().unwrap_or(&Value::Null),
            self.error.as_ref().unwrap_or(&Value::Null)
        ))
        .into())
    }

    /// Why a pool line means the pool is done with this connection, if it does.
    /// Such a line never reaches the miner: a `client.reconnect` would send it
    /// past the proxy to a host the pool names, and at a difficulty that is not
    /// positive every accepted share is billed at nothing.
    pub fn ends_upstream(&self) -> Option<&'static str> {
        let line = || self.to_line();
        // Some miners ignore the case of a method, and would do what the proxy
        // took for something it does not know.
        match self.method.as_deref()?.to_ascii_lowercase().as_str() {
            "client.reconnect" => Some("the pool sent client.reconnect"),
            "mining.set_difficulty" => translate::set_difficulty_from_line(&line())
                .is_none_or(|d| d <= 0.0)
                .then_some("the pool set a difficulty that is not a positive number"),
            // A miner may read what the proxy cannot, and would then hash for
            // the pool unseen, or not hash what the pool expects.
            "mining.notify" => translate::notify_from_line(&line())
                .is_none()
                .then_some("the pool sent a job that is not well-formed"),
            "mining.set_extranonce" => self
                .extranonce()
                .is_none()
                .then_some("the pool sent an extranonce that is not well-formed"),
            "mining.set_version_mask" => self
                .version_mask()
                .is_none()
                .then_some("the pool sent a version mask that is not well-formed"),
            _ => None,
        }
    }

    /// The pool's words for a refused request: the message of a
    /// `[code, message, data]` error, else the raw error or result.
    pub fn reject_reason(&self) -> String {
        match self.error.as_ref() {
            Some(Value::Array(a)) => match (a.first(), a.get(1).and_then(Value::as_str)) {
                (Some(code), Some(msg)) => format!("{msg} ({code})"),
                _ => Value::Array(a.clone()).to_string(),
            },
            Some(Value::Null) | None => {
                format!("result={}", self.result.as_ref().unwrap_or(&Value::Null))
            }
            Some(other) => other.to_string(),
        }
    }

    /// Serialize to a wire line *including* the trailing `\n`.
    pub fn to_line(&self) -> String {
        let mut s = serde_json::to_string(self).unwrap_or_else(|_| "{}".into());
        s.push('\n');
        s
    }

    /// A request/notification (`id` may be `Null` for notifications).
    pub fn request(id: Value, method: &str, params: Value) -> Self {
        Self {
            id: Some(id),
            method: Some(method.to_string()),
            params: Some(params),
            result: None,
            error: None,
        }
    }

    /// A response to request `id`: `result` with a null error.
    pub fn response(id: Option<Value>, result: Value) -> Self {
        Self {
            id,
            method: None,
            params: None,
            result: Some(result),
            error: Some(Value::Null),
        }
    }

    /// A refused request `id`: `result: false` and a `[code, message, null]`
    /// error.
    pub fn refusal(id: Option<Value>, code: i64, message: &str) -> Self {
        Self {
            id,
            method: None,
            params: None,
            result: Some(json!(false)),
            error: Some(json!([code, message, Value::Null])),
        }
    }

    /// The proxy's own `mining.configure` asking a pool for BIP320 version
    /// rolling, with all bits an SV2 miner rolls. A pool answers with those of them
    /// it allows.
    pub fn version_rolling_configure() -> Self {
        Self::request(
            json!(1),
            "mining.configure",
            json!([["version-rolling"], {"version-rolling.mask": format!("{SV2_VERSION_ROLLING_MASK:08x}")}]),
        )
    }

    /// A pool's answer to [`Self::version_rolling_configure`].
    fn version_rolling(&self) -> VersionRolling {
        let answer = |key| self.result.as_ref().and_then(|r| r.get(key));
        if answer("version-rolling").and_then(Value::as_bool) != Some(true) {
            return VersionRolling::Refused;
        }
        let mask = answer("version-rolling.mask")
            .and_then(Value::as_str)
            .and_then(|s| u32::from_str_radix(s, 16).ok());
        // Granted without naming a mask: what is usual in SV1.
        VersionRolling::Granted(mask.unwrap_or(VERSION_ROLLING_MASK) & SV2_VERSION_ROLLING_MASK)
    }

    /// The answer to a miner's `mining.configure`: it may roll the bits of
    /// `mask`.
    pub fn configured(id: Option<Value>, mask: u32) -> Self {
        let result = match mask {
            0 => json!({"version-rolling": false}),
            _ => json!({"version-rolling": true, "version-rolling.mask": format!("{mask:08x}")}),
        };
        Self::response(id, result)
    }

    /// The extranonce1 and extranonce2 size of a `mining.set_extranonce`.
    pub fn extranonce(&self) -> Option<(String, u32)> {
        if self.method.as_deref() != Some("mining.set_extranonce") {
            return None;
        }
        let params = self.params.as_ref()?;
        let size = u32::try_from(params.get(1)?.as_u64()?).ok()?;
        Some((params.get(0)?.as_str()?.to_string(), size))
    }

    /// The bits of a `mining.set_version_mask`, as far as the proxy lets miners
    /// roll them.
    pub fn version_mask(&self) -> Option<u32> {
        if self.method.as_deref() != Some("mining.set_version_mask") {
            return None;
        }
        let mask = self.params.as_ref()?.get(0)?.as_str()?;
        let mask = u32::from_str_radix(mask, 16).ok()?;
        Some(mask & SV2_VERSION_ROLLING_MASK)
    }

    /// `mining.set_version_mask` (server → miner): from now on roll the bits of
    /// `mask`.
    pub fn set_version_mask(mask: u32) -> Self {
        let mask = json!([format!("{mask:08x}")]);
        Self::request(Value::Null, "mining.set_version_mask", mask)
    }
}

/// What a pool said to version rolling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VersionRolling {
    /// The bits it lets miners roll.
    Granted(u32),
    Refused,
    /// It left the question unanswered.
    #[default]
    Silent,
}

impl VersionRolling {
    /// Whether a miner may roll all the bits usual in SV1. One on a Standard
    /// channel cannot be told not to. It may roll a few more by SV2's rules, but
    /// where the chips do the rolling, only once they used these up on a job.
    pub fn is_usual(self) -> bool {
        self.mask() & VERSION_ROLLING_MASK == VERSION_ROLLING_MASK
    }

    /// The bits a miner may roll there. Of a pool that says nothing that is all
    /// of them: a miner would have rolled them without the proxy too, and many
    /// can do nothing else.
    pub fn mask(self) -> u32 {
        match self {
            VersionRolling::Granted(mask) => mask,
            VersionRolling::Refused => 0,
            VersionRolling::Silent => VERSION_ROLLING_MASK,
        }
    }
}

/// A connected SV1 pool, positioned after the handshake.
pub struct PoolConn {
    pub read: Lines<OwnedReadHalf>,
    pub write: OwnedWriteHalf,
    /// The pool's extranonce1, hex as it came in the subscribe result.
    pub extranonce1: String,
    pub extranonce2_size: u32,
    pub version_rolling: VersionRolling,
    /// Notifications (`set_difficulty`/`notify`) the pool sent during the
    /// handshake, in order and newline-terminated. They carry the initial
    /// difficulty and first job, so the caller must deliver them: without them
    /// a miner mines at "diff 0" and every share is rejected.
    pub prelude: Vec<String>,
}

/// Connect to an SV1 pool and run `configure` → `subscribe` → `authorize` (when
/// `authorize_as` is given).
///
/// `authorize_as` is the worker the connection authorizes as. The caller
/// submits shares under the same name: strict pools (e.g. ckpool) reject a
/// submit whose worker differs from the authorized one ("Worker mismatch").
///
/// `None` stops after `subscribe`: the connection is for the pool's
/// extranonce and carries no login, so no share may be submitted on it.
pub async fn connect_pool(target: &UpstreamTarget, authorize_as: &str) -> anyhow::Result<PoolConn> {
    let tcp = super::connect_tcp(&target.url).await?;
    handshake_over(tcp, target, authorize_as).await
}

/// The pool gave no SV1 answer to the first request, so it may speak SV2. Any
/// other handshake error is an SV1 pool failing.
#[derive(Debug, thiserror::Error)]
#[error("no Stratum V1 answer: {0}")]
pub struct NotSv1(String);

/// The handshake of [`connect_pool`] on an open socket. The first answer shows
/// whether the pool speaks SV1 ([`NotSv1`]) and is due within the probe time;
/// every later one gets [`LOGIN_TIMEOUT`].
pub async fn handshake_over(
    tcp: TcpStream,
    target: &UpstreamTarget,
    authorize_as: &str,
) -> anyhow::Result<PoolConn> {
    let (r, mut write) = tcp.into_split();
    let mut read = Lines::new(r, POOL_LINE);
    let mut prelude: Vec<String> = Vec::new();

    // Sent together, so that a pool that ignores `mining.configure` still
    // answers something. Which answer is which shows in the id, or, from a pool
    // that is careless with ids, in what it holds.
    let configure = RpcMessage::version_rolling_configure();
    let sub = RpcMessage::request(json!(2), "mining.subscribe", json!(["bp-proxy"]));
    let hello = configure.to_line() + &sub.to_line();
    write.write_all(hello.as_bytes()).await?;
    let mut configured: Option<VersionRolling> = None;
    let mut answer = first_response(&mut read, &mut prelude).await?;
    if answer.id != sub.id && parse_subscribe_result(&answer).is_none() {
        configured = Some(answer.version_rolling());
        answer = read_response(&mut read, &mut prelude, LOGIN_TIMEOUT).await?;
    }
    let (mut extranonce1, mut extranonce2_size) =
        parse_subscribe_result(&answer).ok_or_else(|| anyhow::anyhow!("bad subscribe result"))?;
    let subscribed = prelude.len();

    let auth = RpcMessage::request(
        json!(3),
        "mining.authorize",
        json!([authorize_as, target.password]),
    );
    write.write_all(auth.to_line().as_bytes()).await?;
    let mut answer = read_response(&mut read, &mut prelude, LOGIN_TIMEOUT).await?;
    let decided = answer.result.as_ref().is_some_and(Value::is_boolean);
    let late = answer.id == configure.id || (answer.id != auth.id && !decided);
    if configured.is_none() && late {
        configured = Some(answer.version_rolling());
        answer = read_response(&mut read, &mut prelude, LOGIN_TIMEOUT).await?;
    }
    answer.check_authorized()?;

    // What the pool changed during the login is the connection's own from here
    // on: nobody has seen the first.
    let mut at = 0;
    prelude.retain(|line| {
        at += 1;
        let Ok(msg) = RpcMessage::parse(line) else {
            return true;
        };
        if let Some(mask) = msg.version_mask() {
            configured = Some(VersionRolling::Granted(mask));
            return false;
        }
        let Some(changed) = msg.extranonce() else {
            return true;
        };
        if at > subscribed {
            (extranonce1, extranonce2_size) = changed;
        }
        false
    });

    Ok(PoolConn {
        read,
        write,
        extranonce1,
        extranonce2_size,
        version_rolling: configured.unwrap_or(VersionRolling::Silent),
        prelude,
    })
}

/// Read lines until a *response* (has `result`/`error`, no `method`), for at
/// most `limit`. Any notifications that interleave the handshake are pushed to
/// `prelude`.
async fn read_response(
    reader: &mut Lines<OwnedReadHalf>,
    prelude: &mut Vec<String>,
    limit: Duration,
) -> anyhow::Result<RpcMessage> {
    tokio::time::timeout(limit, next_response(reader, prelude))
        .await
        .map_err(|_| anyhow::anyhow!("the pool did not answer within {limit:?}"))?
}

async fn first_response(
    reader: &mut Lines<OwnedReadHalf>,
    prelude: &mut Vec<String>,
) -> anyhow::Result<RpcMessage> {
    read_response(reader, prelude, UPSTREAM_PROBE_TIMEOUT)
        .await
        .map_err(|e| NotSv1(format!("{e:#}")).into())
}

async fn next_response(
    reader: &mut Lines<OwnedReadHalf>,
    prelude: &mut Vec<String>,
) -> anyhow::Result<RpcMessage> {
    loop {
        let Some(line) = reader.next_line().await? else {
            anyhow::bail!("sv1 upstream closed during handshake");
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(msg) = RpcMessage::parse(trimmed) {
            if msg.method.is_none() {
                return Ok(msg);
            }
            if let Some(why) = msg.ends_upstream() {
                anyhow::bail!("{why}");
            }
            // Keep the newline: these lines are written to the miner verbatim,
            // and stratum is newline-delimited. Without it a notification glues
            // onto the next message and the miner parses only the first.
            prelude.push(format!("{trimmed}\n"));
        }
    }
}

/// `mining.subscribe` result shape: `[subscriptions, extranonce1, en2_size]`.
fn parse_subscribe_result(msg: &RpcMessage) -> Option<(String, u32)> {
    let arr = msg.result.as_ref()?.as_array()?;
    if arr.len() < 3 {
        return None;
    }
    let en1 = arr[1].as_str()?.to_string();
    let en2 = arr[2].as_u64()? as u32;
    Some((en1, en2))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::net::TcpListener;

    #[test]
    fn a_line_the_proxy_cannot_read_never_reaches_the_miner() {
        let job = |last: Value| {
            let mut params = vec![json!("1"), json!("00".repeat(32)), json!("01"), json!("02")];
            params.extend([
                json!([]),
                json!("20000000"),
                json!("1d00ffff"),
                json!("65000000"),
            ]);
            params.push(last);
            RpcMessage::request(Value::Null, "mining.notify", params.into())
        };
        for clean_jobs in [json!(true), json!(0), json!(1), json!(null), json!("true")] {
            assert_eq!(job(clean_jobs).ends_upstream(), None);
        }
        let mut short = job(json!(true));
        short
            .params
            .as_mut()
            .unwrap()
            .as_array_mut()
            .unwrap()
            .truncate(7);
        assert!(short.ends_upstream().is_some());
        for (method, params) in [
            ("mining.set_extranonce", json!(["00", -1])),
            ("mining.set_version_mask", json!([5])),
            ("mining.set_difficulty", json!(["much"])),
        ] {
            let line = RpcMessage::request(Value::Null, method, params);
            assert!(line.ends_upstream().is_some(), "{method}");
        }
        // Miners that ignore the case would do these.
        let mut shouted = job(json!(true));
        shouted.method = Some("Mining.Notify".into());
        assert!(shouted.ends_upstream().is_some());
        for (method, params) in [
            ("Client.Reconnect", json!(["elsewhere", 3333])),
            ("mining.Set_Difficulty", json!([5])),
            ("Mining.set_extranonce", json!(["00", 8])),
            ("MINING.SET_VERSION_MASK", json!(["1fffe000"])),
        ] {
            let line = RpcMessage::request(Value::Null, method, params);
            assert!(line.ends_upstream().is_some(), "{method}");
        }
    }

    #[test]
    fn only_a_true_authorize_result_counts_as_authorized() {
        let ok = RpcMessage::parse(r#"{"id":3,"result":true,"error":null}"#).unwrap();
        assert!(ok.check_authorized().is_ok());

        let refused =
            RpcMessage::parse(r#"{"id":3,"result":false,"error":[24,"Unauthorized worker",null]}"#)
                .unwrap();
        let err = refused.check_authorized().unwrap_err().to_string();
        assert!(
            err.contains("Unauthorized worker"),
            "the pool's reason is kept: {err}"
        );

        let error_only =
            RpcMessage::parse(r#"{"id":3,"result":null,"error":[20,"Other",null]}"#).unwrap();
        assert!(error_only.check_authorized().is_err());
    }

    #[test]
    fn parses_subscribe_request() {
        let line = r#"{"id":1,"method":"mining.subscribe","params":["cgminer/4.10"]}"#;
        let m = RpcMessage::parse(line).unwrap();
        assert_eq!(m.method.as_deref(), Some("mining.subscribe"));
        assert_eq!(m.id, Some(json!(1)));
    }

    #[test]
    fn parses_response_without_method() {
        let line = r#"{"id":2,"result":true,"error":null}"#;
        let m = RpcMessage::parse(line).unwrap();
        assert!(m.method.is_none());
        assert_eq!(m.result, Some(json!(true)));
    }

    /// The pool's initial `set_difficulty` + `notify` interleave the handshake
    /// (they arrive before/around the authorize reply). `read_response` must keep
    /// them in `prelude` (so the relay can forward them) and still return the
    /// response — dropping them leaves the miner at "diff 0" → every share
    /// rejected as "Difficulty too low".
    /// Handshake with a pool that answers the hello and the login with these
    /// lines.
    async fn handshake_with(hello: &'static str, login: &'static str) -> anyhow::Result<PoolConn> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = UpstreamTarget {
            url: listener.local_addr().unwrap().to_string(),
            ..Default::default()
        };
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (r, mut w) = sock.into_split();
            let mut lines = Lines::new(r, POOL_LINE);
            for (asked, answer) in [(2, hello), (1, login)] {
                for _ in 0..asked {
                    lines.next_line().await.unwrap();
                }
                w.write_all(answer.as_bytes()).await.unwrap();
            }
            lines.next_line().await.unwrap();
        });
        connect_pool(&target, "w").await
    }

    #[tokio::test]
    async fn an_extranonce_changed_during_the_login_is_the_connections_own() {
        let login = concat!(
            r#"{"id":null,"method":"mining.set_extranonce","params":["cafebabe",6]}"#,
            "\n",
            r#"{"id":null,"method":"mining.set_difficulty","params":[512]}"#,
            "\n",
            r#"{"id":3,"result":true,"error":null}"#,
            "\n"
        );
        let hello = concat!(r#"{"id":2,"result":[[],"deadbeef",4],"error":null}"#, "\n");
        let conn = handshake_with(hello, login).await.unwrap();
        let extranonce = (conn.extranonce1.as_str(), conn.extranonce2_size);
        assert_eq!(extranonce, ("cafebabe", 6));
        assert_eq!(conn.prelude.len(), 1, "{:?}", conn.prelude);
    }

    #[tokio::test]
    async fn answers_are_told_apart_whatever_their_ids() {
        use VersionRolling::*;
        const GRANT: &str = r#"{"id":1,"result":{"version-rolling":true,"version-rolling.mask":"00c00000"},"error":null}"#;
        const NO_ID: &str = r#"{"id":null,"result":null,"error":[-3,"Method not found",null]}"#;
        const NO: &str = r#"{"id":1,"result":false,"error":[20,"Unsupported",null]}"#;
        const SUB: &str = r#"{"id":"2","result":[[],"deadbeef",4],"error":null}"#;
        const AUTH: &str = r#"{"id":"3","result":true,"error":null}"#;
        let text = |lines: &[&str]| -> &'static str {
            let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
            text.leak()
        };
        for (hello, login, want) in [
            (text(&[GRANT, SUB]), text(&[AUTH]), Granted(0x00c0_0000)),
            (text(&[NO_ID, SUB]), text(&[AUTH]), Refused),
            (text(&[SUB]), text(&[AUTH]), Silent),
            (text(&[SUB, GRANT]), text(&[AUTH]), Granted(0x00c0_0000)),
            (text(&[SUB, NO_ID]), text(&[AUTH]), Refused),
            (text(&[SUB, NO]), text(&[AUTH]), Refused),
        ] {
            let got = handshake_with(hello, login).await;
            assert_eq!(got.unwrap().version_rolling, want, "{hello}");
        }
        let refused = r#"{"id":3,"result":null,"error":[24,"Unauthorized",null]}"#;
        let err = handshake_with(text(&[SUB]), text(&[refused])).await;
        assert!(err.err().unwrap().is::<crate::proto::LoginRefused>());
    }

    #[tokio::test]
    async fn read_response_keeps_handshake_notifications() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(b"{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[512]}\n")
                .await
                .unwrap();
            s.write_all(
                b"{\"id\":null,\"method\":\"mining.set_version_mask\",\"params\":[\"00c00000\"]}\n",
            )
            .await
            .unwrap();
            s.write_all(b"{\"id\":2,\"result\":true,\"error\":null}\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let (r, _w) = stream.into_split();
        let mut reader = Lines::new(r, POOL_LINE);
        let mut prelude: Vec<String> = Vec::new();
        let resp = read_response(&mut reader, &mut prelude, LOGIN_TIMEOUT)
            .await
            .unwrap();

        assert!(resp.method.is_none(), "returned message is the response");
        assert_eq!(resp.result, Some(json!(true)));
        assert_eq!(prelude.len(), 2, "both handshake notifications kept");
        assert!(prelude[0].contains("set_difficulty"));
        assert!(prelude[1].contains("set_version_mask"));
        // Each kept line must end with a newline so it isn't glued to the next
        // message when forwarded to the miner.
        assert!(prelude[0].ends_with('\n'));
        assert!(prelude[1].ends_with('\n'));
        server.await.unwrap();
    }
}
