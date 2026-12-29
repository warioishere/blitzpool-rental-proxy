//! End-to-end relay tests over real loopback Noise sockets: mock miners talk
//! to the proxy, which relays to mock pools and swaps between them.

use super::*;
use serde_json::json;
use std::collections::HashSet;
use stratum_core::binary_sv2::{B032Owned, B064KOwned, Seq0255Owned, Sv2OptionOwned};
use stratum_core::mining_sv2::{
    NewExtendedMiningJobOwned, SetNewPrevHashOwned, SubmitSharesExtendedOwned, SubmitSharesSuccess,
    UpdateChannelOwned,
};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;

fn ext_target(url: &str, user: &str) -> UpstreamTarget {
    UpstreamTarget {
        url: url.to_string(),
        user: user.to_string(),
        password: String::new(),
        authority_pubkey: None,
    }
}

/// Register a worker's rig (its idle pool) so the register-only relay serves
/// it — every test miner authorizes as `bc1qSELLER.rig1`.
async fn register_rig(sellers: &crate::store::SellerStore, worker: &str, idle: UpstreamTarget) {
    sellers
        .set(
            worker.to_string(),
            crate::store::Rig {
                default_pool: idle,
                ..Default::default()
            },
        )
        .await
        .unwrap();
}

/// A channel target (little-endian) of 2^224 ⇒ difficulty ≈ 1, so accepted
/// shares carry real (non-zero) work. (`[0xff; 32]` is the max target =
/// difficulty 0, which the accounting correctly ignores.)
fn diff1_target() -> Vec<u8> {
    // The difficulty-1 target in the current (bdiff) convention.
    translate::target_from_difficulty(1.0).to_vec()
}

/// The job + prev-hash a pool sends **immediately after** an OpenSuccess, so
/// the newly-opened channel has something to hash on.
///
/// The mock pool has to do this to be a pool at all: a harness that opens
/// channels and then goes silent cannot catch `open_on` mishandling the frames
/// of an already-opened channel while the next one is still opening.
fn initial_job_frames(channel_id: u32, job_id: u32) -> [Sv2Frame; 2] {
    let job = NewExtendedMiningJobOwned {
        channel_id,
        job_id,
        // Future job: it becomes mineable with the SetNewPrevHash below, which
        // is the order a real pool uses at channel open.
        ntime_start: Sv2OptionOwned::new(None),
        version: 0x2000_0000,
        version_rolling_allowed: true,
        merkle_path: Seq0255Owned::new(Vec::<U256Owned>::new()).expect("empty merkle path"),
        coinbase_tx_prefix: B064KOwned::try_from(vec![0x01u8; 8]).expect("prefix fits"),
        coinbase_tx_suffix: B064KOwned::try_from(vec![0x02u8; 8]).expect("suffix fits"),
    };
    let prev = SetNewPrevHashOwned {
        channel_id,
        job_id,
        prev_hash: U256Owned::from([0x11u8; 32]),
        ntime_start: 1,
        nbits: 0x1702_353d,
    };
    [
        wire::frame_from(AnyMessageOwned::Mining(MiningOwned::NewExtendedMiningJob(
            job,
        ))),
        wire::frame_from(AnyMessageOwned::Mining(MiningOwned::SetNewPrevHash(prev))),
    ]
}

/// A mock SV2 pool: one connection, tagging its `extranonce_prefix`. Assigns
/// each opened channel a distinct id starting at `base_cid`. Reports the
/// `channel_id` of each received submit on `submits` and replies
/// `SubmitSharesSuccess` with that channel id (exercising the proxy's
/// downstream rewrite). Handles multiple channels on the one connection.
async fn mock_pool(
    listener: TcpListener,
    prefix: Vec<u8>,
    base_cid: u32,
    keys: NoiseKeys,
    submits: mpsc::UnboundedSender<u32>,
) -> anyhow::Result<()> {
    let (sock, _) = listener.accept().await?;
    let _ = sock.set_nodelay(true);
    let stream = accept_noise_connection(sock, keys.public(), keys.secret(), CERT_VALIDITY)
        .await
        .map_err(|e| anyhow!("pool noise: {e:?}"))?;
    let (read, write) = stream.into_split();
    serve_pool_conn(read, write, prefix, base_cid, submits).await
}

/// A pool that accepts MANY connections (several miners sharing one rig name,
/// each its own proxy→pool connection), serving each on its own task with a
/// distinct base channel id.
async fn mock_pool_multi(
    listener: TcpListener,
    prefix: Vec<u8>,
    base_cid: u32,
    keys: NoiseKeys,
    submits: mpsc::UnboundedSender<u32>,
) -> anyhow::Result<()> {
    let mut n = 0u32;
    loop {
        let (sock, _) = listener.accept().await?;
        let _ = sock.set_nodelay(true);
        let stream = accept_noise_connection(sock, keys.public(), keys.secret(), CERT_VALIDITY)
            .await
            .map_err(|e| anyhow!("pool noise: {e:?}"))?;
        let (read, write) = stream.into_split();
        let cid = base_cid + n * 10;
        n += 1;
        tokio::spawn(serve_pool_conn(
            read,
            write,
            prefix.clone(),
            cid,
            submits.clone(),
        ));
    }
}

/// Serve one pool connection: setup handshake, then opens → success (distinct
/// cid), submits → report + success, UpdateChannel → SetTarget.
async fn serve_pool_conn(
    mut read: Read,
    mut write: Write,
    prefix: Vec<u8>,
    base_cid: u32,
    submits: mpsc::UnboundedSender<u32>,
) -> anyhow::Result<()> {
    // SetupConnection → success.
    loop {
        let f = read_one(&mut read).await?;
        if wire::msg_type(&f) == common::MESSAGE_TYPE_SETUP_CONNECTION {
            break;
        }
    }
    write
        .write_frame(setup_success(0))
        .await
        .map_err(|e| anyhow!("{e:?}"))?;

    // Steady loop: opens → success (distinct cid), submits → report + success.
    let mut next_cid = base_cid;
    while let Ok(mut f) = read_one(&mut read).await {
        match wire::msg_type(&f) {
            mining::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL
            | mining::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL => {
                let Some(open) = parse_miner_open(&mut f) else {
                    continue;
                };
                let cid = next_cid;
                next_cid += 1;
                let info = ChannelInfo {
                    request_id: open.spec.request_id(),
                    up_channel_id: cid,
                    extranonce_prefix: prefix.clone(),
                    target: diff1_target(),
                    extranonce_size: 8,
                    group_channel_id: 0,
                };
                write
                    .write_frame(open_success_downstream(
                        &open.spec,
                        cid,
                        info.group_channel_id,
                        &info,
                    )?)
                    .await
                    .map_err(|e| anyhow!("{e:?}"))?;
                // A real pool follows the success with the channel's first job
                // and prev-hash, before it has any reason to wait for the next
                // open. On a multi-channel re-open that lands in the middle of
                // the NEXT channel's handshake — which is the whole point.
                for f in initial_job_frames(cid, cid) {
                    write.write_frame(f).await.map_err(|e| anyhow!("{e:?}"))?;
                }
            }
            mining::MESSAGE_TYPE_SUBMIT_SHARES_EXTENDED => {
                let Some(cid) = wire::read_channel_id(&mut f) else {
                    continue;
                };
                let _ = submits.send(cid);
                let ok = SubmitSharesSuccess {
                    channel_id: cid,
                    last_sequence_number: 0,
                    new_submits_accepted_count: 1,
                    new_shares_sum: 1,
                };
                write
                    .write_frame(wire::frame_from(AnyMessageOwned::Mining(
                        MiningOwned::SubmitSharesSuccess(ok),
                    )))
                    .await
                    .map_err(|e| anyhow!("{e:?}"))?;
            }
            mining::MESSAGE_TYPE_UPDATE_CHANNEL => {
                // Vardiff: answer the miner's hashrate update with a target.
                let Some(cid) = wire::read_channel_id(&mut f) else {
                    continue;
                };
                let st = SetTargetOwned {
                    channel_id: cid,
                    target: U256Owned::from([0x33u8; 32]),
                };
                write
                    .write_frame(wire::frame_from(AnyMessageOwned::Mining(
                        MiningOwned::SetTarget(st),
                    )))
                    .await
                    .map_err(|e| anyhow!("{e:?}"))?;
            }
            _ => {}
        }
    }
    Ok(())
}

struct MockMiner {
    read: Read,
    write: Write,
    /// Frames read while waiting for a channel-open success that were not that
    /// success — a real miner acts on them, so the fixture must not eat them.
    /// Opening channel N+1 is exactly when channel N's first job arrives, and a
    /// test client that discarded those could not tell a delivered job from a
    /// dropped one. Drained by [`MockMiner::channels_with_a_job`].
    stash: Vec<Sv2Frame>,
    /// The target of the last channel-open success: what the miner hashes
    /// against until a `SetTarget` moves it.
    open_target: Option<Vec<u8>>,
}

impl MockMiner {
    async fn connect(addr: std::net::SocketAddr) -> anyhow::Result<Self> {
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let stream = connect_with_noise(tcp, None)
            .await
            .map_err(|e| anyhow!("miner noise: {e:?}"))?;
        let (read, write) = stream.into_split();
        Ok(Self {
            read,
            write,
            stash: Vec::new(),
            open_target: None,
        })
    }

    async fn setup(&mut self) -> anyhow::Result<()> {
        self.write
            .write_frame(setup_connection())
            .await
            .map_err(|e| anyhow!("{e:?}"))?;
        loop {
            let f = read_one(&mut self.read).await?;
            if wire::msg_type(&f) == common::MESSAGE_TYPE_SETUP_CONNECTION_SUCCESS {
                return Ok(());
            }
        }
    }

    /// Send an OpenExtendedMiningChannel without waiting for the success.
    async fn send_open(&mut self, worker: &str, request_id: u32) -> anyhow::Result<()> {
        self.send_open_sized(worker, request_id, 8).await
    }

    /// As [`Self::send_open`], with the miner's `min_extranonce_size` spelled
    /// out. Real firmware versions differ here (2 vs 6 bytes on a Bitaxe), and
    /// a pool that groups Extended channels by extranonce size then puts them
    /// in DIFFERENT groups on the same connection.
    async fn send_open_sized(
        &mut self,
        worker: &str,
        request_id: u32,
        min_extranonce_size: u16,
    ) -> anyhow::Result<()> {
        let spec = OpenSpec::Extended {
            request_id,
            nominal_hash_rate: 1.0e12,
            max_target: vec![0xffu8; 32],
            min_extranonce_size,
        };
        self.write
            .write_frame(open_channel_upstream(&spec, worker, request_id)?)
            .await
            .map_err(|e| anyhow!("{e:?}"))
    }

    /// [`Self::open_full`] with an explicit `min_extranonce_size`.
    async fn open_full_sized(
        &mut self,
        worker: &str,
        request_id: u32,
        min_extranonce_size: u16,
    ) -> anyhow::Result<(u32, u32, Vec<u8>)> {
        self.send_open_sized(worker, request_id, min_extranonce_size)
            .await?;
        let info = self
            .await_open_success(mining::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS)
            .await?;
        Ok((
            info.up_channel_id,
            info.group_channel_id,
            info.extranonce_prefix,
        ))
    }

    /// Read until the open success of `want_mt`, stashing everything else.
    ///
    /// The one loop behind `open` / `open_full` / `open_standard`, which each
    /// had their own copy differing only in the message type they waited for and
    /// the part of [`ChannelInfo`] they returned.
    async fn await_open_success(&mut self, want_mt: u8) -> anyhow::Result<ChannelInfo> {
        loop {
            let mut f = read_one(&mut self.read).await?;
            if wire::msg_type(&f) == want_mt {
                let info = parse_open_success(&mut f).ok_or_else(|| anyhow!("bad success"))?;
                self.open_target = Some(info.target.clone());
                return Ok(info);
            }
            self.stash.push(f);
        }
    }

    /// Open an Extended channel; returns `(downstream_channel_id, prefix)`.
    async fn open(&mut self, worker: &str, request_id: u32) -> anyhow::Result<(u32, Vec<u8>)> {
        let (cid, _group, prefix) = self.open_full(worker, request_id).await?;
        Ok((cid, prefix))
    }

    /// Open a Standard channel; returns `(downstream_channel_id, prefix)`.
    async fn open_standard(
        &mut self,
        worker: &str,
        request_id: u32,
    ) -> anyhow::Result<(u32, Vec<u8>)> {
        let spec = OpenSpec::Standard {
            request_id,
            nominal_hash_rate: 1.0e12,
            max_target: vec![0xffu8; 32],
        };
        self.write
            .write_frame(open_channel_upstream(&spec, worker, request_id)?)
            .await
            .map_err(|e| anyhow!("{e:?}"))?;
        let info = self
            .await_open_success(mining::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL_SUCCESS)
            .await?;
        Ok((info.up_channel_id, info.extranonce_prefix))
    }

    async fn update_channel(&mut self, channel_id: u32) -> anyhow::Result<()> {
        let m = UpdateChannelOwned {
            channel_id,
            nominal_hash_rate: 2.0e12,
            max_target: U256Owned::from([0xffu8; 32]),
        };
        self.write
            .write_frame(wire::frame_from(AnyMessageOwned::Mining(
                MiningOwned::UpdateChannel(m),
            )))
            .await
            .map_err(|e| anyhow!("{e:?}"))
    }

    /// Read until SetTarget; returns `(channel_id, target_bytes)`.
    async fn read_until_set_target(&mut self) -> anyhow::Result<(u32, Vec<u8>)> {
        loop {
            let mut f = read_one(&mut self.read).await?;
            if wire::msg_type(&f) == mining::MESSAGE_TYPE_SET_TARGET {
                let mt = wire::msg_type(&f);
                let payload = f.payload();
                if let Ok(Mining::SetTarget(m)) = Mining::try_from((mt, payload)) {
                    return Ok((m.channel_id, m.target.as_bytes().to_vec()));
                }
            }
        }
    }

    async fn submit(&mut self, channel_id: u32, seq: u32) -> anyhow::Result<()> {
        let m = SubmitSharesExtendedOwned {
            channel_id,
            sequence_number: seq,
            job_id: 1,
            nonce: 0,
            ntime: 0,
            version: 0x2000_0000,
            extranonce: B032Owned::try_from(vec![0u8; 8]).unwrap(),
        };
        self.write
            .write_frame(wire::frame_from(AnyMessageOwned::Mining(
                MiningOwned::SubmitSharesExtended(m),
            )))
            .await
            .map_err(|e| anyhow!("{e:?}"))
    }

    async fn submit_standard(&mut self, channel_id: u32, seq: u32) -> anyhow::Result<()> {
        let m = mining::SubmitSharesStandard {
            channel_id,
            sequence_number: seq,
            job_id: 1,
            nonce: 0,
            ntime: 0,
            version: 0x2000_0000,
        };
        self.write
            .write_frame(wire::frame_from(AnyMessageOwned::Mining(
                MiningOwned::SubmitSharesStandard(m),
            )))
            .await
            .map_err(|e| anyhow!("{e:?}"))
    }

    /// Read until a frame of `want` type; returns its channel_id.
    async fn read_until_cid(&mut self, want: u8) -> anyhow::Result<u32> {
        loop {
            let mut f = read_one(&mut self.read).await?;
            if wire::msg_type(&f) == want {
                if let Some(cid) = wire::read_channel_id(&mut f) {
                    return Ok(cid);
                }
            }
        }
    }

    /// Open an Extended channel; returns the OpenSuccess `(channel_id,
    /// group_channel_id, prefix)` the miner sees (all already remapped into
    /// the proxy's downstream id namespace).
    async fn open_full(
        &mut self,
        worker: &str,
        request_id: u32,
    ) -> anyhow::Result<(u32, u32, Vec<u8>)> {
        self.send_open(worker, request_id).await?;
        let info = self
            .await_open_success(mining::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS)
            .await?;
        Ok((
            info.up_channel_id,
            info.group_channel_id,
            info.extranonce_prefix,
        ))
    }

    /// Collect the downstream channel ids that receive a `NewExtendedMiningJob`,
    /// until `want` distinct ids have been seen or `within` elapses. Returns
    /// whatever was collected — the caller asserts, so a missing job fails the
    /// test with the set it did see instead of hanging.
    async fn channels_with_a_job(
        &mut self,
        want: usize,
        within: std::time::Duration,
    ) -> HashSet<u32> {
        let mut seen = HashSet::new();
        for mut f in std::mem::take(&mut self.stash) {
            if wire::msg_type(&f) == mining::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB {
                if let Some(job) = parse_new_extended_job(&mut f) {
                    seen.insert(job.channel_id);
                }
            }
        }
        let _ = tokio::time::timeout(within, async {
            while seen.len() < want {
                let Ok(mut f) = read_one(&mut self.read).await else {
                    break;
                };
                if wire::msg_type(&f) == mining::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB {
                    if let Some(job) = parse_new_extended_job(&mut f) {
                        seen.insert(job.channel_id);
                    }
                }
            }
        })
        .await;
        seen
    }

    /// Read until SetExtranoncePrefix; returns `(channel_id, prefix)`.
    async fn read_until_set_extranonce(&mut self) -> anyhow::Result<(u32, Vec<u8>)> {
        loop {
            let mut f = read_one(&mut self.read).await?;
            if wire::msg_type(&f) == mining::MESSAGE_TYPE_SET_EXTRANONCE_PREFIX {
                let mt = wire::msg_type(&f);
                let payload = f.payload();
                if let Ok(Mining::SetExtranoncePrefix(m)) = Mining::try_from((mt, payload)) {
                    return Ok((m.channel_id, m.extranonce_prefix.as_bytes().to_vec()));
                }
            }
        }
    }
}

#[tokio::test]
async fn relay_forwards_open_share_and_switches_upstream() {
    // Mock pools A (cid 7, prefix AA) and B (cid 99, prefix BB).
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let pool_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = pool_b.local_addr().unwrap();
    let (a_tx, mut a_rx) = mpsc::unbounded_channel::<u32>();
    let (b_tx, mut b_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));
    tokio::spawn(mock_pool(
        pool_b,
        vec![0xBB; 8],
        99,
        NoiseKeys::generate(),
        b_tx,
    ));

    // Proxy: default upstream = pool A.
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let pool = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(pool.clone()),
        orders: crate::orders::OrderStore::new(pool.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    // Miner connects + opens → lands on pool A.
    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    let (down_cid, prefix1) = miner.open("bc1qSELLER.rig1", 1).await.unwrap();
    assert_eq!(prefix1, vec![0xAA; 8], "idle → seller default pool A");

    // Submit → reaches pool A; success comes back on the stable downstream cid.
    miner.submit(down_cid, 0).await.unwrap();
    assert_eq!(a_rx.recv().await.unwrap(), 7, "submit reached pool A");
    let ok_cid = miner
        .read_until_cid(mining::MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS)
        .await
        .unwrap();
    assert_eq!(
        ok_cid, down_cid,
        "success remapped to downstream channel id"
    );

    // Rent: switch the session to pool B.
    let sess = loop {
        if let Some(s) = registry.get_all("bc1qSELLER.rig1").await.into_iter().next() {
            break s;
        }
        tokio::task::yield_now().await;
    };
    sess.switch_to("o1".to_string(), ext_target(&b_addr.to_string(), "acctB"))
        .await
        .unwrap();

    // Miner is re-pointed to pool B (new extranonce prefix), same channel id.
    let (re_cid, prefix2) = miner.read_until_set_extranonce().await.unwrap();
    assert_eq!(prefix2, vec![0xBB; 8], "rented → buyer pool B");
    assert_eq!(re_cid, down_cid, "re-point keeps the downstream channel id");

    // Submit again → now reaches pool B; the proxy rewrote down cid → pool B's 99.
    miner.submit(down_cid, 1).await.unwrap();
    assert_eq!(
        b_rx.recv().await.unwrap(),
        99,
        "submit reached pool B (cid remapped)"
    );
    let ok_cid2 = miner
        .read_until_cid(mining::MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS)
        .await
        .unwrap();
    assert_eq!(
        ok_cid2, down_cid,
        "success still on stable downstream channel id"
    );
}

#[tokio::test]
async fn relay_supports_multiple_channels_on_one_connection() {
    // Pool A assigns cids 7, 8; pool B assigns 99, 100.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let pool_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = pool_b.local_addr().unwrap();
    let (a_tx, mut a_rx) = mpsc::unbounded_channel::<u32>();
    let (b_tx, mut b_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));
    tokio::spawn(mock_pool(
        pool_b,
        vec![0xBB; 8],
        99,
        NoiseKeys::generate(),
        b_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let pool = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(pool.clone()),
        orders: crate::orders::OrderStore::new(pool.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    // First channel (bootstrap, request_id 1) + a second channel (request_id 2).
    let (cid1, _) = miner.open("bc1qSELLER.rig1", 1).await.unwrap();
    let (cid2, _) = miner.open("bc1qSELLER.rig1", 2).await.unwrap();
    assert_ne!(cid1, cid2, "each channel gets a distinct downstream id");

    // Submit on each channel → both reach pool A on distinct upstream cids.
    miner.submit(cid1, 0).await.unwrap();
    miner.submit(cid2, 0).await.unwrap();
    let mut seen = vec![a_rx.recv().await.unwrap(), a_rx.recv().await.unwrap()];
    seen.sort_unstable();
    assert_eq!(seen, vec![7, 8], "both channels' submits reached pool A");

    // Switch both channels to pool B.
    let sess = loop {
        if let Some(s) = registry.get_all("bc1qSELLER.rig1").await.into_iter().next() {
            break s;
        }
        tokio::task::yield_now().await;
    };
    sess.switch_to("o1".to_string(), ext_target(&b_addr.to_string(), "acctB"))
        .await
        .unwrap();

    // Both channels are re-pointed (two SetExtranoncePrefix, same down cids).
    let (rc1, _) = miner.read_until_set_extranonce().await.unwrap();
    let (rc2, _) = miner.read_until_set_extranonce().await.unwrap();
    let mut repointed = vec![rc1, rc2];
    repointed.sort_unstable();
    let mut expected = vec![cid1, cid2];
    expected.sort_unstable();
    assert_eq!(repointed, expected, "both channels re-pointed, ids stable");

    // Submit on both → reach pool B on its distinct cids.
    miner.submit(cid1, 1).await.unwrap();
    miner.submit(cid2, 1).await.unwrap();
    let mut seen_b = vec![b_rx.recv().await.unwrap(), b_rx.recv().await.unwrap()];
    seen_b.sort_unstable();
    assert_eq!(
        seen_b,
        vec![99, 100],
        "both channels' submits reached pool B"
    );
}

#[tokio::test]
async fn vardiff_set_target_forwards_to_miner() {
    // Pool answers the miner's UpdateChannel with a SetTarget; the proxy
    // forwards it back, remapped to the downstream channel id.
    let pool = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = pool.local_addr().unwrap();
    let (tx, _rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool(pool, vec![0xAA; 8], 7, NoiseKeys::generate(), tx));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let pool = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(pool.clone()),
        orders: crate::orders::OrderStore::new(pool.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&addr.to_string(), "acct"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    let (down_cid, _) = miner.open("bc1qSELLER.rig1", 1).await.unwrap();

    miner.update_channel(down_cid).await.unwrap();
    let (cid, target) = miner.read_until_set_target().await.unwrap();
    assert_eq!(cid, down_cid, "SetTarget remapped to downstream channel id");
    assert_eq!(
        target,
        vec![0x33u8; 32],
        "pool's new target reached the miner"
    );
}

/// A pool that completes the first channel open, then signals + ignores any
/// further opens (leaving them pending at the proxy).
async fn mock_pool_stall(
    listener: TcpListener,
    keys: NoiseKeys,
    ignored: mpsc::UnboundedSender<u32>,
) -> anyhow::Result<()> {
    let (sock, _) = listener.accept().await?;
    let _ = sock.set_nodelay(true);
    let stream = accept_noise_connection(sock, keys.public(), keys.secret(), CERT_VALIDITY)
        .await
        .map_err(|e| anyhow!("{e:?}"))?;
    let (mut read, mut write) = stream.into_split();
    loop {
        let f = read_one(&mut read).await?;
        if wire::msg_type(&f) == common::MESSAGE_TYPE_SETUP_CONNECTION {
            break;
        }
    }
    write
        .write_frame(setup_success(0))
        .await
        .map_err(|e| anyhow!("{e:?}"))?;
    let mut opened = 0;
    while let Ok(mut f) = read_one(&mut read).await {
        let is_open = matches!(
            wire::msg_type(&f),
            mining::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL
                | mining::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL
        );
        if !is_open {
            continue;
        }
        let Some(open) = parse_miner_open(&mut f) else {
            continue;
        };
        if opened == 0 {
            opened += 1;
            let info = ChannelInfo {
                request_id: open.spec.request_id(),
                up_channel_id: 7,
                extranonce_prefix: vec![0xAA; 8],
                target: vec![0xffu8; 32],
                extranonce_size: 8,
                group_channel_id: 0,
            };
            write
                .write_frame(open_success_downstream(
                    &open.spec,
                    7,
                    info.group_channel_id,
                    &info,
                )?)
                .await
                .map_err(|e| anyhow!("{e:?}"))?;
        } else {
            let _ = ignored.send(open.spec.request_id()); // stall this open
        }
    }
    Ok(())
}

#[tokio::test]
async fn switch_abandons_pending_open_with_error() {
    // Pool A completes the first open then stalls the second; pool B normal.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let pool_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = pool_b.local_addr().unwrap();
    let (ign_tx, mut ign_rx) = mpsc::unbounded_channel::<u32>();
    let (b_tx, _b_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool_stall(pool_a, NoiseKeys::generate(), ign_tx));
    tokio::spawn(mock_pool(
        pool_b,
        vec![0xBB; 8],
        99,
        NoiseKeys::generate(),
        b_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let pool = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(pool.clone()),
        orders: crate::orders::OrderStore::new(pool.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    let _ = miner.open("bc1qSELLER.rig1", 1).await.unwrap(); // first channel ok
    miner.send_open("bc1qSELLER.rig1", 2).await.unwrap(); // second → stalls upstream
    ign_rx
        .recv()
        .await
        .expect("pool A received + stalled open #2");

    // Switch to pool B: the in-flight open #2 must be abandoned with an error.
    let sess = loop {
        if let Some(s) = registry.get_all("bc1qSELLER.rig1").await.into_iter().next() {
            break s;
        }
        tokio::task::yield_now().await;
    };
    sess.switch_to("o1".to_string(), ext_target(&b_addr.to_string(), "acctB"))
        .await
        .unwrap();

    let err_request_id = miner
        .read_until_cid(mining::MESSAGE_TYPE_OPEN_MINING_CHANNEL_ERROR)
        .await
        .unwrap();
    assert_eq!(err_request_id, 2, "pending open #2 abandoned with an error");
}

#[tokio::test]
async fn delivered_work_is_credited_to_the_rental_order() {
    // Default pool A (idle) + buyer pool B (rented).
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let pool_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = pool_b.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel::<u32>();
    let (b_tx, mut b_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));
    tokio::spawn(mock_pool(
        pool_b,
        vec![0xBB; 8],
        99,
        NoiseKeys::generate(),
        b_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let pool = crate::db::test_pool().await;
    let orders = crate::orders::OrderStore::new(pool.clone());
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(pool.clone()),
        orders: orders.clone(),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    let (down_cid, _) = miner.open("bc1qSELLER.rig1", 1).await.unwrap();

    // Rent: create an order and switch the session onto buyer pool B.
    let order = orders
        .create(
            "bc1qSELLER.rig1".into(),
            ext_target(&b_addr.to_string(), "acctB"),
            None,
            0,
            0.0,
            0.0,
        )
        .await
        .unwrap();
    let sess = loop {
        if let Some(s) = registry.get_all("bc1qSELLER.rig1").await.into_iter().next() {
            break s;
        }
        tokio::task::yield_now().await;
    };
    sess.switch_to(order.id.clone(), ext_target(&b_addr.to_string(), "acctB"))
        .await
        .unwrap();
    let _ = miner.read_until_set_extranonce().await.unwrap();

    // Submit K accepted shares.
    let k = 3u64;
    for seq in 0..k {
        miner.submit(down_cid, seq as u32).await.unwrap();
        b_rx.recv().await.unwrap(); // pool B received the submit
    }

    // Work is buffered as the successes are forwarded; flush each poll to
    // drain it to the DB (bounded, so a regression fails instead of hanging).
    let mut credited = orders.get(&order.id).await.unwrap().unwrap();
    for _ in 0..100_000 {
        if credited.accepted_shares >= k {
            break;
        }
        tokio::task::yield_now().await;
        orders.flush().await;
        credited = orders.get(&order.id).await.unwrap().unwrap();
    }
    assert_eq!(
        credited.accepted_shares, k,
        "accepted shares credited to order"
    );
    assert_eq!(
        credited.submitted_shares, k,
        "submitted shares tracked on order"
    );
    let expected = translate::difficulty_from_target(&diff1_target()) * k as f64;
    assert!(credited.delivered_work > 0.0, "delivered work measured");
    assert!(
        (credited.delivered_work - expected).abs() <= expected * 1e-6 + f64::MIN_POSITIVE,
        "delivered_work {} ~= {} (diff-weighted)",
        credited.delivered_work,
        expected
    );
}

#[tokio::test]
async fn upstream_authenticates_pool_authority() {
    // Pool with a known authority keypair.
    let pool = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = pool.local_addr().unwrap();
    let pool_keys = NoiseKeys::generate();
    let pool_pubkey = pool_keys.public_b58();
    let (tx, _rx) = mpsc::unbounded_channel();
    tokio::spawn(mock_pool(pool, vec![0xAA; 8], 7, pool_keys, tx));

    // Pinning the correct authority key: the upstream handshake succeeds.
    let mut target = ext_target(&addr.to_string(), "acct");
    target.authority_pubkey = Some(pool_pubkey);
    assert!(
        probe_sv2(&target).await.is_ok(),
        "correct authority key should authenticate"
    );
}

#[tokio::test]
async fn upstream_rejects_wrong_pool_authority() {
    let pool = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = pool.local_addr().unwrap();
    let pool_keys = NoiseKeys::generate();
    let (tx, _rx) = mpsc::unbounded_channel();
    tokio::spawn(mock_pool(pool, vec![0xAA; 8], 7, pool_keys, tx));

    // Pinning a different authority key: the handshake must fail.
    let mut target = ext_target(&addr.to_string(), "acct");
    target.authority_pubkey = Some(NoiseKeys::generate().public_b58());
    assert!(
        probe_sv2(&target).await.is_err(),
        "wrong authority key must be rejected"
    );
}

#[tokio::test]
async fn unregistered_worker_is_rejected() {
    // Register-only: a worker with no rig is refused at channel-open, before
    // any upstream is contacted (no mock pool needed).
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let pool = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(pool.clone()),
        orders: crate::orders::OrderStore::new(pool.clone()),
    };
    // No rig registered for the worker.
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    assert!(
        miner.open("bc1qUNREGISTERED", 1).await.is_err(),
        "unregistered worker open must fail (connection closed)"
    );
    assert!(registry.get_all("bc1qUNREGISTERED").await.is_empty());
}

/// A mock pool that groups the Extended channel the way the real pool does:
/// its OpenSuccess carries a distinct `group_channel_id`, and it then
/// broadcasts ONE `NewExtendedMiningJob` addressed to that GROUP id (not the
/// channel id). Exercises the proxy's group-id remapping.
async fn mock_pool_group(listener: TcpListener, keys: NoiseKeys) -> anyhow::Result<()> {
    let (sock, _) = listener.accept().await?;
    let _ = sock.set_nodelay(true);
    let stream = accept_noise_connection(sock, keys.public(), keys.secret(), CERT_VALIDITY)
        .await
        .map_err(|e| anyhow!("pool noise: {e:?}"))?;
    let (mut read, mut write) = stream.into_split();
    loop {
        let f = read_one(&mut read).await?;
        if wire::msg_type(&f) == common::MESSAGE_TYPE_SETUP_CONNECTION {
            break;
        }
    }
    write
        .write_frame(setup_success(0))
        .await
        .map_err(|e| anyhow!("{e:?}"))?;
    while let Ok(mut f) = read_one(&mut read).await {
        if wire::msg_type(&f) == mining::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL {
            let Some(open) = parse_miner_open(&mut f) else {
                continue;
            };
            // Channel id 10, a DISTINCT group id 77 (mimics the pool's group).
            let success = MiningOwned::OpenExtendedMiningChannelSuccess(
                OpenExtendedMiningChannelSuccessOwned {
                    request_id: open.spec.request_id(),
                    channel_id: 10,
                    target: U256Owned::try_from(diff1_target()).unwrap(),
                    extranonce_size: 8,
                    extranonce_prefix: B032Owned::try_from(vec![0xCC; 8]).unwrap(),
                    group_channel_id: 77,
                },
            );
            write
                .write_frame(wire::frame_from(AnyMessageOwned::Mining(success)))
                .await
                .map_err(|e| anyhow!("{e:?}"))?;
            // The job is broadcast to the GROUP id (77), not the channel (10).
            let empty_path: Vec<U256Owned> = vec![];
            let job = mining::NewExtendedMiningJobOwned {
                channel_id: 77,
                job_id: 1,
                ntime_start: Sv2OptionOwned::new(None),
                version: 0x2000_0000,
                version_rolling_allowed: true,
                merkle_path: Seq0255Owned::new(empty_path).unwrap(),
                coinbase_tx_prefix: B064KOwned::try_from(vec![]).unwrap(),
                coinbase_tx_suffix: B064KOwned::try_from(vec![]).unwrap(),
            };
            write
                .write_frame(wire::frame_from(AnyMessageOwned::Mining(
                    MiningOwned::NewExtendedMiningJob(job),
                )))
                .await
                .map_err(|e| anyhow!("{e:?}"))?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn group_broadcast_job_reaches_miner() {
    // Regression: Extended channels are grouped, so the pool broadcasts
    // NewExtendedMiningJob to the group_channel_id — not the channel id. The
    // proxy must remap the group id into its downstream namespace, else the
    // job is dropped (down_cid=None) and the miner never starts real work.
    let pool = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = pool.local_addr().unwrap();
    tokio::spawn(mock_pool_group(pool, NoiseKeys::generate()));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: crate::orders::OrderStore::new(db.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&addr.to_string(), "acct"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    let (down_cid, down_group, prefix) = miner.open_full("bc1qSELLER.rig1", 1).await.unwrap();
    assert_eq!(
        prefix,
        vec![0xCC; 8],
        "miner sees the pool's extranonce prefix"
    );
    assert_ne!(
        down_group, 0,
        "Extended OpenSuccess carries a remapped group id"
    );
    assert_ne!(
        down_group, down_cid,
        "group id is distinct from the channel id"
    );

    // The group-broadcast job must reach the miner, remapped to the
    // downstream group id (before the fix it was dropped as unmapped).
    let job_cid = tokio::time::timeout(
        Duration::from_secs(5),
        miner.read_until_cid(mining::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB),
    )
    .await
    .expect("group-broadcast job was dropped (not remapped) — timed out")
    .unwrap();
    assert_eq!(
        job_cid, down_group,
        "group-broadcast job remapped to the downstream group id"
    );
}

const GROUP_SMALL: u32 = 77;
const GROUP_LARGE: u32 = 88;

/// A mock pool that groups Extended channels BY EXTRANONCE SIZE — what the real
/// pool does (`groups.group_for_size`). Two same-rig miners asking for different
/// sizes therefore land in TWO groups on the SAME upstream connection. After
/// both are open it broadcasts one job, addressed to the small group only.
async fn mock_pool_two_groups(listener: TcpListener, keys: NoiseKeys) -> anyhow::Result<()> {
    let (sock, _) = listener.accept().await?;
    let _ = sock.set_nodelay(true);
    let stream = accept_noise_connection(sock, keys.public(), keys.secret(), CERT_VALIDITY)
        .await
        .map_err(|e| anyhow!("pool noise: {e:?}"))?;
    let (mut read, mut write) = stream.into_split();
    loop {
        let f = read_one(&mut read).await?;
        if wire::msg_type(&f) == common::MESSAGE_TYPE_SETUP_CONNECTION {
            break;
        }
    }
    write
        .write_frame(setup_success(0))
        .await
        .map_err(|e| anyhow!("{e:?}"))?;
    let mut next_cid = 10u32;
    let mut opened = 0u32;
    while let Ok(mut f) = read_one(&mut read).await {
        if wire::msg_type(&f) != mining::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL {
            continue;
        }
        let Some(open) = parse_miner_open(&mut f) else {
            continue;
        };
        let size = match &open.spec {
            OpenSpec::Extended {
                min_extranonce_size,
                ..
            } => *min_extranonce_size,
            _ => continue,
        };
        let group = if size <= 2 { GROUP_SMALL } else { GROUP_LARGE };
        let cid = next_cid;
        next_cid += 1;
        let success =
            MiningOwned::OpenExtendedMiningChannelSuccess(OpenExtendedMiningChannelSuccessOwned {
                request_id: open.spec.request_id(),
                channel_id: cid,
                target: U256Owned::try_from(diff1_target()).unwrap(),
                extranonce_size: size,
                extranonce_prefix: B032Owned::try_from(vec![0xCC; 8]).unwrap(),
                group_channel_id: group,
            });
        write
            .write_frame(wire::frame_from(AnyMessageOwned::Mining(success)))
            .await
            .map_err(|e| anyhow!("{e:?}"))?;
        opened += 1;
        if opened == 2 {
            let empty_path: Vec<U256Owned> = vec![];
            let job = mining::NewExtendedMiningJobOwned {
                channel_id: GROUP_SMALL,
                job_id: 1,
                ntime_start: Sv2OptionOwned::new(None),
                version: 0x2000_0000,
                version_rolling_allowed: true,
                merkle_path: Seq0255Owned::new(empty_path).unwrap(),
                coinbase_tx_prefix: B064KOwned::try_from(vec![]).unwrap(),
                coinbase_tx_suffix: B064KOwned::try_from(vec![]).unwrap(),
            };
            write
                .write_frame(wire::frame_from(AnyMessageOwned::Mining(
                    MiningOwned::NewExtendedMiningJob(job),
                )))
                .await
                .map_err(|e| anyhow!("{e:?}"))?;
        }
    }
    Ok(())
}

/// A group-broadcast job must reach ONLY the members of that group.
///
/// Observed on a live rig: a Bitaxe on firmware 2.15.1 asks for a 2-byte
/// extranonce where 2.14 asks for 6, so the pool put them in different groups on
/// the shared upstream. The proxy collapsed every upstream group onto ONE
/// downstream id and fanned every group job to every Extended member, so each
/// miner also received the other group's job — built for an extranonce layout
/// its channel does not have. It hashed that and the pool rejected the result
/// (`job-not-found`, then `difficulty-too-low` once the ids lined up again).
///
/// Both assertions fail without the fix: the two miners were handed the same
/// downstream group id, and the job leaked into the second miner.
#[tokio::test]
async fn a_group_job_reaches_only_the_members_of_its_own_group() {
    let pool = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = pool.local_addr().unwrap();
    tokio::spawn(mock_pool_two_groups(pool, NoiseKeys::generate()));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: crate::orders::OrderStore::new(db.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.mixed",
        ext_target(&addr.to_string(), "acct"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });

    // Two same-rig miners, different extranonce appetites — the 2.15.1/2.14 mix.
    let mut small = MockMiner::connect(proxy_addr).await.unwrap();
    small.setup().await.unwrap();
    let (_cid_s, group_s, _) = small
        .open_full_sized("bc1qSELLER.mixed", 1, 2)
        .await
        .unwrap();

    let mut large = MockMiner::connect(proxy_addr).await.unwrap();
    large.setup().await.unwrap();
    let (_cid_l, group_l, _) = large
        .open_full_sized("bc1qSELLER.mixed", 1, 6)
        .await
        .unwrap();

    // Two upstream groups must stay two downstream groups. Collapsing them is
    // what let a job cross over in the first place.
    assert_ne!(
        group_s, group_l,
        "channels the pool put in different groups must keep different downstream group ids"
    );

    // The job addressed to the small group reaches its member, remapped.
    let job_cid = tokio::time::timeout(
        Duration::from_secs(5),
        small.read_until_cid(mining::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB),
    )
    .await
    .expect("group job never reached the member it belongs to")
    .unwrap();
    assert_eq!(
        job_cid, group_s,
        "job remapped to that group's downstream id"
    );

    // And must not reach the other group's member at all.
    let leaked = tokio::time::timeout(
        Duration::from_secs(2),
        large.read_until_cid(mining::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB),
    )
    .await;
    assert!(
        leaked.is_err(),
        "a job for the other group leaked to this miner — it would hash the wrong coinbase"
    );
}

/// A pool that completes the channel open (cid 99) and then *immediately*
/// broadcasts a `NewExtendedMiningJob` addressed to that channel — like a real
/// pool bootstrapping a freshly opened channel right after its OpenSuccess.
async fn mock_pool_job_after_open(listener: TcpListener, keys: NoiseKeys) -> anyhow::Result<()> {
    let (sock, _) = listener.accept().await?;
    let _ = sock.set_nodelay(true);
    let stream = accept_noise_connection(sock, keys.public(), keys.secret(), CERT_VALIDITY)
        .await
        .map_err(|e| anyhow!("pool noise: {e:?}"))?;
    let (mut read, mut write) = stream.into_split();
    loop {
        let f = read_one(&mut read).await?;
        if wire::msg_type(&f) == common::MESSAGE_TYPE_SETUP_CONNECTION {
            break;
        }
    }
    write
        .write_frame(setup_success(0))
        .await
        .map_err(|e| anyhow!("{e:?}"))?;
    while let Ok(mut f) = read_one(&mut read).await {
        if wire::msg_type(&f) == mining::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL {
            let Some(open) = parse_miner_open(&mut f) else {
                continue;
            };
            let info = ChannelInfo {
                request_id: open.spec.request_id(),
                up_channel_id: 99,
                extranonce_prefix: vec![0xBB; 8],
                target: diff1_target(),
                extranonce_size: 8,
                group_channel_id: 0,
            };
            write
                .write_frame(open_success_downstream(&open.spec, 99, 0, &info)?)
                .await
                .map_err(|e| anyhow!("{e:?}"))?;
            // Bootstrap job, sent right after OpenSuccess to the channel id.
            let empty_path: Vec<U256Owned> = vec![];
            let job = mining::NewExtendedMiningJobOwned {
                channel_id: 99,
                job_id: 7,
                ntime_start: Sv2OptionOwned::new(None),
                version: 0x2000_0000,
                version_rolling_allowed: true,
                merkle_path: Seq0255Owned::new(empty_path).unwrap(),
                coinbase_tx_prefix: B064KOwned::try_from(vec![]).unwrap(),
                coinbase_tx_suffix: B064KOwned::try_from(vec![]).unwrap(),
            };
            write
                .write_frame(wire::frame_from(AnyMessageOwned::Mining(
                    MiningOwned::NewExtendedMiningJob(job),
                )))
                .await
                .map_err(|e| anyhow!("{e:?}"))?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn switch_delivers_new_upstream_initial_job() {
    // Regression: on a rental switch the proxy opens a fresh channel on the
    // new upstream, then the steady reader takes over the same socket. The
    // job the new pool broadcasts right after OpenSuccess must reach the miner
    // (remapped to its stable downstream channel id) — i.e. the reader must
    // already be on the new generation when it processes that first frame, and
    // the post-OpenSuccess frames buffered on the socket must not be lost.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let pool_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = pool_b.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));
    tokio::spawn(mock_pool_job_after_open(pool_b, NoiseKeys::generate()));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: crate::orders::OrderStore::new(db.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    let (down_cid, _) = miner.open("bc1qSELLER.rig1", 1).await.unwrap();

    // Rent: switch onto pool B, which sends a job right after the reopen.
    let sess = loop {
        if let Some(s) = registry.get_all("bc1qSELLER.rig1").await.into_iter().next() {
            break s;
        }
        tokio::task::yield_now().await;
    };
    sess.switch_to("o1".to_string(), ext_target(&b_addr.to_string(), "acctB"))
        .await
        .unwrap();

    // The new upstream's bootstrap job must reach the miner, remapped to the
    // stable downstream channel id (read_until_cid skips the switch's
    // SetExtranoncePrefix/SetTarget re-point frames).
    let job_cid = tokio::time::timeout(
        Duration::from_secs(5),
        miner.read_until_cid(mining::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB),
    )
    .await
    .expect("new upstream's post-switch job was dropped — timed out")
    .unwrap();
    assert_eq!(
        job_cid, down_cid,
        "post-switch job remapped to the stable downstream channel id"
    );
}

/// A pool that completes one channel open then drops the connection AND its
/// listener — simulating a pool that goes away mid-rental (reconnects refused).
async fn mock_pool_drop_once(listener: TcpListener, keys: NoiseKeys) -> anyhow::Result<()> {
    let (sock, _) = listener.accept().await?;
    let _ = sock.set_nodelay(true);
    let stream = accept_noise_connection(sock, keys.public(), keys.secret(), CERT_VALIDITY)
        .await
        .map_err(|e| anyhow!("pool noise: {e:?}"))?;
    let (mut read, mut write) = stream.into_split();
    loop {
        let f = read_one(&mut read).await?;
        if wire::msg_type(&f) == common::MESSAGE_TYPE_SETUP_CONNECTION {
            break;
        }
    }
    write
        .write_frame(setup_success(0))
        .await
        .map_err(|e| anyhow!("{e:?}"))?;
    while let Ok(mut f) = read_one(&mut read).await {
        if wire::msg_type(&f) == mining::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL {
            let Some(open) = parse_miner_open(&mut f) else {
                continue;
            };
            let info = ChannelInfo {
                request_id: open.spec.request_id(),
                up_channel_id: 99,
                extranonce_prefix: vec![0xBB; 8],
                target: diff1_target(),
                extranonce_size: 8,
                group_channel_id: 0,
            };
            write
                .write_frame(open_success_downstream(&open.spec, 99, 0, &info)?)
                .await
                .map_err(|e| anyhow!("{e:?}"))?;
            break;
        }
    }
    // Return → drops the connection (EOF to the proxy) + the listener (port
    // freed), so the proxy's reconnect to the primary is refused → fail over.
    Ok(())
}

#[tokio::test]
async fn mid_rental_failover_to_fallback_on_primary_drop() {
    // Rental primary serves the open then drops; the supervisor must reconnect,
    // find the primary gone, and fail over to the fallback pool.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_addr = primary.local_addr().unwrap();
    let pool_fb = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fb_addr = pool_fb.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel::<u32>();
    let (fb_tx, _fb_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));
    tokio::spawn(mock_pool_drop_once(primary, NoiseKeys::generate()));
    tokio::spawn(mock_pool(
        pool_fb,
        vec![0xCC; 8],
        55,
        NoiseKeys::generate(),
        fb_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let orders = crate::orders::OrderStore::new(db.clone());
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: orders.clone(),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    let (_down_cid, _) = miner.open("bc1qSELLER.rig1", 1).await.unwrap();

    let order = orders
        .create(
            "bc1qSELLER.rig1".into(),
            ext_target(&primary_addr.to_string(), "acctP"),
            Some(ext_target(&fb_addr.to_string(), "acctFB")),
            0,
            0.0,
            0.0,
        )
        .await
        .unwrap();
    let sess = loop {
        if let Some(s) = registry.get_all("bc1qSELLER.rig1").await.into_iter().next() {
            break s;
        }
        tokio::task::yield_now().await;
    };
    // Lands on the primary; the primary then drops → supervisor fails over.
    sess.switch_to_order(order.id.clone()).await.unwrap();

    // The miner is eventually re-pointed to the fallback (0xCC) by the supervisor.
    let mut got_fb = false;
    for _ in 0..50 {
        let res =
            tokio::time::timeout(Duration::from_secs(5), miner.read_until_set_extranonce()).await;
        let Ok(Ok((_, prefix))) = res else { break };
        if prefix == vec![0xCC; 8] {
            got_fb = true;
            break;
        }
    }
    assert!(
        got_fb,
        "supervisor failed the dropped primary over to the fallback pool"
    );
}

#[tokio::test]
async fn switch_falls_back_when_primary_pool_is_down() {
    // Rental primary points at a dead port; fallback = a live pool. switch_to_order
    // must try the primary, fail fast, and land on the fallback.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead); // free the port → connect refused
    let pool_fb = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fb_addr = pool_fb.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel::<u32>();
    let (fb_tx, _fb_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));
    tokio::spawn(mock_pool(
        pool_fb,
        vec![0xCC; 8],
        55,
        NoiseKeys::generate(),
        fb_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let orders = crate::orders::OrderStore::new(db.clone());
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: orders.clone(),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    let (down_cid, _) = miner.open("bc1qSELLER.rig1", 1).await.unwrap();

    let order = orders
        .create(
            "bc1qSELLER.rig1".into(),
            ext_target(&dead_addr.to_string(), "acctDead"),
            Some(ext_target(&fb_addr.to_string(), "acctFB")),
            0,
            0.0,
            0.0,
        )
        .await
        .unwrap();

    let sess = loop {
        if let Some(s) = registry.get_all("bc1qSELLER.rig1").await.into_iter().next() {
            break s;
        }
        tokio::task::yield_now().await;
    };
    sess.switch_to_order(order.id.clone()).await.unwrap();

    // Landed on the fallback: the miner is re-pointed to FB's extranonce prefix.
    let (re_cid, prefix) = miner.read_until_set_extranonce().await.unwrap();
    assert_eq!(
        prefix,
        vec![0xCC; 8],
        "primary down → switched to fallback pool"
    );
    assert_eq!(re_cid, down_cid);
    assert_eq!(sess.status().await.routing, "rented");
}

#[tokio::test]
async fn force_reconnect_drops_the_miner_connection() {
    // An operator pool change (idle-pool edit / rent / revert) calls
    // force_reconnect; the proxy must close the miner connection so it
    // reconnects and re-handshakes against the new upstream — instead of a
    // live re-point the miner might ignore and keep wasting shares on.
    let pool = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool_addr = pool.local_addr().unwrap();
    let (tx, _rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool(pool, vec![0xAB; 8], 9, NoiseKeys::generate(), tx));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let orders = crate::orders::OrderStore::new(db.clone());
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        // Short idle-grace so the post-drop deregistration is observable in the
        // test window (the miner here does not reconnect).
        sv2_rigs: Arc::new(Sv2RigRegistry::with_grace(Duration::from_millis(50))),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: orders.clone(),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&pool_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    miner.open("bc1qSELLER.rig1", 1).await.unwrap();

    // Grab the live session and force a reconnect.
    let sess = loop {
        if let Some(s) = registry.get_all("bc1qSELLER.rig1").await.into_iter().next() {
            break s;
        }
        tokio::task::yield_now().await;
    };
    sess.force_reconnect();

    // The miner's connection must close (drain any queued frames first).
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if read_one(&mut miner.read).await.is_err() {
                return true;
            }
        }
    })
    .await
    .expect("force_reconnect should close the miner connection within 5s");
    assert!(closed);
    // And the session is deregistered after the connection tears down.
    let gone = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if registry.get_all("bc1qSELLER.rig1").await.is_empty() {
                return true;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("session should deregister after a forced reconnect");
    assert!(gone);
}

#[tokio::test]
async fn connect_with_active_rental_opens_on_buyer_directly() {
    // Reconnect-resume: when an order is already active as the miner connects,
    // the first channel opens straight on the buyer's pool (no idle-then-switch
    // round-trip) and the session reads rented immediately.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap(); // rig idle pool
    let a_addr = pool_a.local_addr().unwrap();
    let pool_b = TcpListener::bind("127.0.0.1:0").await.unwrap(); // buyer pool
    let b_addr = pool_b.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel::<u32>();
    let (b_tx, _b_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));
    tokio::spawn(mock_pool(
        pool_b,
        vec![0xBB; 8],
        99,
        NoiseKeys::generate(),
        b_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let orders = crate::orders::OrderStore::new(db.clone());
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: orders.clone(),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    // Rental already active for this worker, targeting buyer pool B.
    let order = orders
        .create(
            "bc1qSELLER.rig1".into(),
            ext_target(&b_addr.to_string(), "acctB"),
            None,
            0,
            0.0,
            0.0,
        )
        .await
        .unwrap();

    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    let (_down_cid, prefix) = miner.open("bc1qSELLER.rig1", 1).await.unwrap();
    assert_eq!(
        prefix,
        vec![0xBB; 8],
        "first channel opened directly on the buyer pool"
    );

    let st = loop {
        if let Some(s) = registry.aggregated_status("bc1qSELLER.rig1").await {
            break s;
        }
        tokio::task::yield_now().await;
    };
    assert_eq!(st.routing, "rented", "session is rented on connect");
    assert_eq!(st.order_id.as_deref(), Some(order.id.as_str()));
}

#[tokio::test]
async fn connect_with_active_rental_opens_on_the_fallback_when_the_primary_is_down() {
    // The order's primary pool is down when the miner connects: the first
    // channel opens on the order's fallback pool, not on the seller's pool.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap(); // rig idle pool
    let a_addr = pool_a.local_addr().unwrap();
    let pool_fb = TcpListener::bind("127.0.0.1:0").await.unwrap(); // buyer fallback
    let fb_addr = pool_fb.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel::<u32>();
    let (fb_tx, _fb_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));
    tokio::spawn(mock_pool(
        pool_fb,
        vec![0xCC; 8],
        99,
        NoiseKeys::generate(),
        fb_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let db = crate::db::test_pool().await;
    let orders = crate::orders::OrderStore::new(db.clone());
    let ctx = ProxyContext {
        default_target: None,
        registry: crate::registry::Registry::new(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: orders.clone(),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    orders
        .create(
            "bc1qSELLER.rig1".into(),
            ext_target(&dead_addr().await, "acctDead"),
            Some(ext_target(&fb_addr.to_string(), "acctFb")),
            0,
            0.0,
            0.0,
        )
        .await
        .unwrap();

    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    let (_down_cid, prefix) = miner.open("bc1qSELLER.rig1", 1).await.unwrap();
    assert_eq!(
        prefix,
        vec![0xCC; 8],
        "primary down at connect → first channel opened on the fallback pool"
    );
}

#[tokio::test]
async fn concurrent_switches_leave_a_consistent_session() {
    // Two switches fired at once must serialize (the switch lock) and leave the
    // session internally consistent: `routing`/`order_id` agree with the active
    // upstream, and a submit reaches exactly that pool on its remapped cid.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let pool_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = pool_b.local_addr().unwrap();
    let pool_c = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c_addr = pool_c.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel::<u32>();
    let (b_tx, mut b_rx) = mpsc::unbounded_channel::<u32>();
    let (c_tx, mut c_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));
    tokio::spawn(mock_pool(
        pool_b,
        vec![0xBB; 8],
        99,
        NoiseKeys::generate(),
        b_tx,
    ));
    tokio::spawn(mock_pool(
        pool_c,
        vec![0xCC; 8],
        199,
        NoiseKeys::generate(),
        c_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: crate::orders::OrderStore::new(db.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    let (down_cid, _) = miner.open("bc1qSELLER.rig1", 1).await.unwrap();

    let sess = loop {
        if let Some(s) = registry.get_all("bc1qSELLER.rig1").await.into_iter().next() {
            break s;
        }
        tokio::task::yield_now().await;
    };

    // Fire both switches concurrently; the switch lock serializes them.
    let b_url = b_addr.to_string();
    let c_url = c_addr.to_string();
    let (rb, rc) = tokio::join!(
        sess.switch_to("oB".to_string(), ext_target(&b_url, "acctB")),
        sess.switch_to("oC".to_string(), ext_target(&c_url, "acctC")),
    );
    rb.unwrap();
    rc.unwrap();

    // Whichever won, routing/order and the active upstream must agree, and a
    // submit must reach that same pool (its remapped upstream cid).
    let st = sess.status().await;
    assert_eq!(st.routing, "rented");
    miner.submit(down_cid, 0).await.unwrap();
    match st.order_id.as_deref() {
        Some("oB") => {
            assert_eq!(
                st.upstream_url, b_url,
                "active matches the winning order (B)"
            );
            assert_eq!(b_rx.recv().await.unwrap(), 99, "submit reached pool B");
        }
        Some("oC") => {
            assert_eq!(
                st.upstream_url, c_url,
                "active matches the winning order (C)"
            );
            assert_eq!(c_rx.recv().await.unwrap(), 199, "submit reached pool C");
        }
        other => panic!("unexpected winning order {other:?}"),
    }
}

#[tokio::test]
async fn same_worker_miners_form_one_rig_switched_together() {
    // MRR model: 2 miners under the SAME worker name = one rig. They are
    // BUNDLED onto one shared upstream (one connection, two channels); renting
    // switches the rig (both members at once) and the status covers both.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let pool_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = pool_b.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel::<u32>();
    let (b_tx, _b_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool_multi(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));
    tokio::spawn(mock_pool_multi(
        pool_b,
        vec![0xBB; 8],
        99,
        NoiseKeys::generate(),
        b_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: crate::orders::OrderStore::new(db.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.farm",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });

    // Two miners, SAME worker name → both bundle onto ONE shared upstream to
    // pool A (the second attaches as a member, no second upstream).
    let mut m1 = MockMiner::connect(proxy_addr).await.unwrap();
    m1.setup().await.unwrap();
    let (cid1, p1) = m1.open("bc1qSELLER.farm", 1).await.unwrap();
    assert_eq!(p1, vec![0xAA; 8], "miner 1 on seller default pool A");
    let mut m2 = MockMiner::connect(proxy_addr).await.unwrap();
    m2.setup().await.unwrap();
    let (_cid2, p2) = m2.open("bc1qSELLER.farm", 1).await.unwrap();
    assert_eq!(p2, vec![0xAA; 8], "miner 2 on seller default pool A");

    // Bundled into ONE rig session (one shared upstream), not two.
    let sessions = loop {
        let s = registry.get_all("bc1qSELLER.farm").await;
        if s.len() == 1 {
            break s;
        }
        tokio::task::yield_now().await;
    };
    assert_eq!(
        sessions.len(),
        1,
        "two same-rig miners → one shared session"
    );

    // Rent the rig: switching the single session re-points BOTH members.
    sessions[0]
        .switch_to("o1".to_string(), ext_target(&b_addr.to_string(), "acctB"))
        .await
        .unwrap();

    // BOTH miners get re-pointed to pool B (new prefix), same channel id.
    let (rc1, rp1) = m1.read_until_set_extranonce().await.unwrap();
    assert_eq!(rp1, vec![0xBB; 8], "miner 1 switched to pool B");
    assert_eq!(rc1, cid1, "miner 1 keeps its downstream channel id");
    let (_rc2, rp2) = m2.read_until_set_extranonce().await.unwrap();
    assert_eq!(rp2, vec![0xBB; 8], "miner 2 switched to pool B");

    // The rig reads as rented.
    let st = registry.aggregated_status("bc1qSELLER.farm").await.unwrap();
    assert_eq!(st.routing, "rented", "the whole rig is rented");
}

#[tokio::test]
async fn bundled_member_can_leave_and_rejoin_without_dropping_the_rig() {
    // A bundled member disconnecting must NOT tear the rig down: the others
    // keep mining on the shared upstream, and a later (re)connect attaches as
    // a fresh member rather than opening a second upstream.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let (a_tx, mut a_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool_multi(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: crate::orders::OrderStore::new(db.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.farm",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });

    // Two same-rig miners bundle onto one shared upstream.
    let mut m1 = MockMiner::connect(proxy_addr).await.unwrap();
    m1.setup().await.unwrap();
    let (_cid1, _) = m1.open("bc1qSELLER.farm", 1).await.unwrap();
    let mut m2 = MockMiner::connect(proxy_addr).await.unwrap();
    m2.setup().await.unwrap();
    let (cid2, _) = m2.open("bc1qSELLER.farm", 1).await.unwrap();

    loop {
        if registry.get_all("bc1qSELLER.farm").await.len() == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }

    // Miner 1 leaves the bundle.
    drop(m1);

    // Miner 2 keeps mining on the shared upstream: its share still reaches A.
    m2.submit(cid2, 1).await.unwrap();
    a_rx.recv()
        .await
        .expect("miner 2 share reaches pool A after miner 1 left");

    // The rig is still the one shared session (a member leaving didn't drop it).
    assert_eq!(
        registry.get_all("bc1qSELLER.farm").await.len(),
        1,
        "rig survives a member leaving"
    );

    // A new same-rig miner rejoins the SAME rig (attaches; no second session).
    let mut m3 = MockMiner::connect(proxy_addr).await.unwrap();
    m3.setup().await.unwrap();
    let (_cid3, p3) = m3.open("bc1qSELLER.farm", 1).await.unwrap();
    assert_eq!(
        p3,
        vec![0xAA; 8],
        "rejoining miner lands on the shared pool A"
    );
    assert_eq!(
        registry.get_all("bc1qSELLER.farm").await.len(),
        1,
        "rejoin attaches to the existing rig, not a new session"
    );
}

#[tokio::test]
async fn three_same_rig_miners_bundle_and_switch_together() {
    // Three miners under one worker share a single upstream; renting the rig
    // re-points all three members to the buyer pool at once.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let pool_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = pool_b.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel::<u32>();
    let (b_tx, _b_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool_multi(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));
    tokio::spawn(mock_pool_multi(
        pool_b,
        vec![0xBB; 8],
        99,
        NoiseKeys::generate(),
        b_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: crate::orders::OrderStore::new(db.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.farm",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });

    // Three same-rig miners (connected one after another so each bundles onto
    // the rig the first one created).
    let mut miners = Vec::new();
    let mut cids = Vec::new();
    for _ in 0..3 {
        let mut m = MockMiner::connect(proxy_addr).await.unwrap();
        m.setup().await.unwrap();
        let (cid, p) = m.open("bc1qSELLER.farm", 1).await.unwrap();
        assert_eq!(p, vec![0xAA; 8], "miner on shared pool A");
        cids.push(cid);
        miners.push(m);
    }

    let sessions = loop {
        let s = registry.get_all("bc1qSELLER.farm").await;
        if s.len() == 1 {
            break s;
        }
        tokio::task::yield_now().await;
    };
    assert_eq!(
        sessions.len(),
        1,
        "three same-rig miners → one shared session"
    );

    // Rent: switching the single session re-points ALL three members.
    sessions[0]
        .switch_to("o1".to_string(), ext_target(&b_addr.to_string(), "acctB"))
        .await
        .unwrap();
    for (i, m) in miners.iter_mut().enumerate() {
        let (rc, rp) = m.read_until_set_extranonce().await.unwrap();
        assert_eq!(rp, vec![0xBB; 8], "miner {i} switched to pool B");
        assert_eq!(rc, cids[i], "miner {i} keeps its downstream channel id");
    }
}

#[tokio::test]
async fn simultaneous_same_worker_connects_form_one_rig() {
    // Two miners connecting at the same time must still form ONE rig: the
    // per-worker gate serializes create-or-attach so they don't each build an
    // upstream (which would register two sessions).
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool_multi(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: crate::orders::OrderStore::new(db.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.farm",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });

    // Drive both connect→setup→open flows concurrently.
    let flow = |addr| async move {
        let mut m = MockMiner::connect(addr).await.unwrap();
        m.setup().await.unwrap();
        m.open("bc1qSELLER.farm", 1).await.unwrap();
        m
    };
    let (_m1, _m2) = tokio::join!(flow(proxy_addr), flow(proxy_addr));

    // Never more than one session, and it settles at exactly one.
    loop {
        let n = registry.get_all("bc1qSELLER.farm").await.len();
        assert!(n <= 1, "the gate must prevent a second rig (saw {n})");
        if n == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn idle_rig_is_reaped_after_grace() {
    // A single-miner rig whose member leaves and does NOT return is reaped
    // after the idle-grace window: the upstream closes and the slot frees.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool_multi(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Arc::new(Sv2RigRegistry::with_grace(Duration::from_millis(150))),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: crate::orders::OrderStore::new(db.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.farm",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });

    let mut m = MockMiner::connect(proxy_addr).await.unwrap();
    m.setup().await.unwrap();
    m.open("bc1qSELLER.farm", 1).await.unwrap();
    loop {
        if registry.get_all("bc1qSELLER.farm").await.len() == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }

    // Member leaves for good → reaped after the grace window.
    drop(m);
    let reaped = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if registry.get_all("bc1qSELLER.farm").await.is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(reaped.is_ok(), "idle rig reaped after the grace window");
}

#[tokio::test]
async fn reconnect_within_grace_reuses_the_warm_rig() {
    // The last member leaves, but a new same-rig miner reconnects within the
    // grace window: it attaches to the still-warm upstream and the reaper does
    // NOT close the rig.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let (a_tx, mut a_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool_multi(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Arc::new(Sv2RigRegistry::with_grace(Duration::from_millis(500))),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: crate::orders::OrderStore::new(db.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.farm",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });

    let mut m1 = MockMiner::connect(proxy_addr).await.unwrap();
    m1.setup().await.unwrap();
    m1.open("bc1qSELLER.farm", 1).await.unwrap();
    loop {
        if registry.get_all("bc1qSELLER.farm").await.len() == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }

    // Last member leaves → grace starts. Reconnect well within the window.
    drop(m1);
    let mut m2 = MockMiner::connect(proxy_addr).await.unwrap();
    m2.setup().await.unwrap();
    let (c2, p2) = m2.open("bc1qSELLER.farm", 1).await.unwrap();
    assert_eq!(
        p2,
        vec![0xAA; 8],
        "reconnect attaches to the warm pool A upstream"
    );

    // Past the grace window the rig is still alive (the reaper saw a member).
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(
        registry.get_all("bc1qSELLER.farm").await.len(),
        1,
        "warm rig survived; the reconnect reused it"
    );
    // And the reused upstream still works: m2's share reaches pool A.
    m2.submit(c2, 1).await.unwrap();
    a_rx.recv()
        .await
        .expect("share over the reused warm upstream reaches pool A");
}

/// A mock pool for a mixed rig: replies to an Extended open with a grouped
/// channel (group id 77) and broadcasts a `NewExtendedMiningJob` to that group;
/// replies to a Standard open with an UNGROUPED channel (group id 0). Reports
/// each submit's channel id.
async fn mock_pool_mixed(
    listener: TcpListener,
    keys: NoiseKeys,
    submits: mpsc::UnboundedSender<u32>,
) -> anyhow::Result<()> {
    let (sock, _) = listener.accept().await?;
    let _ = sock.set_nodelay(true);
    let stream = accept_noise_connection(sock, keys.public(), keys.secret(), CERT_VALIDITY)
        .await
        .map_err(|e| anyhow!("pool noise: {e:?}"))?;
    let (mut read, mut write) = stream.into_split();
    loop {
        let f = read_one(&mut read).await?;
        if wire::msg_type(&f) == common::MESSAGE_TYPE_SETUP_CONNECTION {
            break;
        }
    }
    write
        .write_frame(setup_success(0))
        .await
        .map_err(|e| anyhow!("{e:?}"))?;
    while let Ok(mut f) = read_one(&mut read).await {
        match wire::msg_type(&f) {
            mining::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL => {
                let Some(open) = parse_miner_open(&mut f) else {
                    continue;
                };
                // Extended channel 10, grouped under group id 77.
                let success = MiningOwned::OpenExtendedMiningChannelSuccess(
                    OpenExtendedMiningChannelSuccessOwned {
                        request_id: open.spec.request_id(),
                        channel_id: 10,
                        target: U256Owned::try_from(diff1_target()).unwrap(),
                        extranonce_size: 8,
                        extranonce_prefix: B032Owned::try_from(vec![0xAA; 8]).unwrap(),
                        group_channel_id: 77,
                    },
                );
                write
                    .write_frame(wire::frame_from(AnyMessageOwned::Mining(success)))
                    .await
                    .map_err(|e| anyhow!("{e:?}"))?;
                // Broadcast a job addressed to the GROUP id (77).
                let empty_path: Vec<U256Owned> = vec![];
                let job = mining::NewExtendedMiningJobOwned {
                    channel_id: 77,
                    job_id: 1,
                    ntime_start: Sv2OptionOwned::new(None),
                    version: 0x2000_0000,
                    version_rolling_allowed: true,
                    merkle_path: Seq0255Owned::new(empty_path).unwrap(),
                    coinbase_tx_prefix: B064KOwned::try_from(vec![]).unwrap(),
                    coinbase_tx_suffix: B064KOwned::try_from(vec![]).unwrap(),
                };
                write
                    .write_frame(wire::frame_from(AnyMessageOwned::Mining(
                        MiningOwned::NewExtendedMiningJob(job),
                    )))
                    .await
                    .map_err(|e| anyhow!("{e:?}"))?;
            }
            mining::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL => {
                let Some(open) = parse_miner_open(&mut f) else {
                    continue;
                };
                // Standard channel 20, UNGROUPED (group_channel_id 0).
                let success = MiningOwned::OpenStandardMiningChannelSuccess(
                    OpenStandardMiningChannelSuccessOwned {
                        request_id: open.spec.request_id(),
                        channel_id: 20,
                        target: U256Owned::try_from(diff1_target()).unwrap(),
                        extranonce_prefix: B032Owned::try_from(vec![0xBB; 8]).unwrap(),
                        group_channel_id: 0,
                    },
                );
                write
                    .write_frame(wire::frame_from(AnyMessageOwned::Mining(success)))
                    .await
                    .map_err(|e| anyhow!("{e:?}"))?;
            }
            mining::MESSAGE_TYPE_SUBMIT_SHARES_STANDARD
            | mining::MESSAGE_TYPE_SUBMIT_SHARES_EXTENDED => {
                let Some(cid) = wire::read_channel_id(&mut f) else {
                    continue;
                };
                let _ = submits.send(cid);
                let ok = SubmitSharesSuccess {
                    channel_id: cid,
                    last_sequence_number: 0,
                    new_submits_accepted_count: 1,
                    new_shares_sum: 1,
                };
                write
                    .write_frame(wire::frame_from(AnyMessageOwned::Mining(
                        MiningOwned::SubmitSharesSuccess(ok),
                    )))
                    .await
                    .map_err(|e| anyhow!("{e:?}"))?;
            }
            _ => {}
        }
    }
    Ok(())
}

#[tokio::test]
async fn mixed_standard_and_extended_members_share_one_rig() {
    // A Standard miner and an Extended miner under the same worker bundle onto
    // ONE upstream. The Extended member is grouped and receives the group
    // broadcast; the Standard member is ungrouped and must NOT get that
    // group-addressed NewExtendedMiningJob. Both can submit on the shared link.
    let pool = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = pool.local_addr().unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool_mixed(pool, NoiseKeys::generate(), tx));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: crate::orders::OrderStore::new(db.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.farm",
        ext_target(&addr.to_string(), "acct"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });

    // Standard member first.
    let mut m_std = MockMiner::connect(proxy_addr).await.unwrap();
    m_std.setup().await.unwrap();
    let (cid_std, p_std) = m_std.open_standard("bc1qSELLER.farm", 1).await.unwrap();
    assert_eq!(p_std, vec![0xBB; 8], "standard member sees its prefix");

    // Extended member second → triggers the group broadcast while BOTH are
    // attached, so the fan-out decision sees the Standard member too.
    let mut m_ext = MockMiner::connect(proxy_addr).await.unwrap();
    m_ext.setup().await.unwrap();
    let (cid_ext, down_group, p_ext) = m_ext.open_full("bc1qSELLER.farm", 1).await.unwrap();
    assert_eq!(p_ext, vec![0xAA; 8], "extended member sees its prefix");
    assert_ne!(down_group, 0, "extended member is grouped");

    // Standard + Extended under one worker → one shared session.
    loop {
        if registry.get_all("bc1qSELLER.farm").await.len() == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }

    // The Extended member receives the group job (remapped to its group id).
    let job_cid = tokio::time::timeout(
        Duration::from_secs(5),
        m_ext.read_until_cid(mining::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB),
    )
    .await
    .expect("extended member should receive the group job")
    .unwrap();
    assert_eq!(
        job_cid, down_group,
        "group job remapped to the extended member's group id"
    );

    // The Standard member must NOT receive the group-addressed extended job.
    let leaked = tokio::time::timeout(
        Duration::from_millis(300),
        m_std.read_until_cid(mining::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB),
    )
    .await;
    assert!(
        leaked.is_err(),
        "standard member must not receive the group's NewExtendedMiningJob"
    );

    // Both members are live on the shared upstream: their submits reach the
    // pool on distinct channels.
    m_std.submit_standard(cid_std, 1).await.unwrap();
    m_ext.submit(cid_ext, 1).await.unwrap();
    let mut seen = std::collections::HashSet::new();
    seen.insert(rx.recv().await.expect("a submit reaches the pool"));
    seen.insert(rx.recv().await.expect("a submit reaches the pool"));
    assert_eq!(
        seen.len(),
        2,
        "both members' submits reached the pool on distinct channels"
    );
}

/// A mock SV1 pool for the translate path: configure(version-rolling) →
/// subscribe (extranonce1 `deadbeefcafebabe`, en2=8) + a set_difficulty and a
/// `mining.notify`, then accepts every `mining.submit`. Reports each submit.
async fn mock_sv1_pool_translate(listener: TcpListener, submits: mpsc::UnboundedSender<()>) {
    let (c1, c2) = legacy_cb_reserving(16);
    let (c1, c2) = (hex_string(&c1), hex_string(&c2));
    loop {
        let Ok((sock, _)) = listener.accept().await else {
            return;
        };
        let (c1, c2) = (c1.clone(), c2.clone());
        let submits = submits.clone();
        tokio::spawn(async move {
            let (r, mut w) = sock.into_split();
            let mut lines = BufReader::new(r).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let Ok(v) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                let id = v.get("id").cloned().unwrap_or(Value::Null);
                match v.get("method").and_then(|m| m.as_str()).unwrap_or("") {
                    "mining.configure" => {
                        let reply = json!({"id": id, "result": {"version-rolling": true, "version-rolling.mask": "1fffe000"}, "error": Value::Null});
                        let _ = w.write_all(format!("{reply}\n").as_bytes()).await;
                    }
                    "mining.subscribe" => {
                        let reply = json!({"id": id, "result": [[["mining.notify", "1"]], "deadbeefcafebabe", 8], "error": Value::Null});
                        let _ = w.write_all(format!("{reply}\n").as_bytes()).await;
                        let sd = json!({"id": Value::Null, "method": "mining.set_difficulty", "params": [1024.0]});
                        let _ = w.write_all(format!("{sd}\n").as_bytes()).await;
                        let notify = json!({"id": Value::Null, "method": "mining.notify", "params": ["j1", "0000000000000000000000000000000000000000000000000000000000000000", c1, c2, [], "20000000", "17072cf6", "65000000", true]});
                        let _ = w.write_all(format!("{notify}\n").as_bytes()).await;
                    }
                    "mining.authorize" => {
                        let reply = json!({"id": id, "result": true, "error": Value::Null});
                        let _ = w.write_all(format!("{reply}\n").as_bytes()).await;
                    }
                    "mining.submit" => {
                        let _ = submits.send(());
                        let reply = json!({"id": id, "result": true, "error": Value::Null});
                        let _ = w.write_all(format!("{reply}\n").as_bytes()).await;
                    }
                    _ => {}
                }
            }
        });
    }
}

#[tokio::test]
async fn sv2_miner_rented_onto_sv1_pool_translates_end_to_end() {
    // The rig's idle pool is SV1, so the SV2 miner is served via translation:
    // the proxy is the SV1 client and synthesizes the miner's Extended channel.
    let sv1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sv1_addr = sv1.local_addr().unwrap();
    let (sub_tx, mut sub_rx) = mpsc::unbounded_channel::<()>();
    tokio::spawn(mock_sv1_pool_translate(sv1, sub_tx));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: crate::orders::OrderStore::new(db.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&sv1_addr.to_string(), "acctSV1"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    // The SV2-native connect probe to the SV1 pool must time out before the
    // proxy falls back to SV1 translation, so allow generous time for open().
    let (down_cid, prefix) =
        tokio::time::timeout(Duration::from_secs(15), miner.open("bc1qSELLER.rig1", 1))
            .await
            .expect("open did not complete")
            .unwrap();
    assert_eq!(
        prefix,
        vec![0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe],
        "Extended channel prefix = the SV1 extranonce1"
    );

    // The translated job (built from the SV1 mining.notify) reaches the miner.
    let job_cid = tokio::time::timeout(
        Duration::from_secs(5),
        miner.read_until_cid(mining::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB),
    )
    .await
    .expect("translated job timed out")
    .unwrap();
    assert_eq!(job_cid, down_cid, "job addressed to the miner's channel");

    // Submit → translated to a mining.submit on the SV1 pool.
    miner.submit(down_cid, 0).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), sub_rx.recv())
        .await
        .expect("share never reached the SV1 pool")
        .unwrap();

    // The pool's accept is translated back to a SubmitSharesSuccess.
    let ok_cid = tokio::time::timeout(
        Duration::from_secs(5),
        miner.read_until_cid(mining::MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS),
    )
    .await
    .expect("share result timed out")
    .unwrap();
    assert_eq!(ok_cid, down_cid, "translated share accepted end to end");

    // Accounting credited the delivered work.
    let sess = registry
        .get_all("bc1qSELLER.rig1")
        .await
        .into_iter()
        .next()
        .unwrap();
    let st = sess.status().await;
    assert!(st.accepted_shares >= 1, "accepted share counted");
    assert!(st.delivered_work > 0.0, "delivered work credited");
}

#[tokio::test]
async fn rent_sv2_miner_switches_onto_sv1_pool() {
    // Idle on an SV2 pool (passthrough), then rented onto an SV1 buyer pool —
    // the switch must translate (swap_to_sv1_translate) and re-point the miner.
    let sv2_idle = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idle_addr = sv2_idle.local_addr().unwrap();
    let (idle_tx, _idle_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool(
        sv2_idle,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        idle_tx,
    ));
    let sv1_buyer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let buyer_addr = sv1_buyer.local_addr().unwrap();
    let (sub_tx, mut sub_rx) = mpsc::unbounded_channel::<()>();
    tokio::spawn(mock_sv1_pool_translate(sv1_buyer, sub_tx));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let orders = crate::orders::OrderStore::new(db.clone());
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: orders.clone(),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&idle_addr.to_string(), "acctIdle"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    let (down_cid, prefix) = miner.open("bc1qSELLER.rig1", 1).await.unwrap();
    assert_eq!(prefix, vec![0xAA; 8], "idle on the SV2 pool (passthrough)");

    // Rent onto the SV1 buyer pool → translated switch.
    let sess = loop {
        if let Some(s) = registry.get_all("bc1qSELLER.rig1").await.into_iter().next() {
            break s;
        }
        tokio::task::yield_now().await;
    };
    let buyer = ext_target(&buyer_addr.to_string(), "acctBuyer");
    let order = orders
        .create("bc1qSELLER.rig1".into(), buyer.clone(), None, 0, 0.0, 0.0)
        .await
        .unwrap();
    sess.switch_to(order.id.clone(), buyer).await.unwrap();

    // Re-pointed to the SV1 extranonce, then a translated job + accepted share.
    let (re_cid, re_prefix) =
        tokio::time::timeout(Duration::from_secs(15), miner.read_until_set_extranonce())
            .await
            .expect("set_extranonce after the translated switch")
            .unwrap();
    assert_eq!(re_cid, down_cid, "channel id stable across the switch");
    assert_eq!(
        re_prefix,
        vec![0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe],
        "now on the SV1 extranonce1"
    );
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        miner.read_until_cid(mining::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB),
    )
    .await
    .expect("translated job after switch")
    .unwrap();
    miner.submit(down_cid, 0).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), sub_rx.recv())
        .await
        .expect("share reached the SV1 buyer pool")
        .unwrap();
    assert_eq!(sess.status().await.routing, "rented");
}

// ── self-validating combo 4: a real mined share, validated by the pool ──

/// `a <= b` for two 32-byte little-endian numbers (Bitcoin hash vs target).
fn le_leq(a: &[u8], b: &[u8]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    true
}

/// A legacy coinbase split reserving `en_len` bytes for the extranonce so
/// `coinb1 + extranonce + coinb2` deserializes as a valid transaction.
fn legacy_cb_reserving(en_len: usize) -> (Vec<u8>, Vec<u8>) {
    let script_prefix = [0x03u8, 0x33, 0x33, 0x33];
    let ssl = script_prefix.len() + en_len;
    let mut c1 = Vec::new();
    c1.extend_from_slice(&1u32.to_le_bytes());
    c1.push(0x01);
    c1.extend_from_slice(&[0u8; 32]);
    c1.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    c1.push(ssl as u8);
    c1.extend_from_slice(&script_prefix);
    let mut c2 = Vec::new();
    c2.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    c2.push(0x01);
    c2.extend_from_slice(&5_000_000_000u64.to_le_bytes());
    c2.push(0x00);
    c2.extend_from_slice(&0u32.to_le_bytes());
    (c1, c2)
}

/// Read the SV2 job/prev-hash/target, mine a real nonce that meets the target,
/// and submit it — exercising the full coinbase (prefix+extranonce+suffix) and
/// header reconstruction the SV1 pool will independently re-check.
async fn mine_and_submit_one(
    miner: &mut MockMiner,
    channel_id: u32,
    extranonce_prefix: Vec<u8>,
) -> anyhow::Result<()> {
    use stratum_core::bitcoin::hashes::{sha256d, Hash};
    use stratum_core::channels_sv2::merkle_root::merkle_root_from_path;

    let mut job: Option<(u32, u32, Vec<u8>, Vec<u8>)> = None; // job_id, version, cb_prefix, cb_suffix
    let mut prev: Option<([u8; 32], u32, u32)> = None; // prev_hash, min_ntime, nbits
    let mut target: Option<Vec<u8>> = miner.open_target.clone();
    for _ in 0..50 {
        let mut f = read_one(&mut miner.read).await?;
        match wire::msg_type(&f) {
            mt if mt == mining::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB => {
                if let Some(m) = parse_new_extended_job(&mut f) {
                    job = Some((
                        m.job_id,
                        m.version,
                        m.coinbase_tx_prefix.as_bytes().to_vec(),
                        m.coinbase_tx_suffix.as_bytes().to_vec(),
                    ));
                }
            }
            mt if mt == mining::MESSAGE_TYPE_MINING_SET_NEW_PREV_HASH => {
                if let Some(m) = parse_set_new_prev_hash(&mut f) {
                    let ph: [u8; 32] = m.prev_hash.as_bytes().try_into().unwrap();
                    prev = Some((ph, m.ntime_start, m.nbits));
                }
            }
            mt if mt == mining::MESSAGE_TYPE_SET_TARGET => {
                if let Some(t) = parse_set_target(&mut f) {
                    target = Some(t);
                }
            }
            _ => {}
        }
        if job.is_some() && prev.is_some() && target.is_some() {
            break;
        }
    }
    let (job_id, version, cb_prefix, cb_suffix) = job.ok_or_else(|| anyhow!("no job"))?;
    let (prev_hash, min_ntime, nbits) = prev.ok_or_else(|| anyhow!("no prev-hash"))?;
    let target = target.ok_or_else(|| anyhow!("no target"))?;

    // Full extranonce = the channel prefix + the miner's rolled part.
    let miner_extranonce = vec![0u8, 0, 0, 1];
    let mut full_en = extranonce_prefix;
    full_en.extend_from_slice(&miner_extranonce);
    let empty: Vec<Vec<u8>> = vec![];
    let merkle_root = merkle_root_from_path(&cb_prefix, &cb_suffix, &full_en, &empty)
        .ok_or_else(|| anyhow!("coinbase did not deserialize"))?;

    let mut header = Vec::with_capacity(80);
    header.extend_from_slice(&version.to_le_bytes());
    header.extend_from_slice(&prev_hash);
    header.extend_from_slice(&merkle_root);
    header.extend_from_slice(&min_ntime.to_le_bytes());
    header.extend_from_slice(&nbits.to_le_bytes());
    let noff = header.len();
    header.extend_from_slice(&0u32.to_le_bytes());
    let mut nonce = None;
    for n in 0u32..5_000_000 {
        header[noff..noff + 4].copy_from_slice(&n.to_le_bytes());
        if le_leq(&sha256d::Hash::hash(&header).to_byte_array(), &target) {
            nonce = Some(n);
            break;
        }
    }
    let nonce = nonce.ok_or_else(|| anyhow!("no winning nonce"))?;

    let m = SubmitSharesExtendedOwned {
        channel_id,
        sequence_number: 0,
        job_id,
        nonce,
        ntime: min_ntime,
        version,
        extranonce: B032Owned::try_from(miner_extranonce).unwrap(),
    };
    miner
        .write
        .write_frame(wire::frame_from(AnyMessageOwned::Mining(
            MiningOwned::SubmitSharesExtended(m),
        )))
        .await
        .map_err(|e| anyhow!("{e:?}"))?;
    Ok(())
}

/// A mock SV1 pool that *validates* each submitted share: it reconstructs the
/// coinbase (`coinb1 + extranonce1 + extranonce2 + coinb2`), the merkle root,
/// and the 80-byte header, and accepts only if SHA256d ≤ the share target.
async fn validating_sv1_pool(listener: TcpListener, accepted: mpsc::UnboundedSender<bool>) {
    validating_sv1_pool_at(listener, accepted, 1e-9).await
}

/// [`validating_sv1_pool`] at share difficulty `difficulty`. At 1.0 no CPU
/// meets it: a pool whose difficulty is far above the device, the way a solo
/// pool's is above a small miner's.
async fn validating_sv1_pool_at(
    listener: TcpListener,
    accepted: mpsc::UnboundedSender<bool>,
    difficulty: f64,
) {
    use stratum_core::bitcoin::hashes::{sha256d, Hash};
    use stratum_core::channels_sv2::merkle_root::merkle_root_from_path;
    use stratum_core::sv1_api::utils::PrevHash as Sv1PrevHash;

    const MASK: u32 = 0x1fff_e000;
    const VERSION: u32 = 0x2000_0000;
    // Network difficulty 1: no test share solves a block, so the proxy
    // judges each one by the share targets alone.
    const NBITS: u32 = 0x1d00_ffff;
    const NTIME: u32 = 0x6500_0000;
    let en1: Vec<u8> = vec![0xaa, 0xbb, 0xcc, 0xdd];
    let (coinb1, coinb2) = legacy_cb_reserving(en1.len() + 4);
    let pv = [0x11u8; 32]; // internal byte order
    let pv_str = String::from(Sv1PrevHash(U256Owned::from(pv)));
    let share_target = translate::target_from_difficulty(difficulty).to_vec();

    loop {
        let Ok((sock, _)) = listener.accept().await else {
            return;
        };
        let accepted = accepted.clone();
        let (en1, coinb1, coinb2, pv_str, share_target) = (
            en1.clone(),
            coinb1.clone(),
            coinb2.clone(),
            pv_str.clone(),
            share_target.clone(),
        );
        tokio::spawn(async move {
            let (r, mut w) = sock.into_split();
            let mut lines = BufReader::new(r).lines();
            // Strict like ckpool: the submit worker must equal the authorized
            // worker, else "Worker mismatch" — catches authorize and submit
            // using different worker names.
            let mut authorized_worker: Option<String> = None;
            while let Ok(Some(line)) = lines.next_line().await {
                let Ok(v) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                let id = v.get("id").cloned().unwrap_or(Value::Null);
                let method = v.get("method").and_then(|m| m.as_str()).unwrap_or("");
                match method {
                    "mining.configure" => {
                        let reply = json!({"id": id, "result": {"version-rolling": true, "version-rolling.mask": "1fffe000"}, "error": Value::Null});
                        let _ = w.write_all(format!("{reply}\n").as_bytes()).await;
                    }
                    "mining.subscribe" => {
                        let reply = json!({"id": id, "result": [[["mining.notify", "1"]], hex_string(&en1), 4], "error": Value::Null});
                        let _ = w.write_all(format!("{reply}\n").as_bytes()).await;
                        let sd = json!({"id": Value::Null, "method": "mining.set_difficulty", "params": [difficulty]});
                        let _ = w.write_all(format!("{sd}\n").as_bytes()).await;
                        let notify = json!({"id": Value::Null, "method": "mining.notify", "params": [
                            "j1", pv_str, hex_string(&coinb1), hex_string(&coinb2), [],
                            format!("{VERSION:08x}"), format!("{NBITS:08x}"), format!("{NTIME:08x}"), true
                        ]});
                        let _ = w.write_all(format!("{notify}\n").as_bytes()).await;
                    }
                    "mining.authorize" => {
                        authorized_worker = v
                            .get("params")
                            .and_then(|p| p.as_array())
                            .and_then(|a| a.first())
                            .and_then(|x| x.as_str())
                            .map(String::from);
                        let reply = json!({"id": id, "result": true, "error": Value::Null});
                        let _ = w.write_all(format!("{reply}\n").as_bytes()).await;
                    }
                    "mining.submit" => {
                        let p = v
                            .get("params")
                            .and_then(|p| p.as_array())
                            .cloned()
                            .unwrap_or_default();
                        let submit_worker = p.first().and_then(|x| x.as_str());
                        if authorized_worker.as_deref() != submit_worker {
                            let _ = accepted.send(false);
                            let reply = json!({"id": id, "result": Value::Null, "error": [24, "Worker mismatch", Value::Null]});
                            let _ = w.write_all(format!("{reply}\n").as_bytes()).await;
                            continue;
                        }
                        let en2 = p
                            .get(2)
                            .and_then(|x| x.as_str())
                            .map(hex_bytes)
                            .unwrap_or_default();
                        let ntime = p
                            .get(3)
                            .and_then(|x| x.as_str())
                            .and_then(|s| u32::from_str_radix(s, 16).ok())
                            .unwrap_or(0);
                        let nonce = p
                            .get(4)
                            .and_then(|x| x.as_str())
                            .and_then(|s| u32::from_str_radix(s, 16).ok())
                            .unwrap_or(0);
                        let vbits = p
                            .get(5)
                            .and_then(|x| x.as_str())
                            .and_then(|s| u32::from_str_radix(s, 16).ok())
                            .unwrap_or(0);

                        let mut full_en = en1.clone();
                        full_en.extend_from_slice(&en2);
                        let empty: Vec<Vec<u8>> = vec![];
                        let valid = match merkle_root_from_path(&coinb1, &coinb2, &full_en, &empty)
                        {
                            Some(root) => {
                                let version = (VERSION & !MASK) | (vbits & MASK);
                                let mut header = Vec::with_capacity(80);
                                header.extend_from_slice(&version.to_le_bytes());
                                header.extend_from_slice(&pv);
                                header.extend_from_slice(&root);
                                header.extend_from_slice(&ntime.to_le_bytes());
                                header.extend_from_slice(&NBITS.to_le_bytes());
                                header.extend_from_slice(&nonce.to_le_bytes());
                                le_leq(&sha256d::Hash::hash(&header).to_byte_array(), &share_target)
                            }
                            None => false,
                        };
                        let _ = accepted.send(valid);
                        let reply = json!({"id": id, "result": valid, "error": Value::Null});
                        let _ = w.write_all(format!("{reply}\n").as_bytes()).await;
                    }
                    _ => {}
                }
            }
        });
    }
}

fn hex_string(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[tokio::test]
async fn sv2_to_sv1_translated_share_is_cryptographically_valid() {
    // The end-to-end proof: an SV2 miner mines a real share against the
    // translated job; the SV1 pool independently rebuilds the coinbase +
    // header and confirms SHA256d ≤ target. A wrong extranonce split or
    // endianness anywhere makes the two headers diverge and the pool reject.
    let sv1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sv1_addr = sv1.local_addr().unwrap();
    let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<bool>();
    tokio::spawn(validating_sv1_pool(sv1, acc_tx));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: crate::orders::OrderStore::new(db.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&sv1_addr.to_string(), "acctSV1"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    let (down_cid, prefix) =
        tokio::time::timeout(Duration::from_secs(15), miner.open("bc1qSELLER.rig1", 1))
            .await
            .expect("open did not complete")
            .unwrap();
    assert_eq!(
        prefix,
        vec![0xaa, 0xbb, 0xcc, 0xdd],
        "channel prefix = SV1 extranonce1"
    );

    // Mine a real share against the translated job and submit it.
    tokio::time::timeout(
        Duration::from_secs(20),
        mine_and_submit_one(&mut miner, down_cid, prefix),
    )
    .await
    .expect("mining timed out")
    .unwrap();

    // The pool validated the reconstructed header and accepted it.
    let valid = tokio::time::timeout(Duration::from_secs(5), acc_rx.recv())
        .await
        .expect("pool never saw the share")
        .unwrap();
    assert!(
        valid,
        "the translated share must be cryptographically valid at the SV1 pool"
    );

    // The acceptance is translated back to the miner.
    let ok_cid = tokio::time::timeout(
        Duration::from_secs(5),
        miner.read_until_cid(mining::MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS),
    )
    .await
    .expect("share result timed out")
    .unwrap();
    assert_eq!(ok_cid, down_cid);
}

/// A header-only Standard miner: it gets a finished `merkle_root` in
/// `NewMiningJob` (the proxy built the coinbase), grinds a nonce against the
/// header, and submits `SubmitSharesStandard` (no extranonce).
async fn mine_standard_and_submit_one(
    miner: &mut MockMiner,
    channel_id: u32,
) -> anyhow::Result<()> {
    use stratum_core::bitcoin::hashes::{sha256d, Hash};

    let mut job: Option<([u8; 32], u32, u32)> = None; // merkle_root, version, job_id
    let mut prev: Option<([u8; 32], u32, u32)> = None; // prev_hash, min_ntime, nbits
    let mut target: Option<Vec<u8>> = miner.open_target.clone();
    for _ in 0..50 {
        let mut f = read_one(&mut miner.read).await?;
        match wire::msg_type(&f) {
            mt if mt == mining::MESSAGE_TYPE_NEW_MINING_JOB => {
                let payload = f.payload();
                if let Ok(Mining::NewMiningJob(m)) = Mining::try_from((mt, payload)) {
                    let root: [u8; 32] = m.merkle_root.as_bytes().try_into().unwrap();
                    job = Some((root, m.version, m.job_id));
                }
            }
            mt if mt == mining::MESSAGE_TYPE_MINING_SET_NEW_PREV_HASH => {
                if let Some(m) = parse_set_new_prev_hash(&mut f) {
                    let ph: [u8; 32] = m.prev_hash.as_bytes().try_into().unwrap();
                    prev = Some((ph, m.ntime_start, m.nbits));
                }
            }
            mt if mt == mining::MESSAGE_TYPE_SET_TARGET => {
                if let Some(t) = parse_set_target(&mut f) {
                    target = Some(t);
                }
            }
            _ => {}
        }
        if job.is_some() && prev.is_some() && target.is_some() {
            break;
        }
    }
    let (merkle_root, version, job_id) = job.ok_or_else(|| anyhow!("no job"))?;
    let (prev_hash, min_ntime, nbits) = prev.ok_or_else(|| anyhow!("no prev-hash"))?;
    let target = target.ok_or_else(|| anyhow!("no target"))?;

    let mut header = Vec::with_capacity(80);
    header.extend_from_slice(&version.to_le_bytes());
    header.extend_from_slice(&prev_hash);
    header.extend_from_slice(&merkle_root);
    header.extend_from_slice(&min_ntime.to_le_bytes());
    header.extend_from_slice(&nbits.to_le_bytes());
    let noff = header.len();
    header.extend_from_slice(&0u32.to_le_bytes());
    let mut nonce = None;
    for n in 0u32..5_000_000 {
        header[noff..noff + 4].copy_from_slice(&n.to_le_bytes());
        if le_leq(&sha256d::Hash::hash(&header).to_byte_array(), &target) {
            nonce = Some(n);
            break;
        }
    }
    let nonce = nonce.ok_or_else(|| anyhow!("no winning nonce"))?;

    let m = mining::SubmitSharesStandard {
        channel_id,
        sequence_number: 0,
        job_id,
        nonce,
        ntime: min_ntime,
        version,
    };
    miner
        .write
        .write_frame(wire::frame_from(AnyMessageOwned::Mining(
            MiningOwned::SubmitSharesStandard(m),
        )))
        .await
        .map_err(|e| anyhow!("{e:?}"))?;
    Ok(())
}

#[tokio::test]
async fn sv2_standard_miner_onto_sv1_pool_is_cryptographically_valid() {
    // Same proof as the Extended case, but for a header-only Standard miner:
    // the proxy assembles the coinbase + folds the merkle root the miner mines
    // against, and replays its chosen extranonce2 on the submit. The SV1 pool
    // rebuilds the header independently and confirms SHA256d ≤ target.
    let sv1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sv1_addr = sv1.local_addr().unwrap();
    let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<bool>();
    tokio::spawn(validating_sv1_pool(sv1, acc_tx));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: crate::orders::OrderStore::new(db.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&sv1_addr.to_string(), "acctSV1"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    // Open a STANDARD channel (the miner can't roll extranonce).
    let open = MiningOwned::OpenStandardMiningChannel(OpenStandardMiningChannelOwned {
        request_id: 1u32,
        user_identity: Str0255Owned::try_from("bc1qSELLER.rig1".to_string()).unwrap(),
        nominal_hash_rate: 1.0e12,
        max_target: U256Owned::from([0xffu8; 32]),
    });
    miner
        .write
        .write_frame(wire::frame_from(AnyMessageOwned::Mining(open)))
        .await
        .unwrap();

    let (channel_id, prefix, open_target) = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let mut f = read_one(&mut miner.read).await?;
            if wire::msg_type(&f) == mining::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL_SUCCESS {
                let info = parse_open_success(&mut f).ok_or_else(|| anyhow!("bad open success"))?;
                return Ok::<_, anyhow::Error>((
                    info.up_channel_id,
                    info.extranonce_prefix,
                    info.target,
                ));
            }
        }
    })
    .await
    .expect("standard open did not complete")
    .unwrap();
    miner.open_target = Some(open_target);
    assert_eq!(
        prefix,
        vec![0xaa, 0xbb, 0xcc, 0xdd],
        "standard channel prefix = SV1 extranonce1"
    );

    tokio::time::timeout(
        Duration::from_secs(20),
        mine_standard_and_submit_one(&mut miner, channel_id),
    )
    .await
    .expect("mining timed out")
    .unwrap();

    let valid = tokio::time::timeout(Duration::from_secs(5), acc_rx.recv())
        .await
        .expect("pool never saw the share")
        .unwrap();
    assert!(
        valid,
        "the translated standard share must be cryptographically valid at the SV1 pool"
    );

    let ok_cid = tokio::time::timeout(
        Duration::from_secs(5),
        miner.read_until_cid(mining::MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS),
    )
    .await
    .expect("share result timed out")
    .unwrap();
    assert_eq!(ok_cid, channel_id);
}

#[tokio::test]
async fn force_reconnect_drops_all_bundled_members() {
    // A rent/cancel calls force_reconnect ONCE on the shared rig session, and
    // EVERY bundled member connection must drop. With a per-rig Notify +
    // notify_one, exactly one of N miners reconnected and the rest kept mining
    // on the stale pool (a 3-miner rig switched with "switched":1,"of":1).
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool_multi(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: crate::orders::OrderStore::new(db.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.farm",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });

    // Three miners, one worker name → one rig, three bundled members.
    let mut miners = Vec::new();
    for _ in 0..3 {
        let mut m = MockMiner::connect(proxy_addr).await.unwrap();
        m.setup().await.unwrap();
        let (_cid, p) = m.open("bc1qSELLER.farm", 1).await.unwrap();
        assert_eq!(p, vec![0xAA; 8], "all members on seller default pool A");
        miners.push(m);
    }
    let sessions = loop {
        let s = registry.get_all("bc1qSELLER.farm").await;
        if s.len() == 1 {
            break s;
        }
        tokio::task::yield_now().await;
    };

    sessions[0].force_reconnect();

    for (i, m) in miners.iter_mut().enumerate() {
        let closed = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if read_one(&mut m.read).await.is_err() {
                    return true;
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(
            closed,
            "bundled member {i} must be dropped by force_reconnect"
        );
    }
}

#[tokio::test]
async fn reattach_reconciles_rig_onto_active_rental_pool() {
    // A member reconnecting while its rig stays alive (another member keeps it
    // up) must NOT bundle onto the rig's stale upstream. The attach path
    // re-resolves the active order and swaps the shared upstream first — which
    // also re-points every still-connected member.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let pool_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = pool_b.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel::<u32>();
    let (b_tx, _b_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool_multi(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));
    tokio::spawn(mock_pool_multi(
        pool_b,
        vec![0xBB; 8],
        99,
        NoiseKeys::generate(),
        b_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let orders = crate::orders::OrderStore::new(db.clone());
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: orders.clone(),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.farm",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });

    // Two bundled members, both on the idle pool A.
    let mut m1 = MockMiner::connect(proxy_addr).await.unwrap();
    m1.setup().await.unwrap();
    let (_c1, p1) = m1.open("bc1qSELLER.farm", 1).await.unwrap();
    assert_eq!(p1, vec![0xAA; 8]);
    let mut m2 = MockMiner::connect(proxy_addr).await.unwrap();
    m2.setup().await.unwrap();
    let (_c2, p2) = m2.open("bc1qSELLER.farm", 1).await.unwrap();
    assert_eq!(p2, vec![0xAA; 8]);
    loop {
        if registry.get_all("bc1qSELLER.farm").await.len() == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }

    // Rent the rig — deliberately WITHOUT signalling the members (the field
    // failure: the reconnect signal reached one member at most). The order is
    // persisted; the rig still mines on pool A.
    orders
        .create(
            "bc1qSELLER.farm".to_string(),
            ext_target(&b_addr.to_string(), "acctB"),
            None,
            crate::orders::now_ms() + 60_000,
            1.0,
            1.0,
        )
        .await
        .unwrap();

    // One member drops and comes back (rig stays alive through the other).
    drop(m2);
    let mut m3 = MockMiner::connect(proxy_addr).await.unwrap();
    m3.setup().await.unwrap();
    let (_c3, p3) = m3.open("bc1qSELLER.farm", 1).await.unwrap();
    assert_eq!(
        p3,
        vec![0xBB; 8],
        "reattaching member must land on the rented pool B, not the stale A"
    );

    // The still-connected member rides the same shared upstream → re-pointed.
    let (_rc, rp) = m1.read_until_set_extranonce().await.unwrap();
    assert_eq!(
        rp,
        vec![0xBB; 8],
        "existing member re-pointed by the reconcile"
    );

    let st = registry.aggregated_status("bc1qSELLER.farm").await.unwrap();
    assert_eq!(st.routing, "rented", "rig reads as rented after reconcile");
}

#[tokio::test]
async fn reattach_into_empty_grace_hull_routes_to_active_rental() {
    // Single-device rig: on rent its ONLY member force-reconnects, so between the
    // member leaving and reconnecting the rig is an empty grace-window hull (no
    // channels). The reconnecting member must still land on the rented pool B,
    // not bundle back onto idle A because the switch found no channels to move.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let pool_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = pool_b.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel::<u32>();
    let (b_tx, _b_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool_multi(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));
    tokio::spawn(mock_pool_multi(
        pool_b,
        vec![0xBB; 8],
        99,
        NoiseKeys::generate(),
        b_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let orders = crate::orders::OrderStore::new(db.clone());
    // Keep a handle to the rig registry so we can wait for the *empty hull* state
    // (default 30s grace keeps it alive well across the reconnect).
    let sv2_rigs: Arc<Sv2RigRegistry> = Default::default();
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: sv2_rigs.clone(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: orders.clone(),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.solo",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });

    // The single member, mining idle on pool A.
    let mut m1 = MockMiner::connect(proxy_addr).await.unwrap();
    m1.setup().await.unwrap();
    let (_c1, p1) = m1.open("bc1qSELLER.solo", 1).await.unwrap();
    assert_eq!(p1, vec![0xAA; 8]);
    loop {
        if registry.get_all("bc1qSELLER.solo").await.len() == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }

    // Rent → pool B (persisted; no live signal, mirroring the field path).
    orders
        .create(
            "bc1qSELLER.solo".to_string(),
            ext_target(&b_addr.to_string(), "acctB"),
            None,
            crate::orders::now_ms() + 60_000,
            1.0,
            1.0,
        )
        .await
        .unwrap();

    // Drop the only member → wait for the empty grace hull (present, memberless):
    // the state in which the switch has no channels to move.
    drop(m1);
    loop {
        let empty = match sv2_rigs.get("bc1qSELLER.solo").await {
            Some(rig) => rig.inner.lock().await.members.is_empty(),
            None => false,
        };
        if empty {
            break;
        }
        tokio::task::yield_now().await;
    }

    // Reconnect into the empty hull — must land on the rented pool B.
    let mut m2 = MockMiner::connect(proxy_addr).await.unwrap();
    m2.setup().await.unwrap();
    let (_c2, p2) = m2.open("bc1qSELLER.solo", 1).await.unwrap();
    assert_eq!(
        p2,
        vec![0xBB; 8],
        "reattach into the empty grace hull must route to the rented pool B, not idle A"
    );

    let st = registry.aggregated_status("bc1qSELLER.solo").await.unwrap();
    assert_eq!(
        st.routing, "rented",
        "rig reads as rented after the reattach"
    );
}

#[tokio::test]
async fn reattach_into_empty_grace_hull_routes_to_an_sv1_rental_in_one_connect() {
    // The empty-hull reattach again, with the rental on an SV1 pool. The empty
    // rig cannot be re-pointed onto a translated upstream (it has no channel to
    // build one around), so the reconnecting member must connect fresh straight
    // onto the SV1 pool: first OpenSuccess already carries the SV1 extranonce1,
    // not idle A's prefix followed by a second forced reconnect.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool_multi(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));
    let sv1_buyer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let buyer_addr = sv1_buyer.local_addr().unwrap();
    let (sub_tx, mut sub_rx) = mpsc::unbounded_channel::<()>();
    tokio::spawn(mock_sv1_pool_translate(sv1_buyer, sub_tx));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let orders = crate::orders::OrderStore::new(db.clone());
    let sv2_rigs: Arc<Sv2RigRegistry> = Default::default();
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: sv2_rigs.clone(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: orders.clone(),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.solo",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });

    let mut m1 = MockMiner::connect(proxy_addr).await.unwrap();
    m1.setup().await.unwrap();
    let (_c1, p1) = m1.open("bc1qSELLER.solo", 1).await.unwrap();
    assert_eq!(p1, vec![0xAA; 8]);
    loop {
        if registry.get_all("bc1qSELLER.solo").await.len() == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }

    orders
        .create(
            "bc1qSELLER.solo".to_string(),
            ext_target(&buyer_addr.to_string(), "acctBuyer"),
            None,
            crate::orders::now_ms() + 60_000,
            1.0,
            1.0,
        )
        .await
        .unwrap();

    drop(m1);
    let hull = loop {
        if let Some(rig) = sv2_rigs.get("bc1qSELLER.solo").await {
            if rig.inner.lock().await.members.is_empty() {
                break rig;
            }
        }
        tokio::task::yield_now().await;
    };

    let mut m2 = MockMiner::connect(proxy_addr).await.unwrap();
    m2.setup().await.unwrap();
    let (c2, p2) = m2.open("bc1qSELLER.solo", 1).await.unwrap();
    assert_eq!(
        p2,
        vec![0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe],
        "the first OpenSuccess after the reattach must already be the SV1 pool's"
    );

    // The hull is gone from both registries; only the fresh translated
    // session serves the worker (and, translated, is no bundle target).
    assert!(sv2_rigs.get("bc1qSELLER.solo").await.is_none());
    let sessions = registry.get_all("bc1qSELLER.solo").await;
    assert_eq!(sessions.len(), 1, "only the fresh session is registered");
    assert!(
        !sessions[0].ptr_eq(&AnySession::Sv2(hull.clone())),
        "the registered session is not the retired hull"
    );
    // Retired for good: its tasks have stopped, and a switch retry still
    // holding it cannot install a new upstream on it.
    tokio::time::sleep(Duration::from_millis(50)).await;
    {
        let i = hull.inner.lock().await;
        assert!(i.retired);
        assert!(i.active.reader.is_finished() && i.active.writer.is_finished());
        assert!(i.supervisor.as_ref().is_none_or(|h| h.is_finished()));
        assert!(i.vardiff.as_ref().is_none_or(|h| h.is_finished()));
    }
    assert!(
        hull.switch_to(
            "o-retired".into(),
            ext_target(&buyer_addr.to_string(), "acctBuyer")
        )
        .await
        .is_err(),
        "a retired rig takes no new upstream"
    );

    // Still connected past the old retry's first backoff, and mining for B.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        m2.read_until_cid(mining::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB),
    )
    .await
    .expect("translated job on the fresh session")
    .unwrap();
    m2.submit(c2, 0).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), sub_rx.recv())
        .await
        .expect("share reached the SV1 buyer pool")
        .unwrap();
}

// ── the SV2 probe: "down" is not "speaks SV1" ────────────────────────
//
// The probe answers two questions at once and only one is about protocols.
// While they shared an arm, a pool RESTART read as "this pool speaks SV1" and
// bought the rig a permanent downgrade to translation — nothing ever re-probes
// SV2. These pin the split on real sockets.

/// An address with nothing behind it: bind, read the port, drop the listener,
/// so the port is real but closed — what a restarting pool looks like.
async fn dead_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    drop(l);
    addr.to_string()
}

#[tokio::test]
async fn a_pool_that_is_down_is_not_mistaken_for_an_sv1_pool() {
    let target = ext_target(&dead_addr().await, "u");
    match probe_sv2(&target).await {
        Err(ProbeFailure::Unreachable(_)) => {}
        Err(ProbeFailure::NotSv2(e)) => {
            panic!("a closed port must not read as an SV1 pool — that downgrade is permanent: {e}")
        }
        Ok(_) => panic!("nothing is listening; the probe cannot succeed"),
    }
}

#[tokio::test]
async fn a_pool_that_answers_but_never_speaks_sv2_is_translated() {
    // Accepts, then says nothing: an SV1 pool making no sense of the Noise
    // bytes. It ANSWERED, so this is a protocol verdict and translation is right.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let held = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop(sock);
    });

    let target = ext_target(&addr, "u");
    match probe_sv2(&target).await {
        Err(ProbeFailure::NotSv2(_)) => {}
        Err(ProbeFailure::Unreachable(e)) => {
            panic!("the pool accepted the connection, so it is reachable: {e}")
        }
        Ok(_) => panic!("a silent peer cannot complete the SV2 setup"),
    }
    held.abort();
}

#[tokio::test]
async fn a_pool_that_hangs_up_mid_handshake_is_translated() {
    // Accepts and closes at once — the other shape of "not SV2", and it must
    // not be confused with an absent pool either.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let held = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        drop(sock);
    });

    let target = ext_target(&addr, "u");
    match probe_sv2(&target).await {
        Err(ProbeFailure::NotSv2(_)) => {}
        Err(ProbeFailure::Unreachable(e)) => panic!("it accepted the connection first: {e}"),
        Ok(_) => panic!("a peer that hangs up cannot complete the SV2 setup"),
    }
    held.abort();
}

#[tokio::test]
async fn a_real_sv2_pool_still_probes_clean() {
    // The positive control: without it, "everything fails the probe" would read
    // the same as "these three fail the probe".
    let keys = NoiseKeys::generate();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (tx, _rx) = mpsc::unbounded_channel();
    let pool = tokio::spawn(mock_pool(listener, vec![0xAA; 8], 1, keys.clone(), tx));

    let mut target = ext_target(&addr, "u");
    target.authority_pubkey = Some(keys.public_b58());
    match probe_sv2(&target).await {
        Ok(_) => {}
        Err(ProbeFailure::Unreachable(e)) => panic!("the mock pool is listening: {e}"),
        Err(ProbeFailure::NotSv2(e)) => panic!("the mock pool speaks SV2: {e}"),
    }
    pool.abort();
}

/// A pool restart re-opens every channel of a rig on one connection. The pool
/// sends each channel's first job right after ITS OpenSuccess — i.e. while the
/// proxy is already waiting for the NEXT channel's success. Those frames must
/// reach the miners.
///
/// Dropped, they would leave every channel but the last hashing a job under an
/// extranonce prefix the pool has reassigned (`job-not-found` /
/// `difficulty-too-low` on every share).
///
/// The assertion is per channel, not a count: with three channels a relay that
/// drops them still delivers ONE job (the last channel's, read by the steady
/// reader), so "at least one job arrived" would pass on the defect.
#[tokio::test]
async fn upstream_reopen_delivers_a_job_to_every_channel() {
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let pool_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = pool_b.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel();
    let (b_tx, _b_rx) = mpsc::unbounded_channel();
    let pool_keys = NoiseKeys::generate();
    tokio::spawn(mock_pool(pool_a, vec![0xAA; 4], 7, pool_keys.clone(), a_tx));
    tokio::spawn(mock_pool(
        pool_b,
        vec![0xBB; 4],
        99,
        pool_keys.clone(),
        b_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let pool = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(pool.clone()),
        orders: crate::orders::OrderStore::new(pool.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    // Three channels, like the three bitaxes bundled onto one rig on prod.
    let (cid1, _) = miner.open("bc1qSELLER.rig1", 1).await.unwrap();
    let (cid2, _) = miner.open("bc1qSELLER.rig1", 2).await.unwrap();
    let (cid3, _) = miner.open("bc1qSELLER.rig1", 3).await.unwrap();
    let opened: HashSet<u32> = [cid1, cid2, cid3].into_iter().collect();
    assert_eq!(opened.len(), 3, "three distinct downstream channels");

    // Precondition, and the negative control's other half: on pool A every
    // channel got its job the ordinary way (miner-driven opens, steady reader).
    let on_a = miner
        .channels_with_a_job(3, std::time::Duration::from_secs(5))
        .await;
    assert_eq!(
        on_a, opened,
        "before any switch every channel must already have a job; got {on_a:?}"
    );

    // Now the case under test: ONE re-open loop over all three channels.
    let sess = loop {
        if let Some(s) = registry.get_all("bc1qSELLER.rig1").await.into_iter().next() {
            break s;
        }
        tokio::task::yield_now().await;
    };
    sess.switch_to("o1".to_string(), ext_target(&b_addr.to_string(), "acctB"))
        .await
        .unwrap();

    let on_b = miner
        .channels_with_a_job(3, std::time::Duration::from_secs(5))
        .await;
    assert_eq!(
        on_b,
        opened,
        "every channel must get a job from the new upstream, not just the last \
         one opened; missing {:?}",
        opened.difference(&on_b).collect::<Vec<_>>()
    );
}

/// A rig that failed over to SV1 and came straight back to SV2 must accept
/// bundling again.
///
/// `attach_member` refuses while the rig is `translating`, and rightly so — a
/// translated rig speaks one SV1 connection and cannot multiplex a second
/// member onto it. But the flag has to come back DOWN when a swap returns the
/// rig to SV2, or same-rig miners reconnecting afterwards are each refused and
/// come up as standalone sessions.
#[tokio::test]
async fn a_rig_that_came_back_from_translation_bundles_again() {
    // Idle pool speaks SV2 → the rig registers as the bundle target, as on prod.
    let sv2_idle = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idle_addr = sv2_idle.local_addr().unwrap();
    let (idle_tx, _idle_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool_multi(
        sv2_idle,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        idle_tx,
    ));

    // The pool it fails over to speaks SV1 → that swap translates.
    let sv1_pool = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sv1_addr = sv1_pool.local_addr().unwrap();
    let (sub_tx, _sub_rx) = mpsc::unbounded_channel::<()>();
    tokio::spawn(mock_sv1_pool_translate(sv1_pool, sub_tx));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let orders = crate::orders::OrderStore::new(db.clone());
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: orders.clone(),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.farm",
        ext_target(&idle_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });

    let mut m1 = MockMiner::connect(proxy_addr).await.unwrap();
    m1.setup().await.unwrap();
    let (cid1, p1) = m1.open("bc1qSELLER.farm", 1).await.unwrap();
    assert_eq!(p1, vec![0xAA; 8], "first member is on the SV2 idle pool");
    let sess = loop {
        if let Some(s) = registry.get_all("bc1qSELLER.farm").await.into_iter().next() {
            break s;
        }
        tokio::task::yield_now().await;
    };
    let crate::control::AnySession::Sv2(rig) = sess.clone() else {
        panic!("the rig must be an SV2 session");
    };

    // Away to SV1 …
    let sv1_target = ext_target(&sv1_addr.to_string(), "acctSv1");
    let order = orders
        .create(
            "bc1qSELLER.farm".into(),
            sv1_target.clone(),
            None,
            0,
            0.0,
            0.0,
        )
        .await
        .unwrap();
    sess.switch_to(order.id.clone(), sv1_target).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(15), m1.read_until_set_extranonce())
        .await
        .expect("set_extranonce after the translated switch")
        .unwrap();
    // Precondition — without it the swap back would prove nothing, because a
    // rig that never translated has nothing to clear.
    assert!(
        rig.is_translating().await,
        "precondition: the failover must actually have translated the rig"
    );

    // … and straight back to the SV2 idle pool, as the prod failover did.
    // Cancel first: a still-active order would send the NEXT miner straight to
    // the buyer's pool, so the test would be measuring the wrong upstream.
    orders.cancel(&order.id).await.unwrap();
    rig.revert().await.unwrap();
    let (re_cid, re_prefix) =
        tokio::time::timeout(Duration::from_secs(15), m1.read_until_set_extranonce())
            .await
            .expect("set_extranonce after the swap back to SV2")
            .unwrap();
    assert_eq!(re_cid, cid1, "channel id stable across the swap");
    assert_eq!(
        re_prefix,
        vec![0xAA; 8],
        "back on the SV2 pool's extranonce"
    );
    assert!(
        !rig.is_translating().await,
        "a rig back on a native SV2 upstream must not still call itself translating"
    );

    // A second same-rig miner must now bundle onto that rig, not build its own.
    let mut m2 = MockMiner::connect(proxy_addr).await.unwrap();
    m2.setup().await.unwrap();
    let (_cid2, p2) = m2.open("bc1qSELLER.farm", 1).await.unwrap();
    assert_eq!(
        p2,
        vec![0xAA; 8],
        "the second member shares the rig's SV2 upstream"
    );
    assert_eq!(
        registry.get_all("bc1qSELLER.farm").await.len(),
        1,
        "both miners are one rig; a second registry entry means the stale \
         `translating` flag refused the bundle"
    );
}

#[tokio::test]
async fn a_failed_attach_switch_is_retried_until_the_rental_pool_answers() {
    // Members attach while the one TCP connect to the rental pool fails. The
    // attach must keep retrying while the order is active, and land the rig on
    // the rental once the pool is reachable again, instead of mining for the
    // seller for the rest of the order.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool_multi(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));
    // Pool B: reserve an address, then close it so the first switch hits a
    // dead port (ProbeFailure::Unreachable, not NotSv2).
    let b_addr = dead_addr().await;

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let orders = crate::orders::OrderStore::new(db.clone());
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: orders.clone(),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.farm",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });

    // First member brings the rig up on the idle pool A.
    let mut m1 = MockMiner::connect(proxy_addr).await.unwrap();
    m1.setup().await.unwrap();
    let (_c1, p1) = m1.open("bc1qSELLER.farm", 1).await.unwrap();
    assert_eq!(p1, vec![0xAA; 8]);
    loop {
        if registry.get_all("bc1qSELLER.farm").await.len() == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }

    // Rent it onto B while B is down.
    orders
        .create(
            "bc1qSELLER.farm".to_string(),
            ext_target(&b_addr, "acctB"),
            None,
            crate::orders::now_ms() + 60_000,
            1.0,
            1.0,
        )
        .await
        .unwrap();

    // Second member attaches: the reconcile switch fails, it bundles on A.
    let mut m2 = MockMiner::connect(proxy_addr).await.unwrap();
    m2.setup().await.unwrap();
    let (_c2, p2) = m2.open("bc1qSELLER.farm", 1).await.unwrap();
    assert_eq!(p2, vec![0xAA; 8], "with B down the attach bundles on A");
    let st = registry.aggregated_status("bc1qSELLER.farm").await.unwrap();
    assert_eq!(st.routing, "idle", "precondition: the switch to B failed");

    // B comes up on the reserved address.
    let pool_b = TcpListener::bind(&b_addr).await.unwrap();
    let (b_tx, _b_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool_multi(
        pool_b,
        vec![0xBB; 8],
        99,
        NoiseKeys::generate(),
        b_tx,
    ));

    // The retry lands the rig on B without any member reconnecting.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let st = registry.aggregated_status("bc1qSELLER.farm").await.unwrap();
        if st.routing == "rented" {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "rig never switched to the rental after B came up (routing={})",
            st.routing
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // A member coming back after the forced reconnect lands on B.
    let mut m3 = MockMiner::connect(proxy_addr).await.unwrap();
    m3.setup().await.unwrap();
    let (_c3, p3) = m3.open("bc1qSELLER.farm", 1).await.unwrap();
    assert_eq!(p3, vec![0xBB; 8], "reattaching member lands on the rental");
}

#[tokio::test]
async fn a_worker_with_an_active_order_but_no_seller_row_is_admitted_onto_the_rental() {
    // The seller's rig row is gone while the buyer's order still runs: the
    // reconnect must be admitted onto the rental, not refused as unregistered.
    // Admission is order OR rig, as on SV1.
    let pool_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = pool_b.local_addr().unwrap();
    let (b_tx, _b_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool_multi(
        pool_b,
        vec![0xBB; 8],
        99,
        NoiseKeys::generate(),
        b_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let orders = crate::orders::OrderStore::new(db.clone());
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: orders.clone(),
    };
    // Deliberately NO register_rig: only the order knows this worker.
    let order = orders
        .create(
            "bc1qSELLER.farm".to_string(),
            ext_target(&b_addr.to_string(), "acctB"),
            None,
            crate::orders::now_ms() + 60_000,
            1.0,
            1.0,
        )
        .await
        .unwrap();
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });

    let mut m1 = MockMiner::connect(proxy_addr).await.unwrap();
    m1.setup().await.unwrap();
    let (_c1, p1) = m1.open("bc1qSELLER.farm", 1).await.unwrap();
    assert_eq!(
        p1,
        vec![0xBB; 8],
        "admitted on the order, opened on the rental"
    );
    let st = registry.aggregated_status("bc1qSELLER.farm").await.unwrap();
    assert_eq!(st.routing, "rented");

    // Once the order is gone there is neither order nor rig: refused.
    orders.cancel(&order.id).await.unwrap();
    let mut m2 = MockMiner::connect(proxy_addr).await.unwrap();
    let refused = match m2.setup().await {
        Err(_) => true,
        Ok(()) => m2.open("bc1qSELLER.farm", 1).await.is_err(),
    };
    assert!(refused, "without order or rig the worker is unregistered");
}

// ── a pool difficulty far above the device ──────────────────────────
//
// The field case: a ~1.4 TH/s rig rented onto a solo pool that sets
// difficulty 1M, one accepted share every ~50 minutes. Here the pool sets
// difficulty 1.0, which a CPU never meets. The miner must get a target it can
// hit, have those shares answered by the proxy and measured, while the pool
// sees only shares that meet its own target: none.

#[tokio::test]
async fn an_sv2_miner_under_a_high_pool_difficulty_is_measured_on_its_own_target() {
    let sv1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sv1_addr = sv1.local_addr().unwrap();
    let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<bool>();
    tokio::spawn(validating_sv1_pool_at(sv1, acc_tx, 1.0));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: crate::orders::OrderStore::new(db.clone()),
    };
    register_rig(
        &ctx.sellers,
        "bc1qSELLER.rig1",
        ext_target(&sv1_addr.to_string(), "acctSV1"),
    )
    .await;
    // Rented onto that pool: the withheld share must still mark the rental live.
    let orders = ctx.orders.clone();
    let order = orders
        .create(
            "bc1qSELLER.rig1".into(),
            ext_target(&sv1_addr.to_string(), "acctBuyer"),
            None,
            0,
            1.0,
            0.0,
        )
        .await
        .unwrap();
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
    });

    let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
    miner.setup().await.unwrap();
    // A small device (1 kH/s): its vardiff target is CPU-mineable.
    let spec = OpenSpec::Extended {
        request_id: 1,
        nominal_hash_rate: 1.0e3,
        max_target: vec![0xffu8; 32],
        min_extranonce_size: 4,
    };
    miner
        .write
        .write_frame(open_channel_upstream(&spec, "bc1qSELLER.rig1", 1).unwrap())
        .await
        .unwrap();
    let info = tokio::time::timeout(
        Duration::from_secs(15),
        miner.await_open_success(mining::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS),
    )
    .await
    .expect("open did not complete")
    .unwrap();
    let down_cid = info.up_channel_id;
    assert!(
        translate::difficulty_from_target(&info.target) < 1.0,
        "the miner's target is its own, not the pool's difficulty 1"
    );

    tokio::time::timeout(
        Duration::from_secs(20),
        mine_and_submit_one(&mut miner, down_cid, info.extranonce_prefix),
    )
    .await
    .expect("mining timed out: the miner never got a target it can meet")
    .unwrap();

    // The proxy answers the share itself.
    let ok_cid = tokio::time::timeout(
        Duration::from_secs(5),
        miner.read_until_cid(mining::MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS),
    )
    .await
    .expect("the share was never answered")
    .unwrap();
    assert_eq!(ok_cid, down_cid);

    // The pool saw nothing: the share is far below its target.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        acc_rx.try_recv().is_err(),
        "a share below the pool's target must not reach the pool"
    );

    // Measured, not billed.
    let st = registry.aggregated_status("bc1qSELLER.rig1").await.unwrap();
    assert!(st.hashrate_hs > 0.0, "the withheld share is measured");
    assert_eq!(
        st.delivered_work, 0.0,
        "nothing the pool accepted, nothing billed"
    );
    assert_eq!(st.submitted_shares, 0, "nothing was submitted to the pool");
    assert_eq!(st.routing, "rented");
    // Billing is buffered; flush so the stored figure is the real one.
    orders.flush().await;
    let o = orders.get(&order.id).await.unwrap().unwrap();
    assert!(
        o.last_share_ms.is_some(),
        "the withheld share marks the rental live"
    );
    assert_eq!(o.delivered_work, 0.0, "and bills nothing");
    assert!(orders.is_owed(&order.id), "but the pool owes for it");
}

/// Read SV1 lines until `pred` matches one, returning it.
async fn sv1_read_until(
    lines: &mut tokio::io::Lines<BufReader<tokio::net::tcp::OwnedReadHalf>>,
    pred: impl Fn(&Value) -> bool,
) -> Value {
    loop {
        let line = lines.next_line().await.unwrap().expect("proxy closed");
        if let Ok(v) = serde_json::from_str::<Value>(&line) {
            if pred(&v) {
                return v;
            }
        }
    }
}

#[tokio::test]
async fn an_sv1_miner_under_a_high_pool_difficulty_is_measured_on_its_own_target() {
    use stratum_core::bitcoin::hashes::{sha256d, Hash};
    use stratum_core::channels_sv2::merkle_root::merkle_root_from_path;

    let pool = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool_addr = pool.local_addr().unwrap();
    let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<bool>();
    tokio::spawn(validating_sv1_pool_at(pool, acc_tx, 1.0));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let pool_target = ext_target(&pool_addr.to_string(), "acctSV1");
    let ctx = ProxyContext {
        default_target: Some(pool_target.clone()),
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: crate::orders::OrderStore::new(db.clone()),
    };
    // Idle pool = the handshake pool, and the rental targets it too.
    register_rig(&ctx.sellers, "bc1qSELLER.rig1", pool_target.clone()).await;
    let orders = ctx.orders.clone();
    let order = orders
        .create("bc1qSELLER.rig1".into(), pool_target, None, 0, 1.0, 0.0)
        .await
        .unwrap();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            tokio::spawn(async move {
                let _ = crate::proto::relay::handle_seller_miner(sock, peer.to_string(), ctx).await;
            });
        }
    });

    // The first connection handshakes on the bootstrap, which is not logged in
    // as the worker; this miner takes no live extranonce change, so the
    // authorize sends it `client.reconnect` and the second connection
    // handshakes on the rental's pool.
    // An address of its own: reconnect hints are keyed by the miner's IP, and
    // every other SV1 test miner on 127.0.0.1 would take this one's.
    let from: std::net::SocketAddr = "127.0.0.44:0".parse().unwrap();
    let connect = || async {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(from).unwrap();
        socket.connect(proxy_addr).await.unwrap()
    };
    let sock = connect().await;
    let (r, mut w) = sock.into_split();
    let mut lines = BufReader::new(r).lines();
    w.write_all(b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[]}\n")
        .await
        .unwrap();
    sv1_read_until(&mut lines, |v| v.get("id") == Some(&json!(1))).await;
    w.write_all(
        b"{\"id\":2,\"method\":\"mining.authorize\",\"params\":[\"bc1qSELLER.rig1\",\"x\"]}\n",
    )
    .await
    .unwrap();
    tokio::time::timeout(
        Duration::from_secs(10),
        sv1_read_until(&mut lines, |v| {
            v.get("method") == Some(&json!("client.reconnect"))
        }),
    )
    .await
    .expect("the miner was never told to reconnect");

    let sock = connect().await;
    let (r, mut w) = sock.into_split();
    let mut lines = BufReader::new(r).lines();
    w.write_all(b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[]}\n")
        .await
        .unwrap();
    let sub = sv1_read_until(&mut lines, |v| v.get("id") == Some(&json!(1))).await;
    let en1 = hex_bytes(sub["result"][1].as_str().unwrap());
    w.write_all(
        b"{\"id\":2,\"method\":\"mining.authorize\",\"params\":[\"bc1qSELLER.rig1\",\"x\"]}\n",
    )
    .await
    .unwrap();
    let notify = tokio::time::timeout(
        Duration::from_secs(10),
        sv1_read_until(&mut lines, |v| {
            v.get("method") == Some(&json!("mining.notify"))
        }),
    )
    .await
    .expect("no job reached the miner");
    let p = notify["params"].as_array().unwrap();
    let job_id = p[0].as_str().unwrap().to_string();
    let coinb1 = hex_bytes(p[2].as_str().unwrap());
    let coinb2 = hex_bytes(p[3].as_str().unwrap());
    let version = u32::from_str_radix(p[5].as_str().unwrap(), 16).unwrap();
    let nbits = u32::from_str_radix(p[6].as_str().unwrap(), 16).unwrap();
    let ntime = u32::from_str_radix(p[7].as_str().unwrap(), 16).unwrap();
    let pv = [0x11u8; 32]; // the mock pool's prev-hash, internal byte order

    // The miner names the difficulty it wants, as AxeOS does; the proxy sizes
    // the miner difficulty from it, far below the pool's.
    w.write_all(b"{\"id\":4,\"method\":\"mining.suggest_difficulty\",\"params\":[0.0001]}\n")
        .await
        .unwrap();
    let sd = tokio::time::timeout(
        Duration::from_secs(5),
        sv1_read_until(&mut lines, |v| {
            v.get("method") == Some(&json!("mining.set_difficulty"))
                && v["params"][0].as_f64().is_some_and(|d| d < 1.0)
        }),
    )
    .await
    .expect("the miner never got a difficulty it can meet");
    let miner_target = translate::target_from_difficulty(sd["params"][0].as_f64().unwrap());

    // A share meeting the miner's target but not the pool's difficulty-1
    // target.
    let en2 = vec![0u8, 0, 0, 1];
    let mut full_en = en1.clone();
    full_en.extend_from_slice(&en2);
    let root = merkle_root_from_path(&coinb1, &coinb2, &full_en, &Vec::<Vec<u8>>::new()).unwrap();
    let pool_target = translate::target_from_difficulty(1.0);
    let nonce = (0u32..)
        .find(|n| {
            let mut h = Vec::with_capacity(80);
            h.extend_from_slice(&version.to_le_bytes());
            h.extend_from_slice(&pv);
            h.extend_from_slice(&root);
            h.extend_from_slice(&ntime.to_le_bytes());
            h.extend_from_slice(&nbits.to_le_bytes());
            h.extend_from_slice(&n.to_le_bytes());
            let hash = sha256d::Hash::hash(&h).to_byte_array();
            le_leq(&hash, &miner_target) && !le_leq(&hash, &pool_target)
        })
        .unwrap();
    let submit = json!({"id": 3, "method": "mining.submit", "params": [
        "bc1qSELLER.rig1", job_id, hex_string(&en2), format!("{ntime:08x}"), format!("{nonce:08x}")
    ]});
    w.write_all(format!("{submit}\n").as_bytes()).await.unwrap();

    let reply = tokio::time::timeout(
        Duration::from_secs(5),
        sv1_read_until(&mut lines, |v| v.get("id") == Some(&json!(3))),
    )
    .await
    .expect("the share was never answered");
    assert_eq!(
        reply["result"],
        json!(true),
        "the proxy accepts the share: {reply}"
    );

    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        acc_rx.try_recv().is_err(),
        "a share below the pool's target must not reach the pool"
    );
    let st = registry.aggregated_status("bc1qSELLER.rig1").await.unwrap();
    assert!(st.hashrate_hs > 0.0, "the withheld share is measured");
    assert_eq!(st.delivered_work, 0.0);
    assert_eq!(st.submitted_shares, 0);
    assert_eq!(st.routing, "rented");
    // Billing is buffered; flush so the stored figure is the real one.
    orders.flush().await;
    let o = orders.get(&order.id).await.unwrap().unwrap();
    assert!(
        o.last_share_ms.is_some(),
        "the withheld share marks the rental live"
    );
    assert_eq!(o.delivered_work, 0.0, "and bills nothing");
    assert!(orders.is_owed(&order.id), "but the pool owes for it");
}

#[tokio::test]
async fn an_idle_pool_edit_reaches_a_single_device_rig() {
    // The seller moves the rig's idle pool from A to B. The API drops the
    // miner; its rig stays warm on A as an empty hull. The reconnect must land
    // on B, not bundle back onto the hull's A.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let pool_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = pool_b.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel::<u32>();
    let (b_tx, _b_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool_multi(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));
    tokio::spawn(mock_pool_multi(
        pool_b,
        vec![0xBB; 8],
        9,
        NoiseKeys::generate(),
        b_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let sv2_rigs: Arc<Sv2RigRegistry> = Default::default();
    let sellers = crate::store::SellerStore::new(db.clone());
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: sv2_rigs.clone(),
        sellers: sellers.clone(),
        orders: crate::orders::OrderStore::new(db.clone()),
    };
    register_rig(
        &sellers,
        "bc1qSELLER.solo",
        ext_target(&a_addr.to_string(), "acctA"),
    )
    .await;
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });

    let mut m1 = MockMiner::connect(proxy_addr).await.unwrap();
    m1.setup().await.unwrap();
    let (_c1, p1) = m1.open("bc1qSELLER.solo", 1).await.unwrap();
    assert_eq!(p1, vec![0xAA; 8]);

    register_rig(
        &sellers,
        "bc1qSELLER.solo",
        ext_target(&b_addr.to_string(), "acctB"),
    )
    .await;
    drop(m1);
    loop {
        if let Some(rig) = sv2_rigs.get("bc1qSELLER.solo").await {
            if rig.inner.lock().await.members.is_empty() {
                break;
            }
        }
        tokio::task::yield_now().await;
    }

    let mut m2 = MockMiner::connect(proxy_addr).await.unwrap();
    m2.setup().await.unwrap();
    let (_c2, p2) = m2.open("bc1qSELLER.solo", 1).await.unwrap();
    assert_eq!(
        p2,
        vec![0xBB; 8],
        "the reconnect lands on the edited idle pool B"
    );
}

/// Read until the proxy closes the miner's connection.
async fn await_closed(miner: &mut MockMiner) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while read_one(&mut miner.read).await.is_ok() {}
    })
    .await
    .expect("the proxy should close the miner connection within 5s");
}

#[tokio::test]
async fn new_pools_under_a_running_order_reach_the_rig_only_once_it_is_retired() {
    // The rig is routed to the order by its id. With the order's pools
    // replaced, a reconnect alone finds the rig still routed to that order and
    // bundles back onto the replaced pool; retiring the rig makes the
    // reconnect build a fresh one from the order.
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let pool_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = pool_b.local_addr().unwrap();
    let (a_tx, _a_rx) = mpsc::unbounded_channel::<u32>();
    let (b_tx, _b_rx) = mpsc::unbounded_channel::<u32>();
    tokio::spawn(mock_pool_multi(
        pool_a,
        vec![0xAA; 8],
        7,
        NoiseKeys::generate(),
        a_tx,
    ));
    tokio::spawn(mock_pool_multi(
        pool_b,
        vec![0xBB; 8],
        99,
        NoiseKeys::generate(),
        b_tx,
    ));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let orders = crate::orders::OrderStore::new(db.clone());
    let sv2_rigs: Arc<Sv2RigRegistry> = Default::default();
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: sv2_rigs.clone(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: orders.clone(),
    };
    let worker = "bc1qSELLER.rig1";
    let order = orders
        .create(
            worker.to_string(),
            ext_target(&a_addr.to_string(), "acctA"),
            None,
            crate::orders::now_ms() + 60_000,
            1.0,
            1.0,
        )
        .await
        .unwrap();
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });

    let mut m1 = MockMiner::connect(proxy_addr).await.unwrap();
    m1.setup().await.unwrap();
    let (_c, p) = m1.open(worker, 1).await.unwrap();
    assert_eq!(p, vec![0xAA; 8], "the rental starts on pool A");

    orders
        .set_pools(&order.id, &ext_target(&b_addr.to_string(), "acctB"), None)
        .await
        .unwrap()
        .unwrap();

    // A reconnect alone: back onto the replaced pool.
    for s in registry.get_all(worker).await {
        s.force_reconnect();
    }
    await_closed(&mut m1).await;
    let mut m2 = MockMiner::connect(proxy_addr).await.unwrap();
    m2.setup().await.unwrap();
    let (_c, p) = m2.open(worker, 1).await.unwrap();
    assert_eq!(p, vec![0xAA; 8], "the rig still holds the replaced pool");

    // Retired: the miner is dropped and its reconnect opens on the new pool.
    assert!(sv2_rigs.retire(&registry, worker).await);
    await_closed(&mut m2).await;
    let mut m3 = MockMiner::connect(proxy_addr).await.unwrap();
    m3.setup().await.unwrap();
    let (_c, p) = m3.open(worker, 1).await.unwrap();
    assert_eq!(
        p,
        vec![0xBB; 8],
        "a fresh rig opens on the order's new pool"
    );

    let st = registry.aggregated_status(worker).await.unwrap();
    assert_eq!(st.routing, "rented");
    assert_eq!(st.order_id.as_deref(), Some(order.id.as_str()));
    assert!(!sv2_rigs.retire(&registry, "bc1qSELLER.none").await);
}

#[tokio::test]
async fn replacing_a_running_orders_pools_over_the_api_moves_its_sv2_miner() {
    use tower::ServiceExt;
    let pool_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_addr = pool_a.local_addr().unwrap();
    let pool_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = pool_b.local_addr().unwrap();
    // Pools that also hand the probe a job.
    let (a_tx, _a_rx) = mpsc::unbounded_channel();
    let (b_tx, _b_rx) = mpsc::unbounded_channel();
    for (listener, prefix, cid, tx) in [
        (pool_a, vec![0xAA; 4], 7, a_tx),
        (pool_b, vec![0xBB; 4], 99, b_tx),
    ] {
        tokio::spawn(crate::proto::relay::sv2_translate_tests::mock_sv2_pool(
            listener,
            NoiseKeys::generate(),
            prefix,
            cid,
            tx,
        ));
    }

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let orders = crate::orders::OrderStore::new(db.clone());
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: orders.clone(),
    };
    let app = crate::api::router(crate::api::AppState {
        registry: registry.clone(),
        sellers: ctx.sellers.clone(),
        orders: orders.clone(),
        hashrate: crate::hashrate::HashrateStore::new(db.clone()),
        api_token: "t".into(),
        chain: None,
        sv2_rigs: ctx.sv2_rigs.clone(),
    });
    let worker = "bc1qSELLER.rig1";
    let order = orders
        .create(
            worker.to_string(),
            ext_target(&a_addr.to_string(), "acctA"),
            None,
            crate::orders::now_ms() + 60_000,
            1.0,
            1.0,
        )
        .await
        .unwrap();
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });

    let mut m1 = MockMiner::connect(proxy_addr).await.unwrap();
    m1.setup().await.unwrap();
    let (_c, p) = m1.open(worker, 1).await.unwrap();
    assert_eq!(p, vec![0xAA; 4], "the rental starts on pool A");

    let resp = app
        .oneshot(
            axum::http::Request::put(format!("/api/orders/{}/pools", order.id))
                .header("content-type", "application/json")
                .header("authorization", "Bearer t")
                .body(axum::body::Body::from(
                    json!({"url": b_addr.to_string(), "user": "acctB"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    let body = http_body_util::BodyExt::collect(resp.into_body())
        .await
        .unwrap()
        .to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["reconnected"], 1, "the rig's one session is dropped");

    await_closed(&mut m1).await;
    let mut m2 = MockMiner::connect(proxy_addr).await.unwrap();
    m2.setup().await.unwrap();
    let (_c, p) = m2.open(worker, 1).await.unwrap();
    assert_eq!(p, vec![0xBB; 4], "the miner comes back on the new pool");
    let st = registry.aggregated_status(worker).await.unwrap();
    assert_eq!(st.order_id.as_deref(), Some(order.id.as_str()));
}

#[tokio::test]
async fn a_rig_on_its_rentals_fallback_moves_back_to_the_primary_through_a_fresh_rig() {
    // The rig is routed to the order by its id, so a reconnect alone would
    // bundle the miner back onto the rig's fallback upstream; the failback
    // retires the rig, and the fresh one opens on the primary. A primary that
    // stays down is probed ever less often, and a move that does not hold
    // counts as a failure.
    use crate::failback::Round;
    use crate::probe::tests::switchable;
    use std::sync::atomic::Ordering;
    let (tx, _rx) = mpsc::unbounded_channel();
    let pool = |prefix: u8, cid: u32| {
        let tx = tx.clone();
        async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(crate::proto::relay::sv2_translate_tests::mock_sv2_pool(
                listener,
                NoiseKeys::generate(),
                vec![prefix; 4],
                cid,
                tx,
            ));
            addr.to_string()
        }
    };
    let (primary, primary_up) = switchable(&ext_target(&pool(0xAA, 7).await, "acctP")).await;
    let fallback = ext_target(&pool(0xFB, 99).await, "acctF");

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let registry = crate::registry::Registry::new();
    let db = crate::db::test_pool().await;
    let orders = crate::orders::OrderStore::new(db.clone());
    let sv2_rigs: Arc<Sv2RigRegistry> = Default::default();
    let ctx = ProxyContext {
        default_target: None,
        registry: registry.clone(),
        sv2_rigs: sv2_rigs.clone(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: orders.clone(),
    };
    let worker = "bc1qSELLER.rig1";
    let order = orders
        .create(
            worker.to_string(),
            primary,
            Some(fallback),
            crate::orders::now_ms() + 60_000,
            1.0,
            1.0,
        )
        .await
        .unwrap();
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = proxy.accept().await.unwrap();
            let ctx = ctx.clone();
            let keys = keys.clone();
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });
    let connect = || async {
        let mut miner = MockMiner::connect(proxy_addr).await.unwrap();
        miner.setup().await.unwrap();
        let (_c, prefix) = miner.open(worker, 1).await.unwrap();
        (miner, prefix)
    };

    let (mut m1, p) = connect().await;
    assert_eq!(
        p,
        vec![0xFB; 4],
        "the primary is down: the rental mines on its fallback"
    );

    let mut failback = crate::failback::Failback::default();
    let id = order.id.clone();
    let round = |probed: bool, moved: bool| Round {
        probed: if probed { vec![id.clone()] } else { vec![] },
        moved: if moved { vec![id.clone()] } else { vec![] },
    };
    let mut rounds = Vec::new();
    for _ in 0..7 {
        rounds.push(failback.round(&orders, &registry, &sv2_rigs, None).await);
    }
    let (p, w) = (round(true, false), round(false, false));
    assert_eq!(
        rounds,
        vec![
            p.clone(),
            p.clone(),
            w.clone(),
            p.clone(),
            w.clone(),
            w.clone(),
            w.clone()
        ],
        "three failed probes, each followed by a longer wait"
    );

    primary_up.store(true, Ordering::SeqCst);
    for pass in 1..3 {
        let r = failback.round(&orders, &registry, &sv2_rigs, None).await;
        assert_eq!(r, round(true, false), "pass {pass} of 3");
    }
    let r = failback.round(&orders, &registry, &sv2_rigs, None).await;
    assert_eq!(r, round(true, true), "pass 3 of 3");
    await_closed(&mut m1).await;

    // The primary is gone again by the time the miner reconnects, a round later.
    primary_up.store(false, Ordering::SeqCst);
    let r = failback.round(&orders, &registry, &sv2_rigs, None).await;
    assert_eq!(r, round(false, false), "the rig is away");
    let (mut m2, p) = connect().await;
    assert_eq!(p, vec![0xFB; 4], "the move did not hold");
    let r = failback.round(&orders, &registry, &sv2_rigs, None).await;
    assert_eq!(
        r,
        round(false, false),
        "a move that did not hold is a failure"
    );

    primary_up.store(true, Ordering::SeqCst);
    for _ in 0..2 {
        failback.round(&orders, &registry, &sv2_rigs, None).await;
    }
    let r = failback.round(&orders, &registry, &sv2_rigs, None).await;
    assert_eq!(r, round(true, true));
    await_closed(&mut m2).await;
    let (_m3, p) = connect().await;
    assert_eq!(p, vec![0xAA; 4], "the miner comes back on the primary");
    let st = registry.aggregated_status(worker).await.unwrap();
    assert_eq!(st.order_id.as_deref(), Some(order.id.as_str()));
}

/// Serve every miner that connects with `ctx`; returns the address to dial.
async fn spawn_sv2_proxy(ctx: ProxyContext) -> std::net::SocketAddr {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = proxy.local_addr().unwrap();
    let keys = NoiseKeys::generate();
    tokio::spawn(async move {
        while let Ok((sock, peer)) = proxy.accept().await {
            let (ctx, keys) = (ctx.clone(), keys.clone());
            tokio::spawn(async move {
                let _ = handle_seller_miner_sv2(sock, peer.to_string(), ctx, keys).await;
            });
        }
    });
    addr
}

async fn sv2_ctx() -> ProxyContext {
    let db = crate::db::test_pool().await;
    ProxyContext {
        default_target: None,
        registry: crate::registry::Registry::new(),
        sv2_rigs: Default::default(),
        sellers: crate::store::SellerStore::new(db.clone()),
        orders: crate::orders::OrderStore::new(db),
    }
}

/// A [`mock_pool_multi`] tagging its channels with `prefix`.
async fn spawn_mock_pool(prefix: u8) -> UpstreamTarget {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (tx, _) = mpsc::unbounded_channel();
    tokio::spawn(mock_pool_multi(
        listener,
        vec![prefix; 8],
        50,
        NoiseKeys::generate(),
        tx,
    ));
    ext_target(&addr, "acct")
}

/// Accept one connection as an SV2 pool, up to and including the setup. One
/// that does not speak SV2 (an SV1 attempt) is closed.
async fn accept_sv2_setup(listener: &TcpListener) -> (Read, Write) {
    let keys = NoiseKeys::generate();
    'next: loop {
        let (sock, _) = listener.accept().await.unwrap();
        let noise = accept_noise_connection(sock, keys.public(), keys.secret(), CERT_VALIDITY);
        let Ok(stream) = noise.await else {
            continue;
        };
        let (mut read, mut write) = stream.into_split();
        loop {
            match read_one(&mut read).await {
                Ok(f) if wire::msg_type(&f) == common::MESSAGE_TYPE_SETUP_CONNECTION => break,
                Ok(_) => {}
                Err(_) => continue 'next,
            }
        }
        write.write_frame(setup_success(0)).await.unwrap();
        return (read, write);
    }
}

/// Answer the next channel open on a mock pool connection with channel `cid`.
async fn answer_open(read: &mut Read, write: &mut Write, cid: u32) {
    let open = loop {
        if let Some(open) = parse_miner_open(&mut read_one(read).await.unwrap()) {
            break open;
        }
    };
    let info = ChannelInfo {
        request_id: open.spec.request_id(),
        up_channel_id: cid,
        extranonce_prefix: vec![0xAA; 8],
        target: diff1_target(),
        extranonce_size: 8,
        group_channel_id: 0,
    };
    write
        .write_frame(open_success_downstream(&open.spec, cid, 0, &info).unwrap())
        .await
        .unwrap();
}

const RIG: &str = "bc1qSELLER.rig1";

/// The prefix of the channel a miner of [`RIG`] gets within `secs`.
async fn first_channel_within(addr: std::net::SocketAddr, secs: u64) -> Vec<u8> {
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    tokio::time::timeout(Duration::from_secs(secs), miner.open(RIG, 1))
        .await
        .expect("the miner should get a channel in time")
        .expect("the miner should get a channel")
        .1
}

#[tokio::test]
async fn a_primary_that_accepts_and_stays_silent_does_not_hold_a_rig_off_its_fallback() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary = ext_target(&silent.local_addr().unwrap().to_string(), "acct");
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok(conn) = silent.accept().await {
            held.push(conn);
        }
    });
    let ctx = sv2_ctx().await;
    let fallback = spawn_mock_pool(0xFB).await;
    ctx.orders
        .create(RIG.into(), primary, Some(fallback), 0, 1.0, 0.0)
        .await
        .unwrap();
    let addr = spawn_sv2_proxy(ctx).await;
    assert_eq!(first_channel_within(addr, 12).await, vec![0xFB; 8]);
}

#[tokio::test]
async fn a_primary_that_refuses_the_channel_open_sends_the_rig_to_its_fallback() {
    let refusing = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary = ext_target(&refusing.local_addr().unwrap().to_string(), "acct");
    tokio::spawn(async move {
        loop {
            let (mut read, mut write) = accept_sv2_setup(&refusing).await;
            tokio::spawn(async move {
                while let Ok(mut f) = read_one(&mut read).await {
                    if let Some(open) = parse_miner_open(&mut f) {
                        let e = open_channel_error(open.spec.request_id(), "unknown-user").unwrap();
                        let _ = write.write_frame(e).await;
                    }
                }
            });
        }
    });
    let ctx = sv2_ctx().await;
    let fallback = spawn_mock_pool(0xFB).await;
    ctx.orders
        .create(RIG.into(), primary, Some(fallback), 0, 1.0, 0.0)
        .await
        .unwrap();
    let addr = spawn_sv2_proxy(ctx).await;
    assert_eq!(first_channel_within(addr, 5).await, vec![0xFB; 8]);
}

#[tokio::test]
async fn a_pool_that_stops_answering_channel_opens_is_given_up() {
    // The pool's connection stays open but the pool answers nothing any more.
    // A miner that opens a channel on it would wait there for good.
    let stalls = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary = ext_target(&stalls.local_addr().unwrap().to_string(), "acct");
    let (ignored, mut ignored_rx) = mpsc::unbounded_channel();
    tokio::spawn(mock_pool_stall(stalls, NoiseKeys::generate(), ignored));
    let ctx = sv2_ctx().await;
    let fallback = spawn_mock_pool(0xFB).await;
    ctx.orders
        .create(RIG.into(), primary, Some(fallback), 0, 1.0, 0.0)
        .await
        .unwrap();
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    miner.open(RIG, 1).await.unwrap();
    miner.send_open(RIG, 2).await.unwrap();
    ignored_rx.recv().await.unwrap();
    tokio::time::timeout(Duration::from_secs(15), async {
        while read_one(&mut miner.read).await.is_ok() {}
    })
    .await
    .expect("the miner should be dropped for a fresh handshake");
    assert_eq!(first_channel_within(addr, 5).await, vec![0xFB; 8]);
}

#[tokio::test]
async fn rejects_for_a_closed_channel_do_not_end_a_rental() {
    // A stalled pool answers a departed miner's queued shares once it is back.
    // By then their jobs are gone and it rejects them all, after the channel
    // they were sent on was closed.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary = ext_target(&listener.local_addr().unwrap().to_string(), "acct");
    let (sent_tx, mut sent_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let (mut read, mut write) = accept_sv2_setup(&listener).await;
        answer_open(&mut read, &mut write, 7).await;
        while wire::msg_type(&read_one(&mut read).await.unwrap())
            != mining::MESSAGE_TYPE_CLOSE_CHANNEL
        {}
        for sequence_number in 0..40 {
            let e = mining::SubmitSharesErrorOwned {
                channel_id: 7,
                sequence_number,
                error_code: Str0255Owned::try_from("invalid-job-id".to_string()).unwrap(),
            };
            let f = wire::frame_from(AnyMessageOwned::Mining(MiningOwned::SubmitSharesError(e)));
            write.write_frame(f).await.unwrap();
        }
        sent_tx.send(()).unwrap();
        std::future::pending::<()>().await;
    });
    let ctx = sv2_ctx().await;
    let orders = ctx.orders.clone();
    let order = orders
        .create(RIG.into(), primary, None, 0, 1.0, 0.0)
        .await
        .unwrap();
    orders.add_work(&order.id, 1.0, 1);
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    miner.open(RIG, 1).await.unwrap();
    drop(miner);
    sent_rx.recv().await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    orders.flush().await;
    let ended = orders.take_finished(crate::orders::now_ms()).await;
    assert!(ended.is_empty(), "{:?}", ended[0].end_detail);
}

#[tokio::test]
async fn shares_sent_while_the_pool_is_gone_are_not_counted_as_submitted() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary = ext_target(&listener.local_addr().unwrap().to_string(), "acct");
    let (gone_tx, gone_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut read, mut write) = accept_sv2_setup(&listener).await;
        answer_open(&mut read, &mut write, 7).await;
        drop(listener);
        gone_tx.send(()).unwrap();
    });
    let ctx = sv2_ctx().await;
    let orders = ctx.orders.clone();
    let order = orders
        .create(RIG.into(), primary, None, 0, 1.0, 0.0)
        .await
        .unwrap();
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    let (cid, _) = miner.open(RIG, 1).await.unwrap();
    gone_rx.await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    for seq in 0..5 {
        miner.submit(cid, seq).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    orders.flush().await;
    let stored = orders.get(&order.id).await.unwrap().unwrap();
    assert_eq!(stored.submitted_shares, 0);
}

#[tokio::test]
async fn a_second_worker_on_one_sv2_connection_is_refused() {
    let ctx = sv2_ctx().await;
    let pool = spawn_mock_pool(0xAA).await;
    register_rig(&ctx.sellers, RIG, pool).await;
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    miner.open(RIG, 1).await.unwrap();
    miner.send_open("bc1qSELLER.rig2", 2).await.unwrap();
    // An open error leads with its request id where others have a channel id.
    let refused = tokio::time::timeout(
        Duration::from_secs(3),
        miner.read_until_cid(mining::MESSAGE_TYPE_OPEN_MINING_CHANNEL_ERROR),
    )
    .await
    .expect("the second worker's open should be refused");
    assert_eq!(refused.unwrap(), 2);
}

#[tokio::test]
async fn an_sv1_pool_setting_difficulty_zero_is_dropped_by_an_sv2_miner() {
    use crate::probe::tests::{sv1_pool, Sv1Pool};
    let line = r#"{"id":null,"method":"mining.set_difficulty","params":[0]}"#;
    let ctx = sv2_ctx().await;
    register_rig(&ctx.sellers, RIG, sv1_pool(Sv1Pool::Says(line)).await).await;
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    miner.open(RIG, 1).await.unwrap();
    await_closed(&mut miner).await;
}

/// How a pool treats every channel open after the first one it ever got.
#[derive(Clone, Copy)]
enum LaterOpens {
    Ignore,
    Refuse,
}

/// A pool that sets every connection up and opens one channel in its life.
async fn spawn_one_open_pool(later: LaterOpens) -> UpstreamTarget {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let opened = Arc::new(std::sync::atomic::AtomicBool::new(false));
    tokio::spawn(async move {
        loop {
            let (mut read, mut write) = accept_sv2_setup(&listener).await;
            let opened = opened.clone();
            tokio::spawn(async move {
                if !opened.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    answer_open(&mut read, &mut write, 7).await;
                }
                while let Ok(mut f) = read_one(&mut read).await {
                    if let (Some(open), LaterOpens::Refuse) = (parse_miner_open(&mut f), later) {
                        let id = open.spec.request_id();
                        let e = open_channel_error(id, "unknown-user").unwrap();
                        let _ = write.write_frame(e).await;
                    }
                }
            });
        }
    });
    ext_target(&addr, "acct")
}

/// A rented rig mines on a pool that then stops opening channels. Its miner
/// leaves and comes back again and again while the rig is still warm, each
/// time waiting `patience`, less than the proxy needs to try both pools. It
/// must end up within a few visits on the rental's `fallback`, whose channels
/// carry `prefix`.
async fn a_returning_miner_reaches(
    fallback: UpstreamTarget,
    prefix: Vec<u8>,
    later: LaterOpens,
    patience: Duration,
) {
    let ctx = sv2_ctx().await;
    let primary = spawn_one_open_pool(later).await;
    ctx.orders
        .create(RIG.into(), primary, Some(fallback), 0, 1.0, 0.0)
        .await
        .unwrap();
    let addr = spawn_sv2_proxy(ctx).await;
    assert_eq!(first_channel_within(addr, 5).await, vec![0xAA; 8]);
    for _ in 0..5 {
        let mut miner = MockMiner::connect(addr).await.unwrap();
        miner.setup().await.unwrap();
        match tokio::time::timeout(patience, miner.open(RIG, 1)).await {
            Ok(Ok((_, got))) if got == prefix => return,
            _ => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    panic!("the miner never reached the fallback");
}

#[tokio::test]
async fn a_miner_returning_to_a_stuck_pool_reaches_the_fallback() {
    let (pool, patience) = (spawn_mock_pool(0xFB).await, LOGIN_TIMEOUT / 2);
    a_returning_miner_reaches(pool, vec![0xFB; 8], LaterOpens::Ignore, patience).await;
}

#[tokio::test]
async fn a_miner_returning_to_a_pool_that_refuses_it_reaches_the_fallback() {
    let (pool, patience) = (spawn_mock_pool(0xFB).await, LOGIN_TIMEOUT / 2);
    a_returning_miner_reaches(pool, vec![0xFB; 8], LaterOpens::Refuse, patience).await;
}

#[tokio::test]
async fn a_miner_returning_to_a_stuck_pool_reaches_an_sv1_fallback() {
    // A translated rig does not stay warm for the miner's next visit, so one
    // visit has to be enough. An SV1 pool may leave the SV2 probe unanswered,
    // which takes its whole timeout; with the stuck primary first it is more
    // than this miner waits.
    use crate::probe::tests::{sv1_pool, Sv1Pool};
    let pool = sv1_pool(Sv1Pool::Raises).await;
    let patience = translate::UPSTREAM_PROBE_TIMEOUT + LOGIN_TIMEOUT / 2;
    let prefix = vec![0xDE, 0xAD, 0xBE, 0xEF];
    a_returning_miner_reaches(pool, prefix, LaterOpens::Ignore, patience).await;
}

#[tokio::test]
async fn channel_opens_on_one_pool_connection_have_distinct_request_ids() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = ext_target(&listener.local_addr().unwrap().to_string(), "acct");
    let (tx, mut ids) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let (mut read, mut write) = accept_sv2_setup(&listener).await;
        let mut cid = 7;
        while let Ok(mut f) = read_one(&mut read).await {
            let Some(open) = parse_miner_open(&mut f) else {
                continue;
            };
            tx.send(open.spec.request_id()).unwrap();
            let info = ChannelInfo {
                request_id: open.spec.request_id(),
                up_channel_id: cid,
                extranonce_prefix: vec![0xAA; 8],
                target: diff1_target(),
                extranonce_size: 8,
                group_channel_id: 0,
            };
            let f = open_success_downstream(&open.spec, cid, 0, &info).unwrap();
            write.write_frame(f).await.unwrap();
            cid += 1;
        }
    });
    let ctx = sv2_ctx().await;
    register_rig(&ctx.sellers, RIG, pool).await;
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    miner.open(RIG, 1).await.unwrap();
    miner.open(RIG, 2).await.unwrap();
    assert_ne!(ids.recv().await, ids.recv().await);
}

#[tokio::test]
async fn one_unanswered_open_leaves_the_miners_of_a_working_pool_alone() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = ext_target(&listener.local_addr().unwrap().to_string(), "acct");
    // Serves its first channel and ignores every other open.
    tokio::spawn(async move {
        let (mut read, mut write) = accept_sv2_setup(&listener).await;
        answer_open(&mut read, &mut write, 7).await;
        for job_id in 1.. {
            for f in initial_job_frames(7, job_id) {
                write.write_frame(f).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    let ctx = sv2_ctx().await;
    register_rig(&ctx.sellers, RIG, pool).await;
    let addr = spawn_sv2_proxy(ctx).await;
    let mut working = MockMiner::connect(addr).await.unwrap();
    working.setup().await.unwrap();
    working.open(RIG, 1).await.unwrap();
    let mut ignored = MockMiner::connect(addr).await.unwrap();
    ignored.setup().await.unwrap();
    ignored.send_open(RIG, 5).await.unwrap();
    let refused = tokio::time::timeout(
        LOGIN_TIMEOUT * 2,
        ignored.read_until_cid(mining::MESSAGE_TYPE_OPEN_MINING_CHANNEL_ERROR),
    )
    .await
    .expect("the miner without a channel should be told");
    assert_eq!(refused.unwrap(), 5);
    let dropped = tokio::time::timeout(Duration::from_secs(1), async {
        while read_one(&mut working.read).await.is_ok() {}
    })
    .await;
    assert!(dropped.is_err(), "the working miner was disconnected");
}

#[tokio::test]
async fn a_channel_opened_for_a_miner_that_left_is_closed_again() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = ext_target(&listener.local_addr().unwrap().to_string(), "acct");
    let (left_tx, left_rx) = tokio::sync::oneshot::channel::<()>();
    let (asked_tx, asked_rx) = tokio::sync::oneshot::channel::<()>();
    let closed = tokio::spawn(async move {
        let (mut read, mut write) = accept_sv2_setup(&listener).await;
        answer_open(&mut read, &mut write, 7).await;
        let open = loop {
            if let Some(open) = parse_miner_open(&mut read_one(&mut read).await.unwrap()) {
                break open;
            }
        };
        asked_tx.send(()).unwrap();
        left_rx.await.unwrap();
        let info = ChannelInfo {
            request_id: open.spec.request_id(),
            up_channel_id: 8,
            extranonce_prefix: vec![0xAA; 8],
            target: diff1_target(),
            extranonce_size: 8,
            group_channel_id: 0,
        };
        let f = open_success_downstream(&open.spec, 8, 0, &info).unwrap();
        write.write_frame(f).await.unwrap();
        loop {
            let mut f = read_one(&mut read).await.unwrap();
            if wire::msg_type(&f) == mining::MESSAGE_TYPE_CLOSE_CHANNEL {
                return wire::read_channel_id(&mut f);
            }
        }
    });
    let ctx = sv2_ctx().await;
    register_rig(&ctx.sellers, RIG, pool).await;
    let addr = spawn_sv2_proxy(ctx).await;
    let mut stays = MockMiner::connect(addr).await.unwrap();
    stays.setup().await.unwrap();
    stays.open(RIG, 1).await.unwrap();
    let mut leaves = MockMiner::connect(addr).await.unwrap();
    leaves.setup().await.unwrap();
    leaves.send_open(RIG, 1).await.unwrap();
    asked_rx.await.unwrap();
    drop(leaves);
    tokio::time::sleep(Duration::from_millis(200)).await;
    left_tx.send(()).unwrap();
    let cid = tokio::time::timeout(Duration::from_secs(3), closed)
        .await
        .expect("the ownerless channel should be closed");
    assert_eq!(cid.unwrap(), Some(8));
}

/// A pool that raises its difficulty from 1000 to 4000 after two shares and
/// acknowledges them together with the third, all three found on the job the
/// miner got at 1000.
async fn spawn_raising_sv2_pool() -> UpstreamTarget {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let (mut read, mut write) = accept_sv2_setup(&listener).await;
            tokio::spawn(async move {
                let open = loop {
                    if let Some(open) = parse_miner_open(&mut read_one(&mut read).await.unwrap()) {
                        break open;
                    }
                };
                let info = ChannelInfo {
                    request_id: open.spec.request_id(),
                    up_channel_id: 7,
                    extranonce_prefix: vec![0xAA; 8],
                    target: translate::target_from_difficulty(1000.0).to_vec(),
                    extranonce_size: 8,
                    group_channel_id: 0,
                };
                let ok = open_success_downstream(&open.spec, 7, 0, &info).unwrap();
                write.write_frame(ok).await.unwrap();
                for f in initial_job_frames(7, 1) {
                    write.write_frame(f).await.unwrap();
                }
                let mut shares = 0;
                while let Ok(mut f) = read_one(&mut read).await {
                    let mt = wire::msg_type(&f);
                    let Ok(Mining::SubmitSharesExtended(s)) = Mining::try_from((mt, f.payload()))
                    else {
                        continue;
                    };
                    let last_sequence_number = s.sequence_number;
                    shares += 1;
                    let reply = match shares {
                        2 => {
                            let target = translate::target_from_difficulty(4000.0);
                            set_target(7, target.to_vec()).unwrap()
                        }
                        3 => {
                            let ok = SubmitSharesSuccess {
                                channel_id: 7,
                                last_sequence_number,
                                new_submits_accepted_count: 3,
                                new_shares_sum: 0,
                            };
                            wire::frame_from(AnyMessageOwned::Mining(
                                MiningOwned::SubmitSharesSuccess(ok),
                            ))
                        }
                        _ => continue,
                    };
                    write.write_frame(reply).await.unwrap();
                }
            });
        }
    });
    ext_target(&addr, "acct")
}

/// `(accepted shares, delivered work)` of the order, once booked.
async fn booked(orders: &OrderStore, id: &str) -> (u64, f64) {
    tokio::time::sleep(Duration::from_millis(400)).await;
    orders.flush().await;
    let o = orders.get(id).await.unwrap().unwrap();
    (o.accepted_shares, o.delivered_work.round())
}

#[tokio::test]
async fn a_batch_acked_after_a_raise_is_billed_at_what_each_share_was_worth() {
    let ctx = sv2_ctx().await;
    let orders = ctx.orders.clone();
    let pool = spawn_raising_sv2_pool().await;
    let order = orders
        .create(RIG.into(), pool, None, 0, 1.0, 0.0)
        .await
        .unwrap();
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    let (cid, _) = miner.open(RIG, 1).await.unwrap();
    for seq in 1..=3 {
        miner.submit(cid, seq).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(booked(&orders, &order.id).await, (3, 3000.0));
}

#[tokio::test]
async fn an_sv1_miners_batch_acked_after_a_raise_is_billed_at_what_each_share_was_worth() {
    let pool = spawn_raising_sv2_pool().await;
    let bootstrap = crate::probe::tests::sv1_pool(crate::probe::tests::Sv1Pool::Silent).await;
    let ctx = ProxyContext {
        default_target: Some(bootstrap),
        ..sv2_ctx().await
    };
    let orders = ctx.orders.clone();
    let order = orders
        .create(RIG.into(), pool, None, 0, 1.0, 0.0)
        .await
        .unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = proxy.local_addr().unwrap();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = crate::proto::relay::handle_seller_miner(sock, peer.to_string(), ctx).await;
    });
    let (r, mut w) = TcpStream::connect(addr).await.unwrap().into_split();
    let mut lines = BufReader::new(r).lines();
    for (id, method, params) in [
        (1, "mining.subscribe", json!([])),
        (2, "mining.extranonce.subscribe", json!([])),
        (3, "mining.authorize", json!([RIG, "x"])),
    ] {
        let req = json!({"id": id, "method": method, "params": params});
        w.write_all(format!("{req}\n").as_bytes()).await.unwrap();
        sv1_read_until(&mut lines, |v| v["id"] == json!(id)).await;
    }
    let is_job = |v: &Value| v["method"] == json!("mining.notify");
    let job = tokio::time::timeout(Duration::from_secs(10), sv1_read_until(&mut lines, is_job))
        .await
        .unwrap()["params"][0]
        .clone();
    for id in 10..13 {
        let params = json!([RIG, job, "0000000000000000", "65000000", "00000000"]);
        let req = json!({"id": id, "method": "mining.submit", "params": params});
        w.write_all(format!("{req}\n").as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(booked(&orders, &order.id).await, (3, 3000.0));
}

#[tokio::test]
async fn an_sv2_miners_share_on_an_sv1_pool_is_billed_at_its_jobs_difficulty() {
    use crate::probe::tests::{sv1_pool, Sv1Pool};
    let ctx = sv2_ctx().await;
    let orders = ctx.orders.clone();
    let order = orders
        .create(
            RIG.into(),
            sv1_pool(Sv1Pool::Raises).await,
            None,
            0,
            1.0,
            0.0,
        )
        .await
        .unwrap();
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    let (cid, _) = miner.open(RIG, 1).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    miner.submit(cid, 1).await.unwrap();
    assert_eq!(booked(&orders, &order.id).await, (1, 1000.0));
}

#[tokio::test]
async fn an_sv2_rental_leaves_a_pool_whose_difficulty_pays_nothing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = ext_target(&listener.local_addr().unwrap().to_string(), "acct");
    tokio::spawn(async move {
        let (mut read, mut write) = accept_sv2_setup(&listener).await;
        drop(listener);
        answer_open(&mut read, &mut write, 7).await;
        let tiny = set_target(7, translate::target_from_difficulty(0.0001).to_vec());
        write.write_frame(tiny.unwrap()).await.unwrap();
        while read_one(&mut read).await.is_ok() {}
    });
    let ctx = sv2_ctx().await;
    let fallback = spawn_mock_pool(0xFB).await;
    ctx.orders
        .create(RIG.into(), pool, Some(fallback), 0, 1.0, 0.0)
        .await
        .unwrap();
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    let (cid, _) = miner.open(RIG, 1).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    miner.submit(cid, 1).await.unwrap();
    await_closed(&mut miner).await;
}

#[tokio::test]
async fn a_share_on_a_job_an_sv1_pool_never_sent_is_refused() {
    use crate::probe::tests::{sv1_pool, Sv1Pool};
    let ctx = sv2_ctx().await;
    let orders = ctx.orders.clone();
    let pool = sv1_pool(Sv1Pool::Raises).await;
    let order = orders.create(RIG.into(), pool, None, 0, 1.0, 0.0);
    let order = order.await.unwrap();
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    let (cid, _) = miner.open(RIG, 1).await.unwrap();
    // Before the pool's first job is through, the share has no job to go by.
    let m = SubmitSharesExtendedOwned {
        channel_id: cid,
        sequence_number: 4,
        job_id: 77,
        nonce: 0,
        ntime: 0,
        version: 0x2000_0000,
        extranonce: B032Owned::try_from(vec![0u8; 4]).unwrap(),
    };
    let f = wire::frame_from(AnyMessageOwned::Mining(MiningOwned::SubmitSharesExtended(
        m,
    )));
    miner.write.write_frame(f).await.unwrap();
    let refused = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(e) = parse_submit_error(&mut read_one(&mut miner.read).await.unwrap()) {
                break e.0;
            }
        }
    });
    assert_eq!(refused.await.expect("no answer"), 4, "its own number");
    // It is out of the way of a good share under the same number.
    tokio::time::sleep(Duration::from_millis(300)).await;
    miner.submit(cid, 4).await.unwrap();
    assert_eq!(booked(&orders, &order.id).await, (1, 1000.0));
}

#[tokio::test]
async fn worthless_shares_do_not_raise_the_bill_for_a_later_one() {
    // The pool is at 4000 for three shares it never answers, then at 1000 for
    // a fourth it accepts. The miner numbers them all the same.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = ext_target(&listener.local_addr().unwrap().to_string(), "acct");
    tokio::spawn(async move {
        let (mut read, mut write) = accept_sv2_setup(&listener).await;
        answer_open(&mut read, &mut write, 7).await;
        let at = |difficulty: f64| {
            let target = translate::target_from_difficulty(difficulty);
            set_target(7, target.to_vec()).unwrap()
        };
        write.write_frame(at(4000.0)).await.unwrap();
        let mut shares = 0;
        while let Ok(mut f) = read_one(&mut read).await {
            let mt = wire::msg_type(&f);
            let Ok(Mining::SubmitSharesExtended(s)) = Mining::try_from((mt, f.payload())) else {
                continue;
            };
            shares += 1;
            let ok = SubmitSharesSuccess {
                channel_id: 7,
                last_sequence_number: s.sequence_number,
                new_submits_accepted_count: 1,
                new_shares_sum: 0,
            };
            let reply = match shares {
                3 => at(1000.0),
                4 => wire::frame_from(AnyMessageOwned::Mining(MiningOwned::SubmitSharesSuccess(
                    ok,
                ))),
                _ => continue,
            };
            write.write_frame(reply).await.unwrap();
        }
    });
    let ctx = sv2_ctx().await;
    let orders = ctx.orders.clone();
    let order = orders.create(RIG.into(), pool, None, 0, 1.0, 0.0);
    let order = order.await.unwrap();
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    let (cid, _) = miner.open(RIG, 1).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    for _ in 0..4 {
        miner.submit(cid, 9).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut ack = loop {
        let f = read_one(&mut miner.read).await.unwrap();
        if wire::msg_type(&f) == mining::MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS {
            break f;
        }
    };
    assert_eq!(
        parse_submit_success(&mut ack),
        Some((9, 1)),
        "its own number"
    );
    assert_eq!(booked(&orders, &order.id).await, (1, 1000.0));
}

/// A rental on a pool that settles every share and accepts none, for a rig that
/// submits 400 of them: whether the rental ends. The network's target is met by
/// every other hash and a block always goes to the pool, so many of the shares
/// are proven; with `junk`, on a job the pool never sent, none is.
async fn ends_when_nothing_is_accepted(junk: bool) -> bool {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = ext_target(&listener.local_addr().unwrap().to_string(), "acct");
    tokio::spawn(async move {
        let (mut read, mut write) = accept_sv2_setup(&listener).await;
        let open = loop {
            if let Some(open) = parse_miner_open(&mut read_one(&mut read).await.unwrap()) {
                break open;
            }
        };
        let info = ChannelInfo {
            request_id: open.spec.request_id(),
            up_channel_id: 7,
            extranonce_prefix: vec![0xAA; 8],
            target: diff1_target(),
            extranonce_size: 8,
            group_channel_id: 0,
        };
        let ok = open_success_downstream(&open.spec, 7, 0, &info).unwrap();
        write.write_frame(ok).await.unwrap();
        let [mut job, _] = initial_job_frames(7, 1);
        let mut job = parse_new_extended_job(&mut job).unwrap();
        let (prefix, suffix) = legacy_cb_reserving(16);
        job.coinbase_tx_prefix = prefix.try_into().unwrap();
        job.coinbase_tx_suffix = suffix.try_into().unwrap();
        let job = AnyMessageOwned::Mining(MiningOwned::NewExtendedMiningJob(job));
        write.write_frame(wire::frame_from(job)).await.unwrap();
        let prev = SetNewPrevHashOwned {
            channel_id: 7,
            job_id: 1,
            prev_hash: U256Owned::from([0x11u8; 32]),
            ntime_start: 1,
            nbits: 0x207f_ffff,
        };
        let prev = AnyMessageOwned::Mining(MiningOwned::SetNewPrevHash(prev));
        write.write_frame(wire::frame_from(prev)).await.unwrap();
        while let Ok(mut f) = read_one(&mut read).await {
            let mt = wire::msg_type(&f);
            if let Ok(Mining::SubmitSharesExtended(s)) = Mining::try_from((mt, f.payload())) {
                let ok = SubmitSharesSuccess {
                    channel_id: 7,
                    last_sequence_number: s.sequence_number,
                    new_submits_accepted_count: 0,
                    new_shares_sum: 0,
                };
                let ok = AnyMessageOwned::Mining(MiningOwned::SubmitSharesSuccess(ok));
                write.write_frame(wire::frame_from(ok)).await.unwrap();
            }
        }
    });
    let ctx = sv2_ctx().await;
    let orders = ctx.orders.clone();
    let order = orders.create(RIG.into(), pool, None, 0, 1.0, 0.0);
    order.await.unwrap();
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    // A device of 1 H/s, so the miner target is as easy as they come.
    let spec = OpenSpec::Extended {
        request_id: 1,
        nominal_hash_rate: 1.0,
        max_target: vec![0xff; 32],
        min_extranonce_size: 8,
    };
    let open = open_channel_upstream(&spec, RIG, 1).unwrap();
    miner.write.write_frame(open).await.unwrap();
    let opened = mining::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS;
    let channel_id = miner
        .await_open_success(opened)
        .await
        .unwrap()
        .up_channel_id;
    tokio::time::sleep(Duration::from_millis(200)).await;
    for nonce in 0..400 {
        let share = SubmitSharesExtendedOwned {
            channel_id,
            sequence_number: nonce,
            job_id: if junk { 99 } else { 1 },
            nonce,
            ntime: 1,
            version: 0x2000_0000,
            extranonce: B032Owned::try_from(vec![0u8; 8]).unwrap(),
        };
        let share = AnyMessageOwned::Mining(MiningOwned::SubmitSharesExtended(share));
        miner
            .write
            .write_frame(wire::frame_from(share))
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    orders.flush().await;
    !orders
        .take_finished(crate::orders::now_ms())
        .await
        .is_empty()
}

#[tokio::test]
async fn shares_an_ack_leaves_out_count_as_rejected() {
    assert!(ends_when_nothing_is_accepted(false).await);
}

#[tokio::test]
async fn rejected_junk_does_not_end_a_rental() {
    // Anyone who knows the worker's name can send it.
    assert!(!ends_when_nothing_is_accepted(true).await);
}

#[tokio::test]
async fn an_sv2_connection_must_be_set_up_soon_but_may_wait_for_its_miners() {
    let ctx = sv2_ctx().await;
    register_rig(&ctx.sellers, RIG, spawn_mock_pool(0xAA).await).await;
    let addr = spawn_sv2_proxy(ctx).await;
    let mut silent = MockMiner::connect(addr).await.unwrap();
    let mut translator = MockMiner::connect(addr).await.unwrap();
    translator.setup().await.unwrap();
    let early = tokio::time::timeout(MINER_LOGIN_TIMEOUT / 2, read_one(&mut silent.read)).await;
    assert!(early.is_err(), "it still has time");
    await_closed(&mut silent).await;
    translator.open(RIG, 1).await.unwrap();
}

#[tokio::test]
async fn an_unregistered_sv2_miner_is_told_and_leaves_no_trace() {
    let ctx = sv2_ctx().await;
    let rigs = ctx.sv2_rigs.clone();
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    miner.send_open("bc1qNOBODY.rig1", 5).await.unwrap();
    let refused = miner.read_until_cid(mining::MESSAGE_TYPE_OPEN_MINING_CHANNEL_ERROR);
    let refused = tokio::time::timeout(Duration::from_secs(2), refused).await;
    assert_eq!(refused.expect("no answer").unwrap(), 5);
    assert_eq!(rigs.gate_count().await, 0);
}

#[tokio::test]
async fn a_new_block_without_clean_jobs_reaches_an_sv2_miner() {
    use crate::probe::tests::{sv1_pool, Sv1Pool};
    let ctx = sv2_ctx().await;
    register_rig(&ctx.sellers, RIG, sv1_pool(Sv1Pool::QuietBlock).await).await;
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    miner.open(RIG, 1).await.unwrap();
    let mut prev_hashes = Vec::new();
    while prev_hashes.len() < 2 {
        let f = tokio::time::timeout(Duration::from_secs(3), read_one(&mut miner.read));
        let mut f = f.await.expect("no second prev-hash").unwrap();
        prev_hashes.extend(parse_set_new_prev_hash(&mut f).map(|p| p.prev_hash));
    }
    assert_ne!(prev_hashes[0], prev_hashes[1]);
}

#[tokio::test]
async fn an_sv2_miner_is_not_taken_to_sv1_on_a_pool_with_a_key() {
    use crate::probe::tests::{sv1_pool, Sv1Pool};
    // Whoever answers here cannot show the key, only speak SV1.
    let ctx = sv2_ctx().await;
    let pool = UpstreamTarget {
        authority_pubkey: Some(NoiseKeys::generate().public_b58()),
        ..sv1_pool(Sv1Pool::Raises).await
    };
    let fallback = spawn_mock_pool(0xFB).await;
    ctx.orders
        .create(RIG.into(), pool, Some(fallback), 0, 1.0, 0.0)
        .await
        .unwrap();
    let addr = spawn_sv2_proxy(ctx).await;
    assert_eq!(first_channel_within(addr, 10).await, vec![0xFB; 8]);
}

#[test]
fn version_bits_the_sv1_pool_does_not_allow_are_not_sent_to_it() {
    let rolled = |version_rolling, version| {
        let up = Sv1UpState {
            version_rolling,
            ..Default::default()
        };
        up.rolled(version, 0x2000_0000).ok()
    };
    let all = translate::VERSION_ROLLING_MASK;
    let (granted, narrow) = (
        VersionRolling::Granted(all),
        VersionRolling::Granted(0x00c0_0000),
    );
    assert_eq!(rolled(granted, 0x2000_2000), Some(Some(all)));
    // SV2 lets a miner roll more bits than SV1's mask has.
    assert_eq!(rolled(granted, 0x2000_0020), None);
    assert_eq!(rolled(narrow, 0x2040_0000), Some(Some(0x00c0_0000)));
    assert_eq!(rolled(narrow, 0x2000_2000), None);
    assert_eq!(rolled(VersionRolling::Silent, 0x2000_0000), Some(None));
    assert_eq!(rolled(VersionRolling::Silent, 0x2000_2000), Some(Some(all)));
    assert_eq!(rolled(VersionRolling::Refused, 0x2000_0000), Some(None));
    assert_eq!(rolled(VersionRolling::Refused, 0x2000_2000), None);
}

#[tokio::test]
async fn a_standard_miner_is_not_taken_to_an_sv1_pool_that_forbids_version_rolling() {
    use crate::probe::tests::{sv1_pool, Rolling, Sv1Pool};
    for (rolling, served) in [
        (Rolling::Ignores, true),
        (Rolling::Grants("00c00000"), false),
        (Rolling::Refuses, false),
    ] {
        let ctx = sv2_ctx().await;
        register_rig(&ctx.sellers, RIG, sv1_pool(Sv1Pool::Rolls(rolling)).await).await;
        let addr = spawn_sv2_proxy(ctx).await;
        let mut miner = MockMiner::connect(addr).await.unwrap();
        miner.setup().await.unwrap();
        let open = tokio::time::timeout(Duration::from_secs(5), miner.open_standard(RIG, 1));
        assert_eq!(matches!(open.await, Ok(Ok(_))), served, "{rolling:?}");
    }
}

/// A job on the block `prev`, sent to `channel_id`, with a coinbase that takes
/// an 8-byte extranonce.
fn coinbase_job(channel_id: u32, job_id: u32) -> [Sv2Frame; 2] {
    let [mut job, prev] = initial_job_frames(channel_id, job_id);
    let mut job = parse_new_extended_job(&mut job).unwrap();
    let (prefix, suffix) = legacy_cb_reserving(8);
    job.coinbase_tx_prefix = prefix.try_into().unwrap();
    job.coinbase_tx_suffix = suffix.try_into().unwrap();
    let job = AnyMessageOwned::Mining(MiningOwned::NewExtendedMiningJob(job));
    [wire::frame_from(job), prev]
}

#[tokio::test]
async fn a_standard_channel_gets_its_own_job_out_of_its_groups() {
    use stratum_core::channels_sv2::merkle_root::merkle_root_from_path;
    // The pool sends jobs to the group only, as SRI's does.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = ext_target(&listener.local_addr().unwrap().to_string(), "acct");
    tokio::spawn(async move {
        loop {
            let (mut read, mut write) = accept_sv2_setup(&listener).await;
            let open = loop {
                match read_one(&mut read).await {
                    Ok(mut f) => match parse_miner_open(&mut f) {
                        Some(open) => break Some(open),
                        None => continue,
                    },
                    Err(_) => break None,
                }
            };
            let Some(open) = open else { continue };
            let ok = OpenStandardMiningChannelSuccessOwned {
                request_id: open.spec.request_id(),
                channel_id: 20,
                target: U256Owned::try_from(diff1_target()).unwrap(),
                extranonce_prefix: B032Owned::try_from(vec![0xBB; 8]).unwrap(),
                group_channel_id: 77,
            };
            let ok = AnyMessageOwned::Mining(MiningOwned::OpenStandardMiningChannelSuccess(ok));
            write.write_frame(wire::frame_from(ok)).await.unwrap();
            for f in coinbase_job(77, 5) {
                write.write_frame(f).await.unwrap();
            }
            let close = close_channel_upstream(77).unwrap();
            write.write_frame(close).await.unwrap();
            tokio::spawn(async move {
                // Held open: it is the close that ends it, not the pool.
                let _write = write;
                while read_one(&mut read).await.is_ok() {}
            });
        }
    });
    let ctx = sv2_ctx().await;
    register_rig(&ctx.sellers, RIG, pool).await;
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    let (cid, prefix) = miner.open_standard(RIG, 1).await.unwrap();
    let (mut job, mut prev) = (None, None);
    while job.is_none() || prev.is_none() {
        let f = tokio::time::timeout(Duration::from_secs(3), read_one(&mut miner.read));
        let mut f = f.await.expect("no job for the channel").unwrap();
        job = job.or(parse_new_mining_job(&mut f));
        prev = prev.or(parse_set_new_prev_hash(&mut f));
    }
    let (job, prev) = (job.unwrap(), prev.unwrap());
    assert_eq!((job.channel_id, job.job_id), (cid, 5));
    assert_eq!((prev.channel_id, prev.job_id), (cid, 5));
    let (c1, c2) = legacy_cb_reserving(8);
    let root = merkle_root_from_path(&c1, &c2, &prefix, &Vec::<Vec<u8>>::new()).unwrap();
    assert_eq!(job.merkle_root, U256Owned::from(root));
    // The pool closes the group, and with it the channel.
    let closed = miner.read_until_cid(mining::MESSAGE_TYPE_CLOSE_CHANNEL);
    let closed = tokio::time::timeout(Duration::from_secs(3), closed).await;
    assert_eq!(closed.expect("not told").unwrap(), cid);
    await_closed(&mut miner).await;
}

/// An SV2 pool that serves one connection only and closes the channel of each
/// miner but the first `keeps` right after the open.
async fn pool_that_closes_channels(keeps: u32) -> UpstreamTarget {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = ext_target(&listener.local_addr().unwrap().to_string(), "acct");
    tokio::spawn(async move {
        let (mut read, mut write) = accept_sv2_setup(&listener).await;
        drop(listener);
        for cid in 1.. {
            answer_open(&mut read, &mut write, cid).await;
            if cid > keeps {
                let close = close_channel_upstream(cid).unwrap();
                write.write_frame(close).await.unwrap();
            }
        }
    });
    pool
}

#[tokio::test]
async fn miners_whose_last_channel_the_pool_closes_are_dropped() {
    let ctx = sv2_ctx().await;
    register_rig(&ctx.sellers, RIG, pool_that_closes_channels(0).await).await;
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    miner.open(RIG, 1).await.unwrap();
    // Though the pool cannot be reached any more.
    await_closed(&mut miner).await;
}

#[tokio::test]
async fn a_miner_whose_channel_the_pool_closes_is_dropped_alone() {
    let ctx = sv2_ctx().await;
    register_rig(&ctx.sellers, RIG, pool_that_closes_channels(1).await).await;
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miners = Vec::new();
    for _ in 0..2 {
        let mut miner = MockMiner::connect(addr).await.unwrap();
        miner.setup().await.unwrap();
        miner.open(RIG, 1).await.unwrap();
        miners.push(miner);
    }
    await_closed(&mut miners[1]).await;
    let first = async { while read_one(&mut miners[0].read).await.is_ok() {} };
    let first = tokio::time::timeout(Duration::from_millis(500), first).await;
    assert!(first.is_err(), "the other one stays");
}

#[tokio::test]
async fn a_primary_that_closes_every_channel_loses_the_rental_to_the_fallback() {
    let (tx, _rx) = mpsc::unbounded_channel();
    let good = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback = ext_target(&good.local_addr().unwrap().to_string(), "acctF");
    tokio::spawn(crate::proto::relay::sv2_translate_tests::mock_sv2_pool(
        good,
        NoiseKeys::generate(),
        vec![0xFB; 4],
        99,
        tx,
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary = ext_target(&listener.local_addr().unwrap().to_string(), "acctP");
    tokio::spawn(async move {
        loop {
            let (mut read, mut write) = accept_sv2_setup(&listener).await;
            tokio::spawn(async move {
                let open = answer_open(&mut read, &mut write, 7);
                if tokio::time::timeout(Duration::from_secs(5), open)
                    .await
                    .is_ok()
                {
                    let close = close_channel_upstream(7).unwrap();
                    let _ = write.write_frame(close).await;
                    while read_one(&mut read).await.is_ok() {}
                }
            });
        }
    });
    let ctx = sv2_ctx().await;
    ctx.orders
        .create(RIG.into(), primary, Some(fallback), 0, 1.0, 0.0)
        .await
        .unwrap();
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    miner.open(RIG, 1).await.unwrap();
    await_closed(&mut miner).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    let (_, prefix) = miner.open(RIG, 1).await.unwrap();
    assert_eq!(prefix, vec![0xFB; 4]);
}

#[tokio::test]
async fn an_sv2_miner_that_closes_its_channel_on_an_sv1_pool_is_dropped() {
    use crate::probe::tests::{sv1_pool, Sv1Pool};
    let ctx = sv2_ctx().await;
    register_rig(&ctx.sellers, RIG, sv1_pool(Sv1Pool::Silent).await).await;
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    let (cid, _) = miner.open(RIG, 1).await.unwrap();
    let close = close_channel_upstream(cid).unwrap();
    miner.write.write_frame(close).await.unwrap();
    await_closed(&mut miner).await;
}

type Sv1Lines = tokio::io::Lines<BufReader<tokio::net::tcp::OwnedReadHalf>>;

/// An SV1 miner logged in on an SV2 pool that sends `frames` for channel 7 after
/// the open and reports the version of each share it gets.
async fn sv1_miner_on(
    frames: Vec<Sv2Frame>,
) -> (
    Sv1Lines,
    tokio::net::tcp::OwnedWriteHalf,
    mpsc::UnboundedReceiver<u32>,
) {
    let (versions, shares) = mpsc::unbounded_channel();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = ext_target(&listener.local_addr().unwrap().to_string(), "acct");
    tokio::spawn(async move {
        loop {
            let (mut read, mut write) = accept_sv2_setup(&listener).await;
            answer_open(&mut read, &mut write, 7).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            for f in frames.clone() {
                write.write_frame(f).await.unwrap();
            }
            let versions = versions.clone();
            tokio::spawn(async move {
                // Held open, or the pool would hang up.
                let _write = write;
                while let Ok(mut f) = read_one(&mut read).await {
                    let mt = wire::msg_type(&f);
                    if let Ok(Mining::SubmitSharesExtended(m)) = Mining::try_from((mt, f.payload()))
                    {
                        let _ = versions.send(m.version);
                    }
                }
            });
        }
    });
    let bootstrap = crate::probe::tests::sv1_pool(crate::probe::tests::Sv1Pool::Silent).await;
    let ctx = ProxyContext {
        default_target: Some(bootstrap),
        ..sv2_ctx().await
    };
    register_rig(&ctx.sellers, RIG, pool).await;
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = proxy.local_addr().unwrap();
    tokio::spawn(async move {
        let (sock, peer) = proxy.accept().await.unwrap();
        let _ = crate::proto::relay::handle_seller_miner(sock, peer.to_string(), ctx).await;
    });
    // An address of its own, for the reconnect hints.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.54:0".parse().unwrap()).unwrap();
    let (r, mut w) = socket.connect(addr).await.unwrap().into_split();
    let mut lines = BufReader::new(r).lines();
    for (id, method, params) in [
        (1, "mining.subscribe", json!([])),
        (2, "mining.extranonce.subscribe", json!([])),
        (3, "mining.authorize", json!([RIG, "x"])),
    ] {
        let req = json!({"id": id, "method": method, "params": params});
        w.write_all(format!("{req}\n").as_bytes()).await.unwrap();
        sv1_read_until(&mut lines, |v| v["id"] == json!(id)).await;
    }
    (lines, w, shares)
}

/// The first two jobs an SV1 miner gets from an SV2 pool that sends `frames`,
/// or `None` when the proxy drops it.
async fn sv1_jobs_from(frames: Vec<Sv2Frame>) -> Option<[Value; 2]> {
    let (mut lines, _w, _shares) = sv1_miner_on(frames).await;
    let mut jobs = Vec::new();
    let read = async {
        while let Ok(Some(line)) = lines.next_line().await {
            let v: Value = serde_json::from_str(&line).unwrap();
            if v["method"] == json!("mining.notify") {
                jobs.push(v["params"].clone());
            }
            if jobs.len() == 2 {
                break;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .expect("neither jobs nor the end");
    jobs.try_into().ok()
}

#[tokio::test]
async fn an_sv1_miner_gets_the_job_the_sv2_pool_activates() {
    // Two jobs for the next block; the pool then activates the first.
    let [first, prev] = coinbase_job(7, 1);
    let [second, _] = coinbase_job(7, 2);
    let [third, prev3] = coinbase_job(7, 3);
    let again = vec![first.clone(), prev.clone(), prev.clone()];
    let [a, b] = sv1_jobs_from(vec![first, second, prev, third, prev3])
        .await
        .expect("dropped");
    assert_eq!((a[0].clone(), b[0].clone()), (json!("1"), json!("3")));
    let [a, b] = sv1_jobs_from(again).await.expect("dropped");
    assert_eq!((a[0].clone(), b[0].clone()), (json!("1"), json!("1")));
}

#[tokio::test]
async fn an_sv1_miner_is_reconnected_when_its_sv2_channel_ends_or_changes() {
    for end in [
        close_channel_upstream(7).unwrap(),
        set_extranonce_prefix(7, vec![0xCC; 8]).unwrap(),
    ] {
        let [job, prev] = coinbase_job(7, 1);
        assert!(sv1_jobs_from(vec![job, prev, end]).await.is_none());
    }
}

#[tokio::test]
async fn an_sv2_miner_is_reconnected_when_its_sv1_pool_changes_the_extranonce() {
    use crate::probe::tests::{sv1_pool, Sv1Pool};
    let line = r#"{"id":null,"method":"mining.set_extranonce","params":["cafebabe",4]}"#;
    let ctx = sv2_ctx().await;
    register_rig(&ctx.sellers, RIG, sv1_pool(Sv1Pool::Says(line)).await).await;
    let addr = spawn_sv2_proxy(ctx).await;
    let mut miner = MockMiner::connect(addr).await.unwrap();
    miner.setup().await.unwrap();
    miner.open(RIG, 1).await.unwrap();
    await_closed(&mut miner).await;
}

#[tokio::test]
async fn an_sv1_miners_share_keeps_the_version_of_a_job_that_forbids_rolling() {
    let [mut job, prev] = coinbase_job(7, 1);
    let mut job = parse_new_extended_job(&mut job).unwrap();
    job.version = 0x2000_4000;
    job.version_rolling_allowed = false;
    let job = wire::frame_from(AnyMessageOwned::Mining(MiningOwned::NewExtendedMiningJob(
        job,
    )));
    let (mut lines, mut w, mut shares) = sv1_miner_on(vec![job, prev]).await;
    sv1_read_until(&mut lines, |v| v["method"] == json!("mining.notify")).await;
    let share = json!({"id": 9, "method": "mining.submit", "params": [RIG, "1", "00000000", "65000000", "00000000", "00000000"]});
    w.write_all(format!("{share}\n").as_bytes()).await.unwrap();
    let version = tokio::time::timeout(Duration::from_secs(3), shares.recv()).await;
    assert_eq!(version.expect("no share"), Some(0x2000_4000));
}

#[tokio::test]
async fn a_rig_without_miners_is_not_reconnected_and_the_next_miner_gets_a_fresh_one() {
    // The pool closes every connection that has no channel.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = ext_target(&listener.local_addr().unwrap().to_string(), "acct");
    let connects = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = connects.clone();
    tokio::spawn(async move {
        loop {
            let (mut read, mut write) = accept_sv2_setup(&listener).await;
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let open = answer_open(&mut read, &mut write, 7);
                if tokio::time::timeout(Duration::from_millis(100), open)
                    .await
                    .is_err()
                {
                    return;
                }
                while let Ok(f) = read_one(&mut read).await {
                    if wire::msg_type(&f) == mining::MESSAGE_TYPE_CLOSE_CHANNEL {
                        return;
                    }
                }
            });
        }
    });
    let ctx = sv2_ctx().await;
    register_rig(&ctx.sellers, RIG, pool).await;
    let addr = spawn_sv2_proxy(ctx).await;
    for round in 1..=2 {
        let mut miner = MockMiner::connect(addr).await.unwrap();
        miner.setup().await.unwrap();
        miner.open(RIG, 1).await.unwrap();
        drop(miner);
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        let connects = connects.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(connects, round, "one connection per miner");
    }
}
