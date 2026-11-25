//! relay::mailbox — 中继侧信箱存储
//!
//! 只做三件事：按键存字节、按键取字节、按键删字节。键是
//! `b"m1" ‖ bucket_le(8) ‖ tag(16) ‖ nonce(16)`，值是客户端给的原始密文；
//! 中继不封装、不解析、不记录来源地址、不写访问日志。
//!
//! - bucket 取**中继自身时钟**的小时桶，客户端无法把条目钉在某个桶里；
//! - 条目存活 23–24 小时：整桶清理 `bucket + 24 <= current` 的桶，不逐条记时间；
//! - 标签不存在与已过期返回同一个响应（都是空结果），不可区分。

use crate::network::mailbox::{
    encode_count_response, encode_error_response, encode_fetch_response, hour_bucket,
    live_buckets, parse_ack, parse_fetch, parse_put, parse_storage_key, storage_key, tag_prefix,
    Entry, KEY_PREFIX, MAX_ENTRIES_PER_FETCH, MAX_ENTRIES_PER_TAG, MAX_TAG_QUERIES_PER_SECOND,
    TAG_LEN, TTL_BUCKETS,
};
use crate::network::relay::crypto::{RelayDb, RelaySigningIdentity};
use crate::network::relay::protocol::{bind_authenticated_peer, CMD_MAILBOX_ACK, CMD_MAILBOX_FETCH, CMD_MAILBOX_PUT};
use crate::network::relay::{relay_auth_handshake, HandshakeRole, RelayChannel};
use crate::network::transport;
use std::time::Duration;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// 连接意图字节：非信箱连接不发它，信箱连接握手前先发这一个字节。
///
/// 内层认证握手本身不变（`AUTH_MAGIC = b"NYARLAH1"`，首字节 0x4E），
/// 所以既有房间 / 管理客户端一个字节都不用改；非信箱连接读到的字节被原样回放。
pub(crate) const CHANNEL_SELECTOR_MAILBOX: u8 = 0x4D;

/// 把先读掉的首字节回放给后续读取方，之后透传。
pub(crate) struct PrefixedStream {
    prefix: Vec<u8>,
    offset: usize,
    inner: Box<dyn crate::network::node::AsyncStream>,
}

impl tokio::io::AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = self.prefix.get(self.offset..).unwrap_or(&[]);
            let take = remaining.len().min(buf.remaining());
            let (head, _tail) = remaining.split_at(take);
            buf.put_slice(head);
            self.offset = self.offset.saturating_add(take);
            return std::task::Poll::Ready(Ok(()));
        }
        let inner = &mut self.inner;
        std::pin::Pin::new(inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let inner = &mut self.inner;
        std::pin::Pin::new(inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let inner = &mut self.inner;
        std::pin::Pin::new(inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let inner = &mut self.inner;
        std::pin::Pin::new(inner).poll_shutdown(cx)
    }
}

/// 读一个字节判断连接意图。
///
/// 返回 `(是否信箱连接, 可继续用的流)`。非信箱连接把读掉的字节包回去，
/// 后续握手看到的字节序列与以前完全一样。
///
/// # Errors
///
/// 读超时或对端在握手前就断开时返回错误。
pub(crate) async fn read_channel_selector(
    mut stream: Box<dyn crate::network::node::AsyncStream>,
) -> Result<(bool, Box<dyn crate::network::node::AsyncStream>), String> {
    use tokio::io::AsyncReadExt as _;
    let mut head = [0u8; 1];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut head))
        .await
        .map_err(|_| "channel selector timeout".to_owned())?
        .map_err(|e| format!("channel selector read: {e}"))?;
    if head[0] == CHANNEL_SELECTOR_MAILBOX {
        return Ok((true, stream));
    }
    Ok((
        false,
        Box::new(PrefixedStream {
            prefix: head.to_vec(),
            offset: 0,
            inner: stream,
        }),
    ))
}

/// 中继侧把一段密文写到某个标签下。
///
/// # Errors
///
/// 底层存储失败时返回错误。
pub(crate) fn store(
    db: &RelayDb,
    bucket: u64,
    tag: &[u8; TAG_LEN],
    nonce: &[u8; 16],
    ciphertext: &[u8],
) -> Result<(), String> {
    db.insert(&storage_key(bucket, tag, nonce), ciphertext)
}

/// 按标签取回全部仍在存活窗口里的条目（不删除）。
///
/// 单标签与整体都有条数上限：单个标签到达 [`MAX_ENTRIES_PER_TAG`] 后只跳过该标签剩下的条目，
/// 继续下一个标签；整体到达 [`MAX_ENTRIES_PER_FETCH`] 才结束本轮（调用方 ACK 前重拉即可）。
///
/// # Errors
///
/// 底层存储失败时返回错误。
pub(crate) fn fetch(
    db: &RelayDb,
    current_bucket: u64,
    tags: &[[u8; TAG_LEN]],
) -> Result<Vec<Entry>, String> {
    let mut entries = Vec::new();
    for tag in tags {
        let mut per_tag = 0usize;
        'buckets: for bucket in live_buckets(current_bucket) {
            for (key, value) in db.scan_prefix(&tag_prefix(bucket, tag))? {
                let Some((_bucket, _key_tag, nonce)) = parse_storage_key(&key) else {
                    continue;
                };
                if per_tag >= MAX_ENTRIES_PER_TAG {
                    // 该标签已满：剩下的条目本轮不返回，但不能因此丢掉后面的标签
                    break 'buckets;
                }
                if entries.len() >= MAX_ENTRIES_PER_FETCH {
                    return Ok(entries);
                }
                entries.push(Entry {
                    tag: *tag,
                    nonce,
                    ciphertext: value,
                });
                per_tag = per_tag.saturating_add(1);
            }
        }
    }
    Ok(entries)
}

/// 按 `(tag, nonce)` 删除条目，返回实际删掉的条数。
///
/// 找不到的条目不报错：ACK 可能因为重放或过期到达两次，第二次是空操作。
///
/// # Errors
///
/// 底层存储失败时返回错误。
pub(crate) fn ack(
    db: &RelayDb,
    current_bucket: u64,
    items: &[([u8; TAG_LEN], [u8; 16])],
) -> Result<u16, String> {
    let mut removed = 0u16;
    for (tag, nonce) in items {
        for bucket in live_buckets(current_bucket) {
            let key = storage_key(bucket, tag, nonce);
            if db.get(&key)?.is_some() {
                db.remove(&key)?;
                removed = removed.saturating_add(1);
                break;
            }
        }
    }
    Ok(removed)
}

/// 整桶清理过期条目，返回删掉的条数。
///
/// 只扫 `b"m1"` 前缀，按桶号聚合后整批删除；每个键的存活时间由它所在的桶决定，
/// 所以不需要逐条记时间戳。
///
/// # Errors
///
/// 底层存储失败时返回错误。
pub(crate) fn purge_expired(db: &RelayDb, current_bucket: u64) -> Result<usize, String> {
    let expired_before = current_bucket.saturating_add(1).saturating_sub(TTL_BUCKETS);
    let keys = db.scan_prefix(KEY_PREFIX)?;
    let mut removed = 0usize;
    for (key, _value) in keys {
        let Some((bucket, _tag, _nonce)) = parse_storage_key(&key) else {
            continue;
        };
        if bucket < expired_before {
            db.remove(&key)?;
            removed = removed.saturating_add(1);
        }
    }
    Ok(removed)
}

/// 每连接每秒的标签查询预算。
///
/// 连接是长连接（一条连接上可连发多条命令），所以按秒窗口计。
struct TagBudget {
    window_second: u64,
    remaining: u32,
}

impl TagBudget {
    fn new(now_ms: u64) -> Self {
        Self {
            window_second: now_ms / 1000,
            remaining: MAX_TAG_QUERIES_PER_SECOND,
        }
    }

    /// 计一次标签查询；超预算返回 false。
    fn charge(&mut self, now_ms: u64, tags: usize) -> bool {
        let second = now_ms / 1000;
        if second != self.window_second {
            self.window_second = second;
            self.remaining = MAX_TAG_QUERIES_PER_SECOND;
        }
        let Ok(tags) = u32::try_from(tags) else {
            return false;
        };
        if tags > self.remaining {
            self.remaining = 0;
            return false;
        }
        self.remaining -= tags;
        true
    }
}

/// 中继侧信箱命令循环：`first_frame` 是调用方已经读出的第一帧。
///
/// 未认证的连接在握手阶段就失败，根本走不到这里。
///
/// # Errors
///
/// 握手失败、帧读取失败或客户端握手身份与命令里的 peer_id 不一致时返回错误。
pub(crate) async fn serve_mailbox_commands(
    mut stream: Box<dyn crate::network::node::AsyncStream>,
    tk: transport::Channel,
    first_frame: Vec<u8>,
    authenticated_peer: &[u8; 32],
    db: &RelayDb,
) -> Result<(), String> {
    let mut budget = TagBudget::new(crate::room_protocol::unix_time_ms()?);
    let mut frame = first_frame;
    loop {
        if frame.is_empty() {
            return Ok(());
        }
        let cmd = *frame.first().ok_or("mailbox frame is empty")?;
        let payload = frame.get(1..).unwrap_or(&[]);
        if !matches!(cmd, CMD_MAILBOX_PUT | CMD_MAILBOX_FETCH | CMD_MAILBOX_ACK) {
            transport::send(&mut stream, &tk, &encode_error_response("未知的信箱命令"))
                .await
                .map_err(|e| e.to_string())?;
            return Ok(());
        }
        bind_authenticated_peer(cmd, payload, authenticated_peer)?;
        let now_ms = crate::room_protocol::unix_time_ms()?;
        let current_bucket = hour_bucket(now_ms);

        let response = match cmd {
            CMD_MAILBOX_PUT => match parse_put(payload) {
                Ok(request) => {
                    if !budget.charge(now_ms, request.tags.len()) {
                        transport::send(
                            &mut stream,
                            &tk,
                            &encode_error_response("标签查询超出每秒上限"),
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                        return Ok(());
                    }
                    // 投递顺带做一次整桶清理，避免过期条目一直占着空间
                    purge_expired(db, current_bucket)?;
                    let mut stored = 0u16;
                    for tag in &request.tags {
                        store(db, current_bucket, tag, &request.nonce, request.ciphertext)?;
                        stored = stored.saturating_add(1);
                    }
                    encode_count_response(stored)
                }
                Err(_e) => encode_error_response("投递格式非法"),
            },
            CMD_MAILBOX_FETCH => match parse_fetch(payload) {
                Ok(request) => {
                    if !budget.charge(now_ms, request.tags.len()) {
                        transport::send(
                            &mut stream,
                            &tk,
                            &encode_error_response("标签查询超出每秒上限"),
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                        return Ok(());
                    }
                    match fetch(db, current_bucket, &request.tags) {
                        Ok(entries) => encode_fetch_response(&entries),
                        // 存储不可用时也不能泄露“标签是否存在”
                        Err(_e) => encode_fetch_response(&[]),
                    }
                }
                Err(_e) => encode_error_response("拉取格式非法"),
            },
            CMD_MAILBOX_ACK => match parse_ack(payload) {
                Ok(request) => {
                    if !budget.charge(now_ms, request.items.len()) {
                        transport::send(
                            &mut stream,
                            &tk,
                            &encode_error_response("标签查询超出每秒上限"),
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                        return Ok(());
                    }
                    match ack(db, current_bucket, &request.items) {
                        Ok(removed) => encode_count_response(removed),
                        Err(_e) => encode_count_response(0),
                    }
                }
                Err(_e) => encode_error_response("ACK 格式非法"),
            },
            _ => encode_error_response("未知的信箱命令"),
        };
        transport::send(&mut stream, &tk, &response)
            .await
            .map_err(|e| e.to_string())?;

        frame = match tokio::time::timeout(COMMAND_TIMEOUT, transport::recv(&mut stream, &tk)).await
        {
            Ok(Ok(next)) => next,
            Ok(Err(_e)) => return Ok(()),
            Err(_timeout) => return Ok(()),
        };
    }
}

/// 完整的中继侧信箱连接：先做内层认证握手，再进命令循环。
///
/// # Errors
///
/// 握手失败或帧读取失败时返回错误；调用方不带来源地址写日志。
pub(crate) async fn serve_mailbox_connection(
    mut stream: Box<dyn crate::network::node::AsyncStream>,
    db: &RelayDb,
    signing: &RelaySigningIdentity,
) -> Result<(), String> {
    let handshake = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        relay_auth_handshake(
            &mut stream,
            HandshakeRole::Server {
                identity: signing,
                channel: RelayChannel::Mailbox,
            },
        ),
    )
    .await
    .map_err(|_| "mailbox handshake timeout".to_owned())??;
    let tk = transport::Channel::server(&handshake.transport_key);
    let first_frame = tokio::time::timeout(COMMAND_TIMEOUT, transport::recv(&mut stream, &tk))
        .await
        .map_err(|_| "mailbox first frame timeout".to_owned())?
        .map_err(|e| e.to_string())?;
    serve_mailbox_commands(
        stream,
        tk,
        first_frame,
        &handshake.peer_signing_key,
        db,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::mailbox::bucket_prefix;
    use crate::network::mailbox::{
        deposit_day, derive_pmk, derive_tag, envelope_seal, MailboxKind, NONCE_LEN,
    };
    use crate::network::relay::protocol::STATUS_OK;
    use crate::network::relay::{client_handshake, crypto::{relay_decrypt_recv, relay_encrypt_send}};

    struct TempDb {
        dir: std::path::PathBuf,
        db: RelayDb,
    }

    impl TempDb {
        fn new(name: &str) -> Self {
            let mut dir = std::env::temp_dir();
            let unique = format!(
                "nyarl-mbox-test-{name}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            );
            dir.push(unique);
            let db = RelayDb::open(dir.to_str().unwrap()).unwrap();
            Self { dir, db }
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn tag(fill: u8) -> [u8; TAG_LEN] {
        [fill; TAG_LEN]
    }

    fn nonce(fill: u8) -> [u8; NONCE_LEN] {
        [fill; NONCE_LEN]
    }

    fn mailbox_keys(db: &RelayDb) -> Vec<Vec<u8>> {
        db.scan_prefix(KEY_PREFIX)
            .unwrap()
            .into_iter()
            .map(|(key, _value)| key)
            .collect()
    }

    #[test]
    fn fetch_keeps_entries_and_ack_removes_them() {
        let temp = TempDb::new("fetch-ack");
        let db = &temp.db;
        let current = 500u64;
        store(db, current, &tag(1), &nonce(9), b"cipher-a").unwrap();
        assert_eq!(mailbox_keys(db).len(), 1);

        let entries = fetch(db, current, &[tag(1)]).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].nonce, nonce(9));
        assert_eq!(entries[0].tag, tag(1), "拉取结果必须带回命中的标签，否则客户端无法精确 ACK");
        assert_eq!(entries[0].ciphertext, b"cipher-a");
        // 拉取不删
        assert_eq!(mailbox_keys(db).len(), 1);
        assert_eq!(fetch(db, current, &[tag(1)]).unwrap().len(), 1);

        assert_eq!(ack(db, current, &[(tag(1), nonce(9))]).unwrap(), 1);
        assert!(mailbox_keys(db).is_empty());
        assert!(fetch(db, current, &[tag(1)]).unwrap().is_empty());
        // 重复 ACK 是空操作，不报错
        assert_eq!(ack(db, current, &[(tag(1), nonce(9))]).unwrap(), 0);
    }

    #[test]
    fn missing_and_expired_tags_are_indistinguishable() {
        let temp = TempDb::new("indistinguishable");
        let db = &temp.db;
        let current = 900u64;
        // 已过期：存放在 current - 24 桶里
        let expired_bucket = current - TTL_BUCKETS;
        store(db, expired_bucket, &tag(0xAA), &nonce(1), b"old").unwrap();

        let never_existed = fetch(db, current, &[tag(0xBB)]).unwrap();
        let expired = fetch(db, current, &[tag(0xAA)]).unwrap();
        assert!(never_existed.is_empty());
        assert!(expired.is_empty());
        // 响应字节完全相同
        assert_eq!(
            encode_fetch_response(&never_existed),
            encode_fetch_response(&expired)
        );
        // 过期条目仍在库里，直到整桶清理
        assert_eq!(mailbox_keys(db).len(), 1);
    }

    #[test]
    fn ttl_purge_removes_whole_expired_buckets_only() {
        let temp = TempDb::new("ttl");
        let db = &temp.db;
        let current = 700u64;
        let expired = current.saturating_sub(TTL_BUCKETS);
        let oldest_live = current.saturating_sub(TTL_BUCKETS - 1);
        store(db, expired, &tag(1), &nonce(1), b"expired").unwrap();
        store(db, expired, &tag(2), &nonce(1), b"expired-too").unwrap();
        store(db, oldest_live, &tag(1), &nonce(2), b"live").unwrap();
        store(db, current, &tag(3), &nonce(3), b"fresh").unwrap();
        assert_eq!(mailbox_keys(db).len(), 4);

        assert_eq!(purge_expired(db, current).unwrap(), 2);
        let remaining = mailbox_keys(db);
        assert_eq!(remaining.len(), 2);
        let buckets: Vec<u64> = remaining
            .iter()
            .filter_map(|key| parse_storage_key(key).map(|(bucket, _, _)| bucket))
            .collect();
        assert!(buckets.contains(&oldest_live));
        assert!(buckets.contains(&current));
        assert!(!buckets.contains(&expired));

        // 再清一次没有可删的
        assert_eq!(purge_expired(db, current).unwrap(), 0);
        // 存活窗口的最老桶在下一小时后才过期
        assert_eq!(purge_expired(db, current + 1).unwrap(), 1);
    }

    #[test]
    fn fetch_respects_per_tag_and_total_limits() {
        let temp = TempDb::new("limits");
        let db = &temp.db;
        let current = 40u64;
        for index in 0..(MAX_ENTRIES_PER_TAG + 4) {
            let mut value = [0u8; NONCE_LEN];
            value[0] = u8::try_from(index).unwrap();
            store(db, current, &tag(1), &value, b"x").unwrap();
        }
        let entries = fetch(db, current, &[tag(1)]).unwrap();
        assert_eq!(entries.len(), MAX_ENTRIES_PER_TAG);
    }

    #[test]
    fn fetch_skips_excess_of_one_tag_but_keeps_following_tags() {
        let temp = TempDb::new("multi-tag-limits");
        let db = &temp.db;
        let current = 60u64;
        for index in 0..(MAX_ENTRIES_PER_TAG + 4) {
            let mut value = [0u8; NONCE_LEN];
            value[0] = u8::try_from(index).unwrap();
            store(db, current, &tag(1), &value, b"x").unwrap();
        }
        store(db, current, &tag(2), &nonce(9), b"y").unwrap();
        let entries = fetch(db, current, &[tag(1), tag(2)]).unwrap();
        assert_eq!(
            entries.iter().filter(|entry| entry.tag == tag(1)).count(),
            MAX_ENTRIES_PER_TAG,
            "单标签到达上限后只取这么多个"
        );
        assert_eq!(
            entries.iter().filter(|entry| entry.tag == tag(2)).count(),
            1,
            "第一个标签满了不能吃掉后面标签的条目"
        );
    }

    #[test]
    fn fetch_stops_at_total_entry_cap_across_tags() {
        let temp = TempDb::new("total-cap");
        let db = &temp.db;
        let current = 70u64;
        let tags: Vec<[u8; TAG_LEN]> = (1..=8u8).map(tag).collect();
        for (index, tag_value) in tags.iter().enumerate() {
            for inner in 0..MAX_ENTRIES_PER_TAG {
                let mut value = [0u8; NONCE_LEN];
                value[0] = u8::try_from(inner).unwrap_or(0);
                value[1] = u8::try_from(index).unwrap_or(0);
                store(db, current, tag_value, &value, b"z").unwrap();
            }
        }
        assert_eq!(
            fetch(db, current, &tags).unwrap().len(),
            MAX_ENTRIES_PER_FETCH,
            "整轮条目数不得超过总上限"
        );
    }

    #[test]
    fn bucket_is_the_relays_own_clock_not_the_clients() {
        // 同一个 (tag, nonce) 在不同桶里是不同键，所以客户端无法把条目固定在某个桶。
        let temp = TempDb::new("bucket");
        let db = &temp.db;
        store(db, 10, &tag(1), &nonce(1), b"a").unwrap();
        store(db, 11, &tag(1), &nonce(1), b"b").unwrap();
        assert_eq!(mailbox_keys(db).len(), 2);
        // 拉取只看存活窗口；ACK 删除存活窗口内的那一份
        assert_eq!(fetch(db, 11, &[tag(1)]).unwrap().len(), 2);
        assert_eq!(ack(db, 11, &[(tag(1), nonce(1))]).unwrap(), 1);
        assert_eq!(mailbox_keys(db).len(), 1);
    }

    #[test]
    fn tag_rate_budget_is_per_second() {
        let mut budget = TagBudget::new(1_000);
        assert!(budget.charge(1_000, 8));
        assert!(budget.charge(1_000, 8));
        assert!(budget.charge(1_000, 8));
        assert!(budget.charge(1_000, 8));
        assert!(!budget.charge(1_000, 8), "第 33 个标签查询必须被拒");
        // 下一秒窗口重置
        assert!(budget.charge(2_000, 8));
        assert!(!budget.charge(2_000, 64));
    }

    #[test]
    fn group_tags_fan_out_one_entry_per_member() {
        let temp = TempDb::new("fanout");
        let db = &temp.db;
        let current = hour_bucket(1_700_000_000_000);
        let sender = [0x11u8; 32];
        let room = [0x22u8; 32];
        let day = deposit_day(1_700_000_000_000);
        let ciphertext = b"mls-ciphertext";

        // 同一个 PMK 复用：中继看到的是互不相同的标签
        let recipients: Vec<[u8; 32]> = (0..5u8)
            .map(|index| {
                let mut peer = [0u8; 32];
                peer[0] = index;
                peer
            })
            .collect();
        for peer in &recipients {
            let tag = derive_tag(&[0x33u8; 32], day, MailboxKind::Room, &sender, peer, Some(&room))
                .unwrap();
            store(db, current, &tag, &nonce(7), ciphertext).unwrap();
        }
        assert_eq!(mailbox_keys(db).len(), 5);

        // 每个成员的标签各自独立：拿成员 0 的标签只能取到自己的那一份
        let tag0 = derive_tag(&[0x33u8; 32], day, MailboxKind::Room, &sender, &recipients[0], Some(&room))
            .unwrap();
        let tag1 = derive_tag(&[0x33u8; 32], day, MailboxKind::Room, &sender, &recipients[1], Some(&room))
            .unwrap();
        assert_ne!(tag0, tag1);
        let entries = fetch(db, current, &[tag0]).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ciphertext, ciphertext);
        // 同一段密文在多个标签下各存一份
        assert_eq!(ack(db, current, &[(tag0, nonce(7))]).unwrap(), 1);
        assert_eq!(mailbox_keys(db).len(), 4);
    }

    #[test]
    fn sender_and_recipient_walk_the_same_one_to_one_mailbox() {
        // 同一对握手的 root_key 两侧派生出同一把 PMK，但标签里的 sender/recipient
        // 顺序相反；两者必须得出同一个标签，否则离线消息永远拉不到。
        let alice = [0x0Au8; 32];
        let bob = [0x0Bu8; 32];
        let root = [0xC7u8; 32];
        let alice_pmk = derive_pmk(&root, &alice, &bob).unwrap();
        let bob_pmk = derive_pmk(&root, &bob, &alice).unwrap();
        assert_eq!(alice_pmk, bob_pmk);

        let now = 1_700_000_000_000u64;
        let day = deposit_day(now);
        let bucket = hour_bucket(now);
        let plaintext = b"offline hello";
        let envelope = envelope_seal(&alice_pmk, plaintext).unwrap();

        let temp = TempDb::new("one-to-one");
        let db = &temp.db;

        // 发送方（alice）写：sender = alice, recipient = bob
        let alice_tag = derive_tag(&alice_pmk, day, MailboxKind::Direct, &alice, &bob, None).unwrap();
        store(db, bucket, &alice_tag, &nonce(0x31), &envelope).unwrap();

        // 接收方（bob）算：sender = 对端 alice, recipient = 自己 bob
        let bob_tag = derive_tag(&bob_pmk, day, MailboxKind::Direct, &alice, &bob, None).unwrap();
        assert_eq!(alice_tag, bob_tag, "收发两侧必须算同一个标签");

        let entries = fetch(db, bucket, &[bob_tag]).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].tag, bob_tag);
        assert_eq!(
            crate::network::mailbox::envelope_open(&bob_pmk, &entries[0].ciphertext).unwrap(),
            plaintext
        );
        // 拉取不删；ACK 后消失
        assert_eq!(mailbox_keys(db).len(), 1);
        assert_eq!(ack(db, bucket, &[(entries[0].tag, entries[0].nonce)]).unwrap(), 1);
        assert!(fetch(db, bucket, &[bob_tag]).unwrap().is_empty());
    }

    #[test]
    fn error_response_carries_status_err() {
        let response = encode_error_response("标签查询超出每秒上限");
        assert_eq!(response.first(), Some(&1));
        assert_ne!(response.first(), Some(&STATUS_OK));
        // 空结果的拉取响应是 STATUS_OK + 0 条
        let empty = encode_fetch_response(&[]);
        assert_eq!(empty, vec![STATUS_OK, 0, 0]);
        assert_eq!(encode_count_response(0), vec![STATUS_OK, 0, 0]);
    }

    #[test]
    fn purged_entries_leave_no_keyspace_residue() {
        let temp = TempDb::new("residue");
        let db = &temp.db;
        let current = 30u64;
        for bucket in 0..current {
            store(db, bucket, &tag(u8::try_from(bucket % 250).unwrap()), &nonce(1), b"x").unwrap();
        }
        let removed = purge_expired(db, current).unwrap();
        let expired_before = current + 1 - TTL_BUCKETS;
        let expected = usize::try_from(expired_before).unwrap();
        assert_eq!(removed, expected);
        assert_eq!(mailbox_keys(db).len(), 30 - expected);
        // 剩下的桶号都在存活窗口内
        for key in mailbox_keys(db) {
            let (bucket, _tag, _nonce) = parse_storage_key(&key).unwrap();
            assert!(live_buckets(current).contains(&bucket));
        }
        // 前缀扫描仍然只命中 b"m1"
        assert!(bucket_prefix(current).starts_with(KEY_PREFIX));
    }

    fn boxed(stream: tokio::io::DuplexStream) -> Box<dyn crate::network::node::AsyncStream> {
        Box::new(stream)
    }

    #[tokio::test]
    async fn non_mailbox_connection_gets_its_first_byte_replayed() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let mut client_io = client_io;
        let selector = tokio::spawn(async move { read_channel_selector(boxed(server_io)).await });
        // 普通握手 hello 的首字节是 'N'，不是信箱意图字节
        tokio::io::AsyncWriteExt::write_all(&mut client_io, b"NYARLAH1rest")
            .await
            .unwrap();
        let (is_mailbox, mut stream) = selector.await.unwrap().unwrap();
        assert!(!is_mailbox);
        let mut buffer = [0u8; 12];
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut buffer)
            .await
            .unwrap();
        assert_eq!(&buffer, b"NYARLAH1rest", "读掉的字节必须原样回放");

        // 信箱意图字节则直接判定
        let (client_io, server_io) = tokio::io::duplex(4096);
        let mut client_io = client_io;
        let selector = tokio::spawn(async move { read_channel_selector(boxed(server_io)).await });
        tokio::io::AsyncWriteExt::write_all(&mut client_io, &[CHANNEL_SELECTOR_MAILBOX])
            .await
            .unwrap();
        let (is_mailbox, _stream) = selector.await.unwrap().unwrap();
        assert!(is_mailbox);
        assert_ne!(CHANNEL_SELECTOR_MAILBOX, b'N', "不能与握手 hello 首字节冲突");
    }

    #[tokio::test]
    async fn unauthenticated_connection_cannot_put_or_fetch() {
        let temp = TempDb::new("unauth");
        let relay_db = temp.db.clone();
        let relay = RelaySigningIdentity::from_seed(&[0x71; 32]);
        let (client_io, server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            serve_mailbox_connection(boxed(server_io), &relay_db, &relay).await
        });

        // 未握手就直接发一条 0x20：既不是握手 hello，也不是可被接受的帧。
        let mut client_io = client_io;
        let forged = crate::network::mailbox::encode_put(&[0x01; 32], &[tag(1)], &nonce(1), b"x")
            .unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut client_io, &forged)
            .await
            .unwrap();
        drop(client_io);

        let outcome = server.await.unwrap();
        assert!(outcome.is_err(), "未认证连接必须被拒: {outcome:?}");
        assert!(
            mailbox_keys(&temp.db).is_empty(),
            "未认证连接不能在中继里留下任何条目"
        );
    }

    #[tokio::test]
    async fn authenticated_mailbox_put_fetch_ack_roundtrip() {
        let temp = TempDb::new("roundtrip");
        let relay = RelaySigningIdentity::from_seed(&[0x81; 32]);
        let relay_pk = relay.public_key();
        let client = crate::crypto::identity::Identity::from_seed(&[0x91; 32]).unwrap();
        let client_peer = crate::crypto::kdf::peer_id_from_pk(client.verifying_key.as_bytes());
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let db_for_server = temp.db.clone();
        let server = tokio::spawn(async move {
            serve_mailbox_connection(boxed(server_io), &db_for_server, &relay).await
        });

        let mut cio = boxed(client_io);
        let tk = client_handshake(&mut cio, &client, &relay_pk, RelayChannel::Mailbox)
            .await
            .unwrap();

        // 投递
        let put = crate::network::mailbox::encode_put(
            &client_peer,
            &[tag(0x11), tag(0x12)],
            &nonce(0x21),
            b"sealed-envelope",
        )
        .unwrap();
        relay_encrypt_send(&mut cio, &tk, &put).await.unwrap();
        let response = relay_decrypt_recv(&mut cio, &tk).await.unwrap();
        assert_eq!(
            crate::network::mailbox::parse_count_response(&response).unwrap(),
            2
        );
        assert_eq!(mailbox_keys(&temp.db).len(), 2);

        // 拉取：取回两条，且条目仍在
        let fetch_frame = crate::network::mailbox::encode_fetch(&client_peer, &[tag(0x11)]).unwrap();
        relay_encrypt_send(&mut cio, &tk, &fetch_frame).await.unwrap();
        let response = relay_decrypt_recv(&mut cio, &tk).await.unwrap();
        let entries = crate::network::mailbox::parse_fetch_response(&response).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].nonce, nonce(0x21));
        assert_eq!(entries[0].ciphertext, b"sealed-envelope");
        assert_eq!(mailbox_keys(&temp.db).len(), 2, "拉取不删");

        // ACK：删掉一个标签下的一份
        let ack_frame = crate::network::mailbox::encode_ack(&client_peer, &[(tag(0x11), nonce(0x21))])
            .unwrap();
        relay_encrypt_send(&mut cio, &tk, &ack_frame).await.unwrap();
        let response = relay_decrypt_recv(&mut cio, &tk).await.unwrap();
        assert_eq!(
            crate::network::mailbox::parse_count_response(&response).unwrap(),
            1
        );
        assert_eq!(mailbox_keys(&temp.db).len(), 1);

        let fetch_again = crate::network::mailbox::encode_fetch(&client_peer, &[tag(0x11)]).unwrap();
        relay_encrypt_send(&mut cio, &tk, &fetch_again).await.unwrap();
        let response = relay_decrypt_recv(&mut cio, &tk).await.unwrap();
        assert!(crate::network::mailbox::parse_fetch_response(&response)
            .unwrap()
            .is_empty());

        drop(cio);
        let outcome = server.await.unwrap();
        assert!(outcome.is_ok(), "正常断开不应报错: {outcome:?}");
    }

    #[tokio::test]
    async fn claimed_peer_id_must_match_the_authenticated_key() {
        let temp = TempDb::new("spoof");
        let relay = RelaySigningIdentity::from_seed(&[0xA1; 32]);
        let relay_pk = relay.public_key();
        let client = crate::crypto::identity::Identity::from_seed(&[0xB1; 32]).unwrap();
        let (client_io, server_io) = tokio::io::duplex(1 << 14);
        let db_for_server = temp.db.clone();
        let server = tokio::spawn(async move {
            serve_mailbox_connection(boxed(server_io), &db_for_server, &relay).await
        });

        let mut cio = boxed(client_io);
        let tk = client_handshake(&mut cio, &client, &relay_pk, RelayChannel::Mailbox)
            .await
            .unwrap();
        // 声称的 peer_id 不是自己：中继必须拒
        let forged = crate::network::mailbox::encode_put(&[0x77; 32], &[tag(2)], &nonce(2), b"x")
            .unwrap();
        relay_encrypt_send(&mut cio, &tk, &forged).await.unwrap();
        drop(cio);

        let outcome = server.await.unwrap();
        assert!(outcome.is_err(), "冒名 peer_id 必须被拒: {outcome:?}");
        assert!(mailbox_keys(&temp.db).is_empty());
    }
}
