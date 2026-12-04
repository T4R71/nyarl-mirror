//! 会话层的任务账本：种子/拉取任务的键、等待中的拉取请求表，以及一次任务的执行。

use super::*;
use crate::network::board::terminal::Direction;

/// 会话层任务的角色：种子与拉取各自成账，同一 cid 互不 abort。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(super) enum Role {
    Seed,
    Pull,
}

/// 一条任务的键：cid + 角色 + 对端（种子任务是拉取方 id，拉取任务是种子 id）。
pub(super) type JobKey = ([u8; 32], Role, [u8; 32]);

/// 等待中的拉取请求：超时任务到期也要清它，所以这张表在本体与任务之间共享。
#[derive(Clone, Default)]
pub(super) struct Pending(Arc<Mutex<HashMap<[u8; 32], PullRequest>>>);

impl Pending {
    pub(super) fn lock(&self) -> MutexGuard<'_, HashMap<[u8; 32], PullRequest>> {
        // 任务 panic 让锁中毒时照样取回数据：一条任务死不该拖垮整条通道。
        self.0.lock().unwrap_or_else(|poison| poison.into_inner())
    }
}

pub(super) fn failed_event(
    events: &UnboundedSender<PullEvent>,
    cid: &str,
    direction: Direction,
    reason: &str,
) {
    let _ = events.send(PullEvent::Failed {
        cid: cid.to_string(),
        direction,
        reason: reason.to_string(),
    });
}

/// 卡片的大小门：超过协议天花板（64 GiB）的卡片不必再算清单。
pub(super) fn check_offer_size(size: u64) -> Result<()> {
    if size > MAX_OFFER {
        return Err(crate::network::board::limits::too_big().into());
    }
    Ok(())
}

/// 请求超时：请求还在（nonce 未变）就清掉并报「种子未响应」。
pub(super) fn expire_req(
    reqs: &Pending,
    events: &UnboundedSender<PullEvent>,
    cid: [u8; 32],
    req: &PullRequest,
) {
    let mut waiting = reqs.lock();
    if !waiting.get(&cid).is_some_and(|cur| cur.nonce == req.nonce) {
        return;
    }
    waiting.remove(&cid);
    drop(waiting);
    // 等 Acc 的是本机自己发出的拉取请求：这一侧永远是下载。
    failed_event(events, &id_hex(&cid), Direction::Download, "种子未响应");
}

/// 可用的种子顺序：主种子（卡片作者）在前，其余按卡片 seeds 列表顺序，去重并跳过本机。
pub(super) fn seed_order(card: &Card, me: &[u8; 32]) -> Vec<[u8; 32]> {
    let mut order: Vec<[u8; 32]> = Vec::new();
    for hexed in std::iter::once(&card.seed).chain(card.seeds.iter()) {
        let Ok(seed) = id32(hexed) else { continue };
        if seed == *me || order.contains(&seed) {
            continue;
        }
        order.push(seed);
    }
    order
}

/// 第 attempt 次重试用哪颗种子：从接单的那颗起按列表顺序轮换，用尽一轮再从头来。
pub(super) fn seed_at(order: &[[u8; 32]], start: [u8; 32], attempt: usize) -> Option<[u8; 32]> {
    if order.is_empty() {
        return None;
    }
    let at = order.iter().position(|seed| *seed == start).unwrap_or(0);
    order.get((at + attempt) % order.len()).copied()
}

/// 连一次中继并跑一次 Puller::run（退避循环在 spawn_pull 里）。
pub(super) async fn once_pull(
    net: &Net,
    card: Card,
    seed: [u8; 32],
    target: PathBuf,
    events: &UnboundedSender<puller::Event>,
) -> Result<puller::Outcome> {
    let (stream, challenge) = admit(net).await?;
    puller::Puller::new(card, net.room, net.device.clone(), target)?
        .with_seed(seed)
        .with_idle(IDLE)
        .with_events(events.clone())
        .through_relay(challenge)
        .run(stream)
        .await
}

/// 种子侧一条连接的全过程：HELLO 准入 → seed::serve。
pub(super) async fn once_seed(
    net: &Net,
    cards: seed::Cards,
    cid: [u8; 32],
    puller_id: [u8; 32],
    name: String,
    events: &UnboundedSender<PullEvent>,
) -> Result<()> {
    let me = net.device.verifying_key().to_bytes();
    let (mut stream, challenge) = admit(net).await?;
    let transfer = handshake_seed(
        &mut stream,
        &challenge,
        &net.room,
        &me,
        &net.device,
        &cid,
        &puller_id,
    )
    .await?;
    let pairing = seed::Pairing {
        room: net.room,
        cid,
        seed: me,
        puller: puller_id,
        transfer,
    };
    let (tx, mut rx) = unbounded_channel::<seed::Event>();
    let forward = {
        let events = events.clone();
        tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                let mapped = match event {
                    seed::Event::Progress {
                        cid,
                        sent_bytes,
                        total,
                    } => PullEvent::Seed {
                        cid,
                        name: name.clone(),
                        sent: sent_bytes,
                        total,
                    },
                    seed::Event::Failed { cid, reason } => PullEvent::Failed {
                        cid,
                        reason: format!("种子传输失败：{reason}"),
                        direction: Direction::Upload,
                    },
                    seed::Event::Done { .. } => continue,
                };
                let _ = events.send(mapped);
            }
        })
    };
    let result = seed::serve(stream, &cards, pairing, IDLE, Some(&tx)).await;
    drop(tx);
    let _ = forward.await;
    result
}
