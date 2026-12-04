package org.nyarl.room;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 「下载」按钮的拉取状态机：按 cid 记谁在等，等待顺序就是点击顺序。
 *
 * <p>传输失败（{@code pullfail}）带着 cid 与方向下来，直接落在那张卡上：只有它回落到
 * 可重试（上传方向没有重试按钮，见 {@link #failureText}），同一时刻在拉的另一张不受影响。
 * 只有 {@code /pull} 被后端当场拒绝时只来一条
 * Problem（不带 cid），才按「最早一单还在等接受的卡片」归属 —— 和桌面 GUI 的在拉队列
 * 同一套语义（{@code src/ui/gui/board/pulls.rs} 的 {@code pulling}）。
 *
 * <p>状态放在这里而不放在视图里：主机上 javac/java 就能验，见
 * {@code android/test/src/org/nyarl/room/PullStateTest.java}。
 */
final class PullState {
    /** 空闲：可以点「下载」。 */
    static final int IDLE = 0;
    /** 已下请求，还没收到第一条进度。 */
    static final int REQUESTED = 1;
    /** 收到进度，正在传输。 */
    static final int TRANSFERRING = 2;

    /** 传输方向：{@code pullfail} 的第二项，取值与 {@code Direction::label()} 一致。 */
    static final String UPLOAD = "上传";
    static final String DOWNLOAD = "下载";

    private final LinkedHashMap<String, Integer> pending = new LinkedHashMap<>();

    int state(String cid) {
        Integer state = pending.get(cid);
        return state == null ? IDLE : state;
    }

    boolean isPending(String cid) {
        return pending.containsKey(cid);
    }

    int size() {
        return pending.size();
    }

    /** 点了「下载」：同一张卡不重复下单。 */
    boolean request(String cid) {
        if (cid == null || cid.isEmpty() || pending.containsKey(cid)) return false;
        pending.put(cid, REQUESTED);
        return true;
    }

    /** 收到第一条进度：请求已被接受。被复位过的卡片也能重新认领，不靠点击时的状态。 */
    void accepted(String cid) {
        if (cid == null || cid.isEmpty()) return;
        pending.put(cid, TRANSFERRING);
    }

    /** 结束（落盘或撤卡）：这单不该再等着结果。 */
    void finish(String cid) {
        pending.remove(cid);
    }

    /** 离开房间：在等的单不再属于任何卡片。 */
    void clear() {
        pending.clear();
    }

    /**
     * {@code /pull} 被后端当场拒绝：只来一条 Problem，不带 cid。归给最早一单还在等接受的卡片；
     * 已经在传输的单不猜，它的结果照旧由 {@code pulldone}/{@code pullfail} 给出。
     */
    String reject() {
        Iterator<Map.Entry<String, Integer>> each = pending.entrySet().iterator();
        while (each.hasNext()) {
            Map.Entry<String, Integer> entry = each.next();
            if (entry.getValue() != REQUESTED) continue;
            each.remove();
            return entry.getKey();
        }
        return null;
    }

    /** 传输失败：{@code PullFailed} 带 cid，只清那一单；别的在等或在传的卡片照旧。 */
    boolean failed(String cid) {
        if (cid == null || cid.isEmpty()) return false;
        return pending.remove(cid) != null;
    }

    /**
     * 失败文案。下载方向能再点一次「下载」，所以带上「可重试」；上传方向没有重试按钮 ——
     * 重来一次要靠重新分享，而后端给的上传原因常常就是「源文件已不在，卡片作废」——
     * 再承诺可重试会自相矛盾，所以只写方向与原因。方向缺失时不猜方向，也不承诺可重试。
     */
    static String failureText(String direction, String reason) {
        String line = (direction == null ? "" : direction) + "失败：" + (reason == null ? "" : reason);
        return DOWNLOAD.equals(direction) ? line + "，可重试" : line;
    }

    /** 上传方向的 cid 是分享者自己那张卡，从来不在拉取队列里。 */
    static boolean upload(String direction) {
        return UPLOAD.equals(direction);
    }
}
