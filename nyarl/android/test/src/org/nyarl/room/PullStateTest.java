package org.nyarl.room;

/**
 * PullState 的状态机测试：本机 JDK 直接跑，不需要 Android SDK 或设备。
 *
 * <p>在 {@code nyarl/} 下：
 * <pre>
 * javac -encoding UTF-8 -d target/tmp/pullstate \
 *     android/src/org/nyarl/room/PullState.java \
 *     android/test/src/org/nyarl/room/PullStateTest.java
 * java -cp target/tmp/pullstate org.nyarl.room.PullStateTest
 * </pre>
 *
 * <p>覆盖的就是卡片「下载中…」卡死那条路径：{@code /pull} 被后端当场拒绝只来一条
 * Problem（JNI 侧发 {@code ["problem", …]}），卡片必须回到可重试而不是停在等待。
 */
public final class PullStateTest {
    private static int checks;

    public static void main(String[] args) {
        rejection_leaves_the_card_retryable();
        rejection_does_not_guess_a_transfer_already_running();
        rejection_skips_nothing_but_waits_for_the_earliest_request();
        a_failure_only_resets_the_card_it_names();
        a_failure_without_a_matching_cid_changes_nothing();
        a_finished_pull_leaves_no_trace();
        a_second_click_on_a_pending_card_is_dropped();
        a_pull_can_be_claimed_again_after_a_spurious_reset();
        empty_cids_are_ignored();
        leaving_the_room_drops_every_pending_pull();
        a_rejected_pull_can_be_requested_and_fail_again();
        an_upload_failure_does_not_promise_a_retry();
        System.out.println("PullStateTest: " + checks + " 项全过");
    }

    /** 缺陷复现：点了下载 → 后端拒绝 → 状态回到空闲，按钮可以再点。 */
    private static void rejection_leaves_the_card_retryable() {
        PullState pulls = new PullState();
        String cid = "0123456789abcdef0123456789abcdef";
        check(pulls.request(cid), "点了下载应记下这一单");
        check(pulls.state(cid) == PullState.REQUESTED, "刚点完应是等待接受");
        check(cid.equals(pulls.reject()), "拒绝应归给这一单");
        check(pulls.state(cid) == PullState.IDLE, "被拒后应回到可重试");
        check(pulls.size() == 0, "被拒后队列应清空");
        check(!pulls.failed(cid), "被拒之后这一单已经不在了");
    }

    /** 已经在传的单不因为一条 Problem 被判失败：它的结果只由 pulldone/pullfail 给。 */
    private static void rejection_does_not_guess_a_transfer_already_running() {
        PullState pulls = new PullState();
        String running = "aaaa567890abcdef0123456789abcdef";
        String waiting = "bbbb567890abcdef0123456789abcdef";
        check(pulls.request(running), "第一单应登记");
        check(pulls.request(waiting), "第二单应登记");
        pulls.accepted(running);
        check(pulls.state(running) == PullState.TRANSFERRING, "收到进度后应在传");
        check(waiting.equals(pulls.reject()), "拒绝应归给还在等接受的那一单");
        check(pulls.state(running) == PullState.TRANSFERRING, "在传的单不该被拒绝复位");
    }

    private static void rejection_skips_nothing_but_waits_for_the_earliest_request() {
        PullState pulls = new PullState();
        PullState only = new PullState();
        String first = "cccc567890abcdef0123456789abcdef";
        String second = "dddd567890abcdef0123456789abcdef";
        check(only.request(first), "只下一单时应登记");
        check(first.equals(only.reject()), "只有一单时拒绝归它");
        check(only.request(first), "复位后能再点");
        check(only.request(second), "第二张卡也能点");
        check(first.equals(only.reject()), "同一个人连点两张，先被拒的是最早那单");
        check(second.equals(only.reject()), "再一条拒绝归第二单");
        check(pulls.size() == 0, "空状态机不应有在等的单");
    }

    /**
     * 两条并发拉取，其中一条失败：{@code pullfail} 带 cid，只有那一个 cid 回落到可重试，
     * 另一条（在传的）不受影响。
     */
    private static void a_failure_only_resets_the_card_it_names() {
        PullState pulls = new PullState();
        String running = "eeee567890abcdef0123456789abcdef";
        String waiting = "ffff567890abcdef0123456789abcdef";
        check(pulls.request(running), "第一单应登记");
        check(pulls.request(waiting), "第二单应登记");
        pulls.accepted(running);
        check(pulls.failed(running), "失败事件带 cid，应摘掉这一单");
        check(pulls.state(running) == PullState.IDLE, "失败的那张回到可重试");
        check(pulls.state(waiting) == PullState.REQUESTED, "另一条还在等接受，不受影响");
        check(pulls.isPending(waiting), "另一条仍占着在拉队列");
        check(!pulls.failed(running), "同一单不会失败两次");
        check(pulls.failed(waiting), "剩下那条稍后自己失败");
        check(pulls.size() == 0, "两条都收场后队列空");
    }

    /** 空 cid 或没在拉的 cid：什么都不复位，免得把失败按到别的卡片头上。 */
    private static void a_failure_without_a_matching_cid_changes_nothing() {
        PullState pulls = new PullState();
        String cid = "abcd567890abcdef0123456789abcdef";
        check(pulls.request(cid), "应登记");
        check(!pulls.failed(""), "空 cid 不摘任何一单");
        check(!pulls.failed(null), "null 不摘任何一单");
        check(!pulls.failed("1111567890abcdef0123456789abcdef"), "没在拉的 cid 不摘任何一单");
        check(pulls.state(cid) == PullState.REQUESTED, "原来那单照旧");
        check(pulls.size() == 1, "队列不变");
    }

    private static void a_finished_pull_leaves_no_trace() {
        PullState pulls = new PullState();
        String cid = "1234567890abcdef0123456789abcdef";
        check(pulls.request(cid), "应登记");
        pulls.accepted(cid);
        pulls.finish(cid);
        check(pulls.state(cid) == PullState.IDLE, "落盘后回到空闲");
        check(!pulls.isPending(cid), "落盘后不该再占着在拉队列");
    }

    private static void a_second_click_on_a_pending_card_is_dropped() {
        PullState pulls = new PullState();
        String cid = "234567890abcdef0123456789abcdef0";
        check(pulls.request(cid), "第一次点击应登记");
        check(!pulls.request(cid), "同一张卡重复点击不该叠一单");
        check(pulls.size() == 1, "重复点击不改变队列");
    }

    /** 早先被误复位过的卡片，收到进度时重新认领，之后的结果仍能归到它。 */
    private static void a_pull_can_be_claimed_again_after_a_spurious_reset() {
        PullState pulls = new PullState();
        String cid = "34567890abcdef0123456789abcdef01";
        check(pulls.request(cid), "应登记");
        check(cid.equals(pulls.reject()), "被拒一次");
        pulls.accepted(cid);
        check(pulls.state(cid) == PullState.TRANSFERRING, "收到进度就重新认领成在传");
        check(pulls.failed(cid), "之后的失败仍归这一单");
    }

    private static void empty_cids_are_ignored() {
        PullState pulls = new PullState();
        check(!pulls.request(""), "空 cid 不登记");
        check(!pulls.request(null), "null 不登记");
        pulls.accepted("");
        check(pulls.size() == 0, "空 cid 不该进队列");
        check(pulls.reject() == null, "空队列没有拒绝归属");
    }

    /** 同一张卡：点 → 拒 → 再点 → 接受 → 失败 → 再点。每一步按钮都可点，不会永久卡住。 */
    private static void a_rejected_pull_can_be_requested_and_fail_again() {
        PullState pulls = new PullState();
        String cid = "4567890abcdef0123456789abcdef012";
        check(pulls.request(cid), "第一次点击");
        check(cid.equals(pulls.reject()), "被后端拒绝");
        check(pulls.request(cid), "拒绝之后再点");
        pulls.accepted(cid);
        check(pulls.failed(cid), "传输中途失败");
        check(pulls.request(cid), "失败之后再点");
        check(pulls.state(cid) == PullState.REQUESTED, "重新点击回到等待接受");
    }

    /** 离开房间时清场：旧房间的在拉单不该跟着进下一个房间。 */
    private static void leaving_the_room_drops_every_pending_pull() {
        PullState pulls = new PullState();
        check(pulls.request("567890abcdef0123456789abcdef0123"), "应登记");
        check(pulls.request("67890abcdef0123456789abcdef01234"), "第二单应登记");
        pulls.clear();
        check(pulls.size() == 0, "离开房间后不该还占着在拉队列");
        check(pulls.reject() == null, "清场后没有拒绝归属");
    }

    /**
     * {@code pullfail} 带方向：上传方向的失败落在分享者自己那张卡上，卡上没有「下载」可点，
     * 重来要靠重新分享，所以文案不带「可重试」——否则会和「卡片作废」这类原因自相矛盾。
     */
    private static void an_upload_failure_does_not_promise_a_retry() {
        String download = PullState.failureText(PullState.DOWNLOAD, "种子拒绝：满");
        check("下载失败：种子拒绝：满，可重试".equals(download), "下载方向保留可重试");
        String upload = PullState.failureText(PullState.UPLOAD, "源文件已不在，卡片作废");
        check("上传失败：源文件已不在，卡片作废".equals(upload), "上传方向只写原因，不承诺可重试");
        check(!upload.contains("可重试"), "上传文案里没有「可重试」");
        check(PullState.upload(PullState.UPLOAD), "上传方向认得出来");
        check(!PullState.upload(PullState.DOWNLOAD), "下载方向不是上传");
        check(!PullState.upload(""), "空方向不当成上传");
        String unknown = PullState.failureText("", "满");
        check("失败：满".equals(unknown) && !unknown.contains("可重试"), "方向缺失时不猜方向、不承诺可重试");
        check("上传失败：".equals(PullState.failureText(PullState.UPLOAD, null)), "原因缺失时只剩方向");
    }

    private static void check(boolean ok, String what) {
        checks++;
        if (!ok) throw new AssertionError("第 " + checks + " 项失败：" + what);
    }

    private PullStateTest() {}
}
