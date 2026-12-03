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
        failure_belongs_to_the_earliest_pending_pull();
        a_finished_pull_leaves_no_trace();
        a_second_click_on_a_pending_card_is_dropped();
        a_pull_can_be_claimed_again_after_a_spurious_reset();
        empty_cids_are_ignored();
        leaving_the_room_drops_every_pending_pull();
        a_rejected_pull_can_be_requested_and_fail_again();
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
        check(pulls.fail() == null, "没有在等的单时不应再有失败归属");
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

    private static void failure_belongs_to_the_earliest_pending_pull() {
        PullState pulls = new PullState();
        String first = "eeee567890abcdef0123456789abcdef";
        String second = "ffff567890abcdef0123456789abcdef";
        check(pulls.request(first), "第一单应登记");
        check(pulls.request(second), "第二单应登记");
        pulls.accepted(second);
        check(first.equals(pulls.fail()), "PullFailed 不带 cid，归最早一单（含在传的）");
        check(second.equals(pulls.fail()), "下一个失败归剩下的那单");
        check(pulls.fail() == null, "队列空了就没有归属");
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
        check(cid.equals(pulls.fail()), "之后的失败仍归这一单");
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
        check(cid.equals(pulls.fail()), "传输中途失败");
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

    private static void check(boolean ok, String what) {
        checks++;
        if (!ok) throw new AssertionError("第 " + checks + " 项失败：" + what);
    }

    private PullStateTest() {}
}
