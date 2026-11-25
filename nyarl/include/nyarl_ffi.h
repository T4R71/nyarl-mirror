/*
 * nyarl_ffi.h — 把 nyarl daemon 跑在宿主进程内的 C ABI 骨架。
 *
 * daemon（事件循环 + 网络 + 存储）跑在本进程的一个后台线程里；移动端外壳只经
 * nl_start / nl_feed / nl_poll / nl_stop / nl_free 五个函数驱动它，另有一个只读的
 * nl_version。帧格式与 nyarl 现有的本地 IPC 完全一致：一行一帧的 JSON（换行分隔），
 * 请求是 ClientMsg（{"t":"hello","token":...} 之类），响应是 DaemonMsg
 * （{"t":"ready"} / {"t":"snapshot",...}）。FFI 不新增协议、不改帧格式。
 *
 * ── 线程模型 ──────────────────────────────────────────────────────────────
 * 1. nl_start 创建一个名叫 "nyarl-daemon" 的后台线程，daemon 的事件循环、网络任务
 *    与存储在它里面跑。nl_start 在 daemon 就绪（IPC 端点可连、token 握手完成）后
 *    才返回 0，最长等 NL_START_TIMEOUT_MS。
 * 2. 导出函数之间由一把内部互斥量串行化：任意线程都可以调用，但同一时刻只有一个
 *    在执行。外壳自己不用再为这些调用加锁；也不要从同一个线程里重入（例如在
 *    nl_poll 返回前再调 nl_poll）。
 * 3. 跨线程只传帧字节：没有回调、没有指向内部数据的指针，daemon 的状态不出 FFI
 *    边界。
 * 4. nl_poll 会阻塞，最长 NL_POLL_TIMEOUT_MS；不要在 GUI 主线程上直接调，交给工作
 *    线程。
 * 5. nl_stop 阻塞到 daemon 线程真正结束（flush 容器、关网络之后才返回）。
 * 6. 这些函数都不是信号安全的，禁止在信号处理函数里调用。
 * 7. 进程级副作用：数据根在本进程内只装一次（第一次 nl_start 生效，之后再传别的
 *    目录无效）；daemon 会安装停止信号处理（Unix SIGTERM/SIGINT、Windows 控制台
 *    事件），命中时按优雅停止收尾。
 *
 * ── 缓冲与所有权 ──────────────────────────────────────────────────────────
 * - nl_feed 的 bytes 归调用方所有，函数返回前已经把这一帧写进 IPC，返回后可以立刻
 *   复用或释放；不会被内部保存。
 * - nl_poll 的 buf 归调用方所有，函数只往里拷一帧（不补 '\0'），实际长度写进
 *   *out_len。缓冲不足时返回 NL_E_BUFFER_TOO_SMALL，此时 *out_len 是这一帧真正需要
 *   的字节数，帧留在内部队列里，用同样或更大的缓冲再调一次即可拿到。
 * - nl_version 返回的指针指向静态数据，不要 free，生命周期覆盖整个进程。
 */

#ifndef NYARL_FFI_H
#define NYARL_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 单帧上限：1 MiB。超出的帧在进 daemon 之前就被拒（NL_E_TOO_LARGE）。 */
#define NL_MAX_FRAME_BYTES (1024u * 1024u)

/* nl_start 等待 daemon 就绪的上限。 */
#define NL_START_TIMEOUT_MS 30000
/* nl_poll 等待一帧的上限。 */
#define NL_POLL_TIMEOUT_MS 2000

/* 返回码。0 = 成功，负数为错误。 */
typedef enum nl_status {
    NL_OK = 0,
    NL_E_NULL = -1,               /* 必填指针为空 */
    NL_E_EMPTY = -2,              /* 长度或内容为空 */
    NL_E_TOO_LARGE = -3,          /* 帧超过 NL_MAX_FRAME_BYTES */
    NL_E_BAD_FRAME = -4,          /* 帧不是合法的请求帧（JSON 或 t 字段不认） */
    NL_E_NOT_STARTED = -5,        /* daemon 没在跑：先调 nl_start */
    NL_E_ALREADY_STARTED = -6,    /* daemon 已在跑：先 nl_stop */
    NL_E_BUFFER_TOO_SMALL = -7,   /* 缓冲装不下一帧；*out_len 是所需长度 */
    NL_E_TIMEOUT = -8,            /* nl_poll 在 NL_POLL_TIMEOUT_MS 内没等到帧 */
    NL_E_IO = -9,                 /* IPC 连接读写失败（daemon 已退出等） */
    NL_E_START_FAILED = -10,      /* daemon 没能在 NL_START_TIMEOUT_MS 内就绪 */
    NL_E_INTERNAL = -11           /* 内部错误（含被挡住的 panic、线程 join 失败） */
} nl_status;

/*
 * 在后台线程启动 daemon（事件循环 + 网络 + 存储），就绪后返回 NL_OK。
 *
 * data_root: 数据根目录（UTF-8，以 '\0' 结尾）。daemon 的容器、状态文件、设备锚
 *            密钥都拼在它下面；目录不存在会被创建。进程内只装一次。
 *
 * 返回 NL_OK / NL_E_NULL / NL_E_EMPTY / NL_E_ALREADY_STARTED /
 *      NL_E_START_FAILED / NL_E_INTERNAL。
 */
int32_t nl_start(const char *data_root);

/*
 * 把一帧请求喂给 daemon。
 *
 * bytes/len: 一帧的字节（帧体；带不带行尾换行都行，内部按行切分时只算一帧）。
 *            长度上限 NL_MAX_FRAME_BYTES；内容必须是合法的请求帧，解析用的是 daemon
 *            同一个 serde 类型。
 *
 * 返回 NL_OK / NL_E_NULL / NL_E_EMPTY / NL_E_TOO_LARGE / NL_E_BAD_FRAME /
 *      NL_E_NOT_STARTED / NL_E_IO / NL_E_INTERNAL。
 */
int32_t nl_feed(const uint8_t *bytes, size_t len);

/*
 * 取出一帧响应。
 *
 * buf/cap:   调用方提供的缓冲与容量。帧被拷进来，不补 '\0'，不截断。
 * out_len:   实际写入的字节数；缓冲不足时是这一帧所需的总字节数。
 *
 * 返回 NL_OK / NL_E_NULL / NL_E_BUFFER_TOO_SMALL / NL_E_TIMEOUT /
 *      NL_E_NOT_STARTED / NL_E_IO / NL_E_INTERNAL。
 */
int32_t nl_poll(uint8_t *buf, size_t cap, size_t *out_len);

/*
 * 触发优雅停止（flush 容器、关网络），阻塞到 daemon 线程结束。
 * 没在跑时直接返回 NL_OK（幂等）。停止之后可以再调 nl_start 重启。
 *
 * 返回 NL_OK / NL_E_INTERNAL。
 */
int32_t nl_stop(void);

/*
 * 释放全局状态；可重复调用，没启动时是空操作。内部先做一次 nl_stop。
 * 数据根（进程级）不会被重置。
 */
void nl_free(void);

/*
 * 静态版本串（以 '\0' 结尾）。指向进程级静态数据，不要 free。
 */
const char *nl_version(void);

#ifdef __cplusplus
}
#endif

#endif /* NYARL_FFI_H */
