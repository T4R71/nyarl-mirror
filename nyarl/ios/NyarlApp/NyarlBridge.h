// Nyarl iOS 桥接头：把 src/ios.rs 导出的 C ABI 声明给 Swift。
// 错误码与文案的唯一出处是 src/ios.rs；这里是镜像，改一边要同时改另一边。
#ifndef NYARL_BRIDGE_H
#define NYARL_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

// 错误码，与 src/ios.rs 的 `NYARL_OK` / `NYARL_ERR_*` 一一对应。
// 用 #define 而不是 enum：Swift 侧直接拿到 Int32 常量，比较不用拆包。
#define NYARL_OK 0
#define NYARL_ERR_INVALID -1
#define NYARL_ERR_NO_SESSION -2
#define NYARL_ERR_BUSY -3
#define NYARL_ERR_INTERNAL -4
// 尚未接线的新能力留着这一码；nyarl_configure 不再返回它（带密钥的配置已接线）。
#define NYARL_ERR_UNSUPPORTED -5
#define NYARL_ERR_FAILED -6

// 事件回调。meta 是 UTF-8 JSON 数组（标签表见 ios/README.md），
// data 只在收到附件时非空。两个缓冲区只在回调期间有效，Swift 必须当场拷贝。
typedef void (*nyarl_event_fn)(void *ctx,
                               const uint8_t *meta, size_t meta_len,
                               const uint8_t *data, size_t data_len);

#ifdef __cplusplus
extern "C" {
#endif

// 建会话，返回正数会话号；已有未结束的会话返回 NYARL_ERR_BUSY。
int64_t nyarl_open(void);

// 结束会话（取消正在跑的 nyarl_run）；没有这个会话返回 NYARL_ERR_NO_SESSION。
int32_t nyarl_close(int64_t session);

// 阻塞跑一次会话：mode 取 "create" / "open" / "join"。
// 成功返回空串，失败返回错误文案（UTF-8）。返回值用 nyarl_string_free 释放；
// 返回 NULL 表示文案都分配不出来，按失败处理。
char *nyarl_run(int64_t session,
                const uint8_t *mode, size_t mode_len,
                const uint8_t *value, size_t value_len,
                const uint8_t *pin, size_t pin_len,
                void *ctx, nyarl_event_fn sink);

// 投递一条输入（kind 0-13，见 ios/README.md 的表格）。返回 NYARL_OK 表示已受理。
//
// 9 = /pending（房主看待批列表）
// 10 = /approve 序号（text 是 1 起的十进制序号，≤ 待批上限）
// 11 = /reject 序号（校验同 10）
// 12 = /leave（退出群组）
// 13 = 大文件发送（text 是本机绝对路径，须存在且是普通文件）
//
// 9-13 与 6-8 同一条路：翻成后端的 CLI 串或 BoardInput::SendFile。序号与路径不合规时
// 返回 NYARL_ERR_INVALID；kind 不认识同样是 NYARL_ERR_INVALID，不会 panic。
int32_t nyarl_send(int64_t session, int32_t kind,
                   const uint8_t *text, size_t text_len,
                   const uint8_t *data, size_t data_len);

// 设数据根（<dir>/rooms-v6、<dir>/rooms-v7），并把 32 字节房间存储密钥注入本进程：
// key_len 只接受 0 或 32。注入之后 iOS 不再创建/读取 keys/device.key，没注入就直接报
// 「房间存储尚未解锁」。同一进程里重复注入另一把钥返回 NYARL_ERR_FAILED。
// 见 ios/README.md §4.2。
int32_t nyarl_configure(const uint8_t *dir, size_t dir_len,
                        const uint8_t *key, size_t key_len);

// 本机保存过的房间号（UTF-8 JSON 字符串数组），用 nyarl_string_free 释放。
char *nyarl_rooms(void);

// 只删本机对这个房间的凭据，不动群里的其它设备。
int32_t nyarl_forget_local(const uint8_t *room, size_t room_len);

// 错误码对应的文案（静态存储，不要释放）。
const char *nyarl_error_text(int32_t code);

// 释放 nyarl_run / nyarl_rooms 返回的字符串；传 NULL 是空操作。
void nyarl_string_free(char *text);

#ifdef __cplusplus
}
#endif

#endif /* NYARL_BRIDGE_H */
