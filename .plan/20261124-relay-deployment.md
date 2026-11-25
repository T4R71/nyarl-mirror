# 中继部署与流量伪装（2026-11-24）

目标：中继承担「直连打不通时」的兜底，同时做到

- 外部看起来是一台普通网站服务器，不像聊天服务；
- 中继拿不到消息内容（端到端密文 + 标签化暂存）；
- 服务端不保留可用于取证的日志与元数据；
- 机器被接管或停用，不牵连使用者真实身份。

## 一、机器

- 境外 VPS（用户已定 CN2 线路），Ubuntu 22.04 或更新，最小规格即可。
- 只开 443/tcp；22 改为非默认端口并仅密钥登录，或干脆关闭、走控制台。
- 不安装任何与聊天相关的包名/目录名；relay 二进制以中性名存放（见 brand.rs）。
- 磁盘配额：中继只存 24 小时密文，按 32 人小圈子估算，10 GiB 足够。

## 二、域名与证书

- 一个普通域名（与项目无关的名字），A 记录指向 VPS。
- 证书用 Let's Encrypt（certbot），自动续期。
- 客户端仍固定证书 SPKI 指纹（现有 TLS pinning 逻辑），域名只是让流量看起来正常。
- 证书更换（续期）时指纹会变：客户端需支持「指纹列表」或改用 CA 校验 + 域名固定；当前实现是单指纹，续期前必须同步更新客户端，否则连不上。部署时把续期周期与客户端更新绑在一起，或改用 90 天证书 + 提前 30 天滚动。

## 三、nginx 伪装站

```nginx
server {
    listen 443 ssl http2;
    server_name example.com;

    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    access_log off;
    error_log /var/log/nginx/error.log crit;

    root /var/www/site;
    index index.html;

    location / {
        try_files $uri $uri/ =404;
    }

    # 客户端隧道：仅接受带特定 header 与路径的请求，其余一律 404
    location /api/v2/sync {
        if ($http_x_sync_proto != "2") { return 404; }
        proxy_pass http://127.0.0.1:9000;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_request_buffering off;
        chunked_transfer_encoding on;
        client_max_body_size 4m;
    }
}
```

要点：

- `access_log off`：不记录来源 IP、时间、路径。
- 静态站放几张普通页面，`/` 与常见路径都返回正常内容。
- 未带 `X-Sync-Proto: 2` 的 `/api/v2/sync` 请求返回 404，扫描器看到的是普通站点。
- relay 进程实际监听 `0.0.0.0:9000`（代码里硬编码，无 `--host` 参数），因此**必须**用防火墙把 9000 挡在外部：
  - `ufw deny 9000/tcp`，或 `iptables -A INPUT -p tcp --dport 9000 ! -i lo -j DROP`；
  - 云厂商安全组只放 443。
- `proxy_buffering off` 让帧实时透传；`client_max_body_size 4m` 限制单次上传。

## 四、relay 侧配置

- 启动：`./nyarl-relay --data-root=/srv/archive --port 9000`（只支持 `--port`、`--data-root`、`--room-process`，没有 `--host`）。
- 监听地址是 `0.0.0.0:9000`，外部可达性由防火墙决定，见上一节；不要把 9000 直接暴露到公网。
- 不写访问日志；错误日志只记启动失败一类，不含连接来源。
- 信箱 TTL 由 relay 自身时钟的 1 小时桶控制，整桶回收，不逐条记时间。
- 磁盘上只有 `m1‖bucket‖tag‖nonce → 密文`，无 peer_id、无房间号明文。

## 五、连接侧出口隔离

- 客户端连中继时，出口 IP 不应与真实身份绑定：优先走代理或 Tor（现有内置 Tor 路径，境内需网桥）。
- 若不用代理，至少保证中继侧不记录 IP（access_log off），但上游 ISP 仍可见「连了这台机器」。
- 这一层是「降低关联」而非「绝对匿名」，文档与界面都不应宣称绝对匿名。

## 六、验收

1. 外部扫描 443：只见静态站与 404，`/api/v2/sync` 无正确头返回 404。
2. 正确头 + 未认证：relay 拒绝（内层认证握手失败），不落盘。
3. 上传一条密文后抓中继磁盘：只有 tag 与密文，`strings` 搜不到 peer_id、房间号、明文。
4. 24 小时后同一 tag 拉取返回「不存在」，磁盘对应桶已清。
5. nginx 与 relay 日志里搜不到任何客户端 IP 或请求路径。
6. 断网/停机后客户端提示「中继不可达」，不静默丢消息。

## 七、无法消除的残余

- VPS 商家看到账单、控制台登录与机器本身；「不记名」只相对租客身份。
- 上游网络能看到「这台机器有 TLS 流量」，伪装只能让内容与用途不可辨，不能让流量消失。
- 客户端二进制本身可被分析；外观伪装挡的是随手翻看，不是专业取证。
