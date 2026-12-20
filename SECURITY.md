# 安全说明

这个仓库是 [cwxiaos/bark-worker](https://github.com/cwxiaos/bark-worker) v2.3.6 的私人加固版，只给自己家里用。上游代码默认谁拿到地址都能用，这里加了一层安全检查（`security.js`），所有请求先过这一层，再交给上游代码。

## 上游代码的问题

| 问题 | 后果 | 现在的处理 |
| --- | --- | --- |
| `/register` 不需要任何凭据，默认开放注册 | 陌生人可以把任意设备注册到你的服务器，借你的 Cloudflare 账号给别人发通知 | 注册默认关闭，只有设置了 `REGISTER_UNTIL` 的短时间窗口内才能新增设备 |
| `ROOT_PATH` 只是多了一个别名，原路径照样能访问 | 自定义路径起不到保护作用 | 改用 `PATH_SECRET`，路径不对一律返回 404，而且不会碰数据库 |
| 知道设备 key 就能通过 `/register` 改写它的 device token | 推送可以被转到别人的手机上 | 注册接口藏在秘密路径后面 |
| 可以用一个网址直接推送（`/key/内容`） | key 会留在浏览记录和日志里；把网址贴进聊天软件，链接预览就会触发推送 | 只接受 `POST /push` 的 JSON，并且必须带 Basic Auth |
| 推送可以带 `url`、`markdown`、`copy`、`autoCopy`、`icon`、`image` | 凭据一旦泄露，可以给家人发带链接的钓鱼通知、改剪贴板 | 只允许纯文字和少数显示选项；文字里出现链接会被拒绝；`url`/`icon`/`image` 只能指向 `ALLOWED_LINK_HOSTS` 里的 https 域名（默认为空） |
| 推送可以带 `ciphertext` | 服务器看不到密文内容，上面的检查会被绕过 | 拒绝密文。服务器是自己的，不需要端到端加密 |
| `critical`、`call`、`volume` | 可以让手机在静音时响铃 | 拒绝 |
| `/mcp` 接口 | 多一个能发推送的入口 | 关闭 |
| 没配置 Basic Auth 时所有接口裸奔 | 配置漏一步就是开放服务 | `PATH_SECRET` 或 `BASIC_AUTH` 没配好时，所有请求返回 503 |

`main_kv.js`（KV 版入口）没有经过这层检查，已删除，避免误用。

## 需要在 Cloudflare 里设置的三个值

位置：Cloudflare 后台 → Workers & Pages → bark-worker → Settings → Variables and Secrets。**不要写进这个仓库。**

| 名称 | 类型 | 值 |
| --- | --- | --- |
| `PATH_SECRET` | Secret | 随机字符串，至少 24 位，只用字母、数字、`-`、`_`。可以用 `openssl rand -hex 16` 生成 |
| `BASIC_AUTH` | Secret | `用户名:密码`，密码至少 16 位。例如 `family:` 后面接 `openssl rand -hex 24` 的结果 |
| `REGISTER_UNTIL` | Text | 只在要添加手机时设置，例如 `2026-12-23T00:00:00Z`。到点自动关闭；超过 7 天的时间会被当成无效 |

设置好之后：

- 手机 Bark App 里的服务器地址填 `https://<你的 workers.dev 地址>/<PATH_SECRET>`，末尾不要带 `/`。
- 发推送的一方（family-daily）用同一个地址加 `/push`，并带上 `BASIC_AUTH`。
- 家里的手机都注册完以后，把 `REGISTER_UNTIL` 删掉，或者等它过期。

## 接口一览

| 路径（都在 `/<PATH_SECRET>` 下面） | 方法 | 需要 Basic Auth | 谁在用 |
| --- | --- | --- | --- |
| `/ping`、`/healthz` | GET | 否 | Bark App |
| `/register`、`/register/<key>` | GET、POST | 否 | Bark App |
| `/info` | GET | 是 | 自己查看设备数量 |
| `/push` | POST（JSON） | 是 | family-daily |

其他路径和方法一律 404。

`/push` 允许的字段：`device_key`、`device_keys`（最多 10 个）、`title`、`subtitle`、`body`、`group`、`sound`、`level`（`active`、`timeSensitive`、`passive`）、`badge`、`isArchive`、`id`、`ttl`，以及受白名单限制的 `url`、`icon`、`image`。列表以外的字段会被拒绝，上游以后加了新功能，也要先在 `security.js` 里放行才会生效。

## 还存在的风险

- **凭据全部泄露**（GitHub Secrets 或 Cloudflare 账号被盗）：对方能给家里已注册的手机发纯文字通知，但发不了链接，也注册不了新设备。请给 GitHub 和 Cloudflare 都开两步验证。发现异常时，换掉 `PATH_SECRET` 和 `BASIC_AUTH`，再在手机上重新添加服务器。
- **流量攻击**：workers.dev 免费版每天 10 万次请求，被人刷满的话当天推送会失败。被拒绝的请求不会访问数据库，也不会发出任何通知，所以最坏结果是当天收不到推送。
- **APNs 密钥**：代码里的苹果推送密钥是 Bark 作者公开的，所有自建 Bark 服务器共用，这是 Bark 的设计。谁拿到某台手机的 device token，都可以用自己的服务器给它推送。device token 存在你的 D1 数据库里，所以要保护好 Cloudflare 账号。
- **仓库是否公开**：仓库里没有任何秘密，公开也不会泄露凭据。建议设成 Private，少暴露一点信息。

## 测试

```
npm test
```

`test/security.test.js` 覆盖了上面每一条规则。改 `security.js` 之前先加测试。
