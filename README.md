# agy-wechat

**一句话：把 Antigravity CLI 装进微信聊天框——手机发消息就能指挥 AI 干活，长任务不会超时，跑完自己用微信叫你。**

---

## 先说合规（重要，请先读）

这个项目是**完全合规**的，两条底线都守住了：

1. **不碰、不改、不劫持 Google Antigravity CLI。**
   项目只是像你平时敲命令一样，去调用官方自带的 `agy` 命令行（`agy -p ...`），
   不注入、不反编译、不打补丁、不伪造官方客户端。

2. **不用任何微信外挂、破解、协议逆向工具。**
   走的是腾讯官方开放、OpenClaw 也在用的 **微信 iLink 机器人（openclaw-weixin）官方接口**。
   扫码登录用的是官方二维码接口，收发消息用的是官方 `sendmessage` / `getuploadurl` 接口。

> 说白了：AI 这边用官方的，微信这边也用官方的，中间这个 `bridge.py` 只负责"传话"。
> 使用前请自行确认符合腾讯/微信的服务条款与当地法律法规。

---

## 它是怎么跑起来的（一张图看懂）

```mermaid
flowchart LR
    U["📱 你的微信"] <-->|"官方 iLink 接口<br/>收消息 / 发消息"| B["bridge.py<br/>（传话中枢）"]
    B -->|"每个聊天单独排队<br/>串行执行不打架"| Q["🧵 串行队列<br/>（FIFO）"]
    Q -->|"调用官方命令"| A["🤖 agy CLI<br/>agy -p ..."]
    A --> J["⚙️ 后台长任务<br/>（慢慢跑也不怕）"]
    J -->|"跑完回调<br/>127.0.0.1 本地唤醒"| B
    B -->|"回调失败就直推兜底"| U
```

再直白点：

```
微信用户  ⇄  官方 iLink 服务器  ⇄  bridge.py  ⇄  官方 agy 命令行  ⇄  后台任务
                                      ↑
                        后台任务跑完 → 本地 127.0.0.1 回调 → 微信提醒你
```

---

## 三个杀手锏（大白话版）

- **独立扫码登录**：不用折腾一堆参数，终端里跑 `python3 bridge.py login`，出现二维码，微信扫一下就好了。登录状态自动存进 `config.json`。
- **串行队列，永不打架**：同一个聊天里你连发十条，它也是一条一条按顺序处理，不会两个任务抢一个会话、把上下文搅乱。
- **本地回调唤醒 + 直推兜底**：后台长任务跑完，会通过 `127.0.0.1` 的本地回调把 AI"叫醒"来总结结果；万一 AI 正忙或叫不醒，就直接把结果推到你微信，绝不让你干等。
- **官方 AES-128-ECB 媒体支持**：图片、文件、语音、视频，收和发都支持，加密方式完全按官方 `getuploadurl` 规范来（AES-128-ECB + PKCS#7），不是野路子。

---

## 三步上手（命令可直接复制）

### 第 1 步：下载并装依赖

```bash
git clone https://github.com/Zyw052/agy-wechat.git
cd agy-wechat

python3 -m venv .venv
. .venv/bin/activate
pip install aiohttp cryptography qrcode

# 复制配置模板（config.json 已被 .gitignore 忽略，不会误传）
cp config.example.json config.json
```

> 需要本机已经装好官方的 `agy` 命令。找不到时，可以在 `config.json` 里写 `"agy_bin": "/你的/路径/agy"`，或设置环境变量 `AGY_BIN`。

### 第 2 步：终端扫码登录

```bash
python3 bridge.py login
```

终端会打印一个二维码，用微信扫一下确认即可。登录成功后，token、机器人 ID 等会自动写进 `config.json`（其它设置保持不变）。

### 第 3 步：启动开聊（可选：白名单 + 开机自启）

```bash
python3 bridge.py
```

然后直接在微信里给这个机器人发消息就行。

**建议先设白名单**（只允许指定的人使用），编辑 `config.json`：

```json
{
  "whitelist": [
    "你的微信用户ID@im.wechat"
  ]
}
```

**想让它开机自动跑？** 项目自带 systemd 模板：

```bash
sudo cp deploy/agy-wechat.service.example /etc/systemd/system/agy-wechat.service
sudo systemctl daemon-reload
sudo systemctl enable --now agy-wechat.service
sudo systemctl status agy-wechat.service
```

---

## 静默自动压缩（空闲时自动收拾上下文）

聊天聊久了，`agy` 的会话上下文会越来越长。手动敲 `/compact` 能压缩，但容易忘。
bridge 现在会在**你不在聊天的时候**，悄悄帮你执行一次 `/compact`：

- **完全静默**：不会往微信里发任何"我要压缩了""压缩完成"之类的消息，只在服务日志里记一行。
- **只在空闲时动手**：默认要求已经闲置 `60` 秒、当前聊天队列为空、且 `agy` 没有正在跑任务，才会触发，绝不和你的消息抢资源。
- **看"涨了多少"而不是"总共多大"**：判断依据是**自上次压缩以来新增的字节数**（delta），不是文件总大小；压缩成功后会把基线更新到当前大小，所以只增不减的日志不会导致无限压缩循环。
- **两道触发条件（满足其一即可）**：距上次压缩累计了 `25` 轮对话，或 transcript 新增超过 `250 KB`。
- **防抖 + 熔断**：每次压缩后进入 `1800` 秒冷却；连续失败达到 `2` 次就自动暂停，等你手动 `/compact` 或 `/new` 后再恢复。

这几个数字都能改，写在 `config.json` 或环境变量里都行（不写就用默认值）：

| config.json | 环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `auto_compact_enabled` | `AGY_AUTO_COMPACT_ENABLED` | `true` | 总开关 |
| `auto_compact_turns` | `AGY_AUTO_COMPACT_TURNS` | `25` | 累计多少轮后触发 |
| `auto_compact_kb` | `AGY_AUTO_COMPACT_KB` | `250` | transcript 新增多少 KB 后触发 |
| `auto_compact_idle_sec` | `AGY_AUTO_COMPACT_IDLE_SEC` | `60` | 至少空闲多少秒 |
| `auto_compact_cooldown_sec` | `AGY_AUTO_COMPACT_COOLDOWN_SEC` | `1800` | 两次压缩之间的冷却秒数 |
| `auto_compact_max_failures` | `AGY_AUTO_COMPACT_MAX_FAILURES` | `2` | 连续失败几次后暂停 |

运行状态可以直接看 `/healthz` 返回里的 `auto_compact` 字段（是否启用、当前轮数、delta 字节、是否暂停等）。
手动发 `/compact` 或 `/new` 会清零计数、重置基线并解除暂停，你始终有最终控制权。

---

## 常见问题 FAQ

**Q1：怎么加白名单？**
打开 `config.json`，在 `whitelist` 数组里填上允许使用的微信用户 ID（形如 `xxxx@im.wechat`），保存后重启服务即可。留空数组表示不限制。

**Q2：提示 token 过期 / 返回 `-14` 怎么办？**
`-14` 表示登录态失效（token 过期或被顶掉）。程序会按官方行为暂停轮询约 1 小时。最简单的修复：重新跑一次

```bash
python3 bridge.py login
```

扫码登录后 token 会自动刷新，再启动即可。

**Q3：怎么确认服务活着？**

```bash
curl http://127.0.0.1:18799/healthz
```

返回正常就说明本地回调服务在线（端口默认 `18799`，可用 `AGY_CALLBACK_PORT` 改）。
这个回调服务**只绑定 `127.0.0.1`**，外网访问不到，安全。

---

## 目录里都有啥

| 文件 | 作用 |
| --- | --- |
| `bridge.py` | 核心：协议客户端、串行队列、斜杠命令、本地回调服务 |
| `login.py` | 快捷入口，等同于 `python3 bridge.py login` |
| `config.example.json` | 配置模板（复制成 `config.json` 再改） |
| `.env.example` | 环境变量模板（部署时参考） |
| `deploy/agy-wechat.service.example` | systemd 开机自启模板 |
| `tests/` | 队列、回调、协议、媒体等回归测试 |

跑测试：

```bash
python3 -m pytest -q
```

---

## 安全提醒

- `config.json`、`state.json`、`.env*`、`.callback_token` 都已写进 `.gitignore`，**永远不要**把机器人 token、微信用户 ID、回调 token 提交到仓库。
- 机器人 token 等于你账号的钥匙，请当成密码保管；怀疑泄露就重新 `python3 bridge.py login` 换一个。
- 本地回调只监听 `127.0.0.1`，请不要把它暴露到公网。

---

## 许可证

MIT License，仅供参考使用，不提供任何担保。
