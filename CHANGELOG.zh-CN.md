# 更新日志

<!-- 维护规则：每次 commit 前在本文件与英文版 CHANGELOG.md 的最顶部开放分组中各追加一条条目，两份内容一一对应。
     每条条目必须是 Markdown 列表项：- yyyy-MM-dd [tag] 概括。
     每条用一两句话概括"改了什么、对使用者的直接影响"，不展开实现细节（细节写进 commit message）。
     本文件条目一律中文；英文版条目一律英文。tag 取值 feat | bug | refactor | docs，按变更实质归类。
     条目按发布版本分组（## v0.x.y 对应 git tag），已发布小节冻结；下一版未定稿时写入 ## v0.5.7。
     完整规则见 AGENTS.md 与 CHANGELOG.md 头部注释。 -->

## latest

- 2026-12-28 [docs] 同步更新中英文 README、使用与架构文档、配置示例及 `xho-remote-ops` skill 以对齐 v0.5.12 行为（含 Windows 支持、默认配置值与 `deploy.sh` 拼写修复）。

## v0.5.12

- 2026-12-22 [bug] 修复 `russh` 100% CPU 忙转、重复拉起多个 `cli_spawned` 守护进程、reverse proxy 每 10 秒重连风暴及 `/dev/ptmx` 句柄泄漏问题：升级 `russh 0.66` 并引入可取消握手、互斥实例/启动锁、结构化信号关闭与单 FD 本地 PTY 回收。
- 2026-12-22 [feat] 补齐 Windows OpenSSH 目标与原生 Windows 宿主支持：支持 PowerShell/cmd 方言与自动识别、`user@host:C:\...` 及相对路径复制、ConPTY Job Object 进程树回收、Windows 无回显/VT 终端、带令牌鉴权的本地 TCP IPC 以及所有者 SDDL 权限保护。
- 2026-12-22 [bug] 加固 CLI、配置与安全路径：`xho host add/remove` 改用 `toml_edit` 且不再泄露 `OPENAI_API_KEY`，修复 `xho cp` 在 macOS `/tmp` 下失败与上传确认死锁，全子命令支持 `--output=json` NDJSON 输出，并校验零时长与未知配置项。
- 2026-12-22 [refactor] 模块化重构守护进程、本地会话与 jumpserver 引擎，CI 跨平台启用完整测试与 `-D warnings`，并移除全局 clippy 抑制项。
- 2026-12-08 [bug] 修复 `xho exec` 输出非预期 `bash: cannot set terminal process group` 警告与多层 shell 包装（默认 `ssh.tty` 改为 `false`），并将代理审查提前至远端执行前，同步修复会话传输、连接池死锁与配置热重载问题。
- 2026-12-08 [bug] 清单目标现在有可用的主机 key 信任流程（新增 `[ssh] host_key_policy`，默认 `ask`：确认一次指纹后自动记录），拒绝以退出码 126 给出确切的信任命令，不再误报为可重试的传输错误。
- 2026-12-08 [feat] 新增 `xho host trust <目标>`：查看或记录目标的 SSH 主机 key（`--fingerprint` 固定指纹、`--replace` 在确认密钥变更后重新信任），经网关与 reverse proxy 同样可用。

## v0.5.11

- 2026-12-03 [bug] jumpserver 资产匹配在精确 IP 没有唯一结果时改为按主机名唯一匹配兜底，不再直接失败。
- 2026-12-03 [bug] 修复正向 `xhod` 网关与 reverse proxy 之间 `list_servers` 无限递归回环导致 `xho ls` 超时的问题。
- 2026-11-19 [refactor] CI 现在会发布短期 Linux release 二进制 artifact，服务器升级无需本机交叉编译。
- 2026-11-18 [bug] 补齐 jumpserver 主机密钥路径、下载 symlink 防护、有界 session 事件队列、RPC 错误类型和本地输出完整排空。
- 2026-11-18 [bug] 按调用方认证类型限制控制面 RPC，拒绝不安全的复制路径与 shell 名称，并校验出站 SSH 主机密钥。
- 2026-11-18 [bug] SSH 代理建立会话失败时会报错并关闭通道，支持连接超时和 Ctrl+C 取消，不再无限挂起。
- 2026-10-09 [bug] jumpserver 目标不在堡垒机资产列表时立即以 "no matching assets" resolution 错误失败（退出码 127），不再空等连接超时后误报 shell 输出超时

## v0.5.10

- 2026-09-15 [refactor] release CI 去掉 QEMU/cross 与容器内编译，docker 镜像改为在原生 amd64/arm64 runner 上直接组装预编译 musl 二进制——docker 阶段从一个多小时缩短到一分钟以内
- 2026-09-14 [feat] Windows ARM64 构建：release 新增 `aarch64-pc-windows-msvc` zip 包（与 x64 并列），Git Bash 下 `deploy.sh` 自动识别 ARM64 Windows
- 2026-09-07 [bug] exec `--` 模式下含空格或元字符的命令名不再被包裹 shell 重新解释为代码，而是作为单个字面量词执行；纯命令名的 alias 展开保持不变
- 2026-09-07 [bug] 零配置时的默认审计日志路径（`~/.xho/audit.jsonl`）现在会正确展开 tilde，不再在 daemon 工作目录下创建字面量的 `~` 目录
- 2026-09-07 [docs] 补充文档说明 exec 的两种命令模式（引号包裹的 shell 代码串 vs `--` 后的字面量参数）以及哪些网关类型支持 --shell/--no-shell

## v0.5.9

- 2026-09-14 [feat] Windows 原生支持：xho 客户端与 xhod 守护进程可在 Windows 上原生运行——本地 `_self` 会话使用 ConPTY，CLI↔daemon 控制通道改用 TCP 回环锁文件，路径/权限/mtime 处理与操作系统无关；网关路由、透明代理、文件复制与 Unix 行为一致
- 2026-09-14 [feat] Windows 发布打包：tag CI 现在会构建 `x86_64-pc-windows-msvc` zip 包（与各平台 tarball 一起发布），Git Bash 下 `deploy.sh --local` 自动识别 Windows、下载 zip 并安装 `xho.exe`/`xdhod.exe` 到 `~/.bin`

## v0.5.8

- 2026-09-01 [bug] 修复 2222 透明代理在持续交互输出（vim、top）下永久冻结的问题；会话不再卡死，网关死链快速失败而非无限挂起

## v0.5.7

- 2026-08-28 [bug] 隧道会话不再因客户端关闭 stdin 侧而提前结束：tunnel 驱动在上行结束后继续排空远端输出与退出状态，管道式 exec（-i）能拿到全部输出而不是空结果。
- 2026-08-28 [bug] 修复会话流式传输的最后一个互冻路径：direct SSH 驱动的通道写与读原先共用一个 select，远端程序停止读 stdin 而输出又未被消费时两个方向可能同时永久停摆（表现为 2222 代理 shell 在大输出后冻结，如 git log）；现在 direct 驱动读写各自独立任务，exec/交互/sftp 的 stdin 转发同样移入独立任务。
- 2026-08-28 [feat] 新增 `[reverse_proxy] workdir` 配置：daemon 本机会话（透明代理 shell、`xho exec`）从该目录启动，未配置时默认为 home 目录而非 daemon 的 cwd。
- 2026-08-27 [docs] 刷新文档、配置示例与 agent 协作约定以匹配当前行为。
- 2026-08-27 [docs] 将发布清单从 AGENTS.md 抽离为独立的 `xho-release` skill。

## v0.5.6

- 2026-08-27 [docs] 变更日志条目全部精简为简短概括，并拆分为中英文双份（`CHANGELOG.md` / `CHANGELOG.zh-CN.md`），README 各自链接对应语言版本；AGENTS.md 改为纯英文，并同步刷新自带 skill 与 README 以符合当前行为（`cp --resume`、scp 式目录目的地、jumpserver base64 传输）。
- 2026-08-27 [bug] 修复 jumpserver 路径下 `xho cp` 上传到目录目的地（如 `host:/tmp`）永久卡死的问题——目录目的地现按 scp 语义解析到目录内部，中继卡住或远端接收进程死亡时约 60 秒内快速失败并保留部分文件供 `--resume` 续传。
- 2026-08-27 [feat] 新增 `xho cp --resume/-c` 断点续传：单文件上传/下载中断后重跑同一命令即可从断点继续；以源文件 size/mtime 加部分数据完整 sha256 做校验，源发生变化则自动从头重传。
- 2026-08-27 [bug] jumpserver 文件传输不再中途卡死：堡垒机内容审计会楔住结构化裸二进制流，shell copy 载荷改为全部走换行分行的 base64；远端依赖降为 coreutils/busybox 的 `base64`/`head`/`tail`。
- 2026-08-26 [bug] CLI 不再掩盖复制失败：进度条显示真实字节数而非直接跳 100%，超时报错透出 daemon 的原始信息，失败的下载会清理残留的截断文件。
- 2026-08-25 [bug] 从根上消除隧道会话冻结：TargetSession 拆分为独立的 writer/stream 两半、每个方向各一个任务，流控背压不再造成两端死锁；同时移除早前的 30 秒发送超时变通方案。
- 2026-08-25 [bug] 修复经 xhod 网关的 2222 透明代理交互会话偶发永久冻死：跨流有界发送与读循环共用同一个 select，输出突发时相互死锁。
- 2026-08-24 [docs] 变更日志改为按版本分组的 Markdown 列表项渲染；AGENTS.md 相应更新约定。

## v0.5.5

- 2026-08-21 [bug] 反向代理隧道应用配置的 SSH keepalive，休眠或切换网络后的半开连接能在约 90 秒内检出，节点自动重新注册。
- 2026-08-17 [bug] 修复流式操作（`exec -i`、`cp`）偶发卡死与 stdin 丢失：控制与 stdin 统一承载在一条有序 channel 上；卡死的会话不再泄漏连接池租约。
- 2026-08-07 [refactor] 用 `-y/--yes`（自动确认审查提示）替换已无作用的 `--non-interactive` 标志。
- 2026-08-06 [refactor] 将 AI 命令审查与审计日志统一进单一 oversight 模块；cp 接入可配 allowlist/blocklist 的审查，所有机器操作写入 JSON-Lines 审计记录。
- 2026-08-06 [bug] `list_servers` 跳过没有 LIST 能力的网关（如 jumpserver 堡垒机），不再把不支持的后端返回给客户端。
