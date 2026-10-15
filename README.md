# DSH Sudo 审批插件

DeepSeek Harness sudo 插件的稳定认证作用域实验版（分支 `experiment/persistent-sudo-auth-scope`）。每次调用仍需单独人工审批；每个 Agent 拥有独立的持久 sudo helper，密码只在该 Agent 的时间戳失效时输入，插件不保存密码。此分支尚未用于当前 profile。

## 安装

使用 Harness Plugin Manager 安装当前目录 `dsh-sudo/`。插件没有安装脚本。

## 执行与授权

1. 模型以参数数组提交命令；插件不调用 shell。
2. Harness 对每条 `sudo_execute` 调用单独请求人工审批。
3. Host 为每个 Agent 保留一个专属 helper 进程。helper 先检查 `sudo -n -v`；当前 Agent 没有有效时间戳时，工具卡片才显示密码输入，然后 helper 使用 `sudo -k -S -p '' -v` 校验密码，并在同一 helper 父进程下用 `sudo -n -- ...` 执行获批命令。目标命令的 stdin 不会收到密码。
4. 密码通过同源、已认证的临时通道传给 Host，再经本地二进制管道仅用于 `sudo -v`；不会进入命令参数、聊天、会话记录或模型可见结果，也不会由插件持久化。Agent 各自使用独立 helper，不共享 sudo 时间戳。

认证失败、审批拒绝、取消、密码输入超时或没有可用的已认证 Web 页面时，不会绕过保护执行命令。

命令的 stdout 与 stderr 字节数合计不超过 `maxInlineOutputBytes` 时，文本直接作为工具结果返回。超出该值时，stdout 和 stderr 分别作为 Harness 会话附件交付，**附件包含各自从第 0 字节开始的完整输出，不只是超出内联阈值的部分**；不会把大段内容继续塞进模型上下文。若某个流超过 `maxOutputFileBytes`，受文件上限约束只能交付保留的尾部，并在结果中明确标记 `outputTruncated`。附件存储不可用时，结果会标明文件交付失败。

## 稳定认证作用域实验

Linux `sudo` 在无 TTY 时通常按调用父进程区分时间戳；DSH 的一次性 subprocess runner 每次会换父进程，因此缓存无法跨工具调用复用。此分支按 Agent 懒启动专属 helper，并让 `sudo -n -v`、必要时的密码校验和实际命令都由同一 helper 创建。这样使用系统既有的短时 `timestamp_timeout`，不需要把 sudo 时间戳改成跨会话共享的 `global` 类型。新 Agent、helper 重启或时间戳过期后会再次要求输入密码；每条命令仍需要人工审批。

helper 使用直接 argv，不经过 shell；目标命令 stdin 与密码输入分离。每个 Agent 的 helper 在 Agent 释放或插件卸载时关闭。

Harness 也提供 owner-scoped 的 `ctx.terminals` 持久 PTY（内置持久 Bash 工具使用它）。本实验选择长期 helper 而不是复用 Web Terminal/PTY：这样能保持原有 argv 执行和 stdout/stderr 有界附件交付，不需要把命令拼成 shell 行；PTY 可作为后续备选，但会增加 shell 转义、TTY 输入与滚动缓冲适配。

**这是未安装到当前 profile 的实验分支**；在发布前仍需验证目标环境的 sudoers 时间戳策略、worker 生命周期与输出环形缓存。

## 插件设置

这些设置不包含密码。可在 Harness Web 的「Plugins/插件」页打开 `@local/dsh-sudo-approval` 对应条目的配置页，修改后点击“保存设置”；表单通过 Host 提供的配置表单保存到当前 profile，带有 revision 冲突保护并由 Loader 应用，无需重新安装：

- `sudoPath`：sudo 可执行文件，默认 `sudo`。
- `cwd`：默认工作目录；留空时使用 Host 进程的工作目录。
- `timeoutMs`：命令超时，1,000–300,000 毫秒，默认 120,000。
- `passwordWaitMs`：密码卡片等待时间，10,000–300,000 毫秒，默认 180,000。它只限制输入等待时间，不是 sudo 授权有效期。
- `maxInlineOutputBytes`：stdout 与 stderr 合计的直接返回上限，1 KiB–1 MiB，默认 64 KiB。
- `maxOutputFileBytes`：超限后每个输出流的文件上限，64 KiB–100 MiB，默认 20 MiB；必须不小于 `maxInlineOutputBytes`。超过时只交付保留的尾部，并明确标记截断。

## 使用边界

- 每条命令都需单独人工审批；仅同一 Agent 的有效 sudo 时间戳可跳过再次输入密码，Agent 之间不共享。
- 插件不会限制 sudoers 允许的命令；应由系统管理员在 sudoers 中限制可用权限。
- 密码只在浏览器与 Host 的临时认证流程以及 sudo stdin 中短暂存在。受感染的浏览器、恶意同源脚本或受感染的 Host 不在此插件的保护范围内。
- 运行密码提示需要已连接并通过 Harness 认证的 Web 页面。不要把密码输入聊天、命令参数或审批说明。

## 检查

在插件目录运行：

```sh
node --check index.js
node --check client.js
node --test tests/*.test.js
```
