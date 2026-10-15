# DSH Sudo 审批插件

DeepSeek Harness 的 sudo 命令工具。每次调用都需要单独的人工审批和重新输入 sudo 密码；插件不会保存密码。

## 安装

使用 Harness Plugin Manager 安装当前目录 `dsh-sudo/`。插件没有安装脚本。

## 执行与授权

1. 模型以参数数组提交命令；插件不调用 shell。
2. Harness 对每条 `sudo_execute` 调用单独请求人工审批。
3. 每次调用都会显示遮蔽密码输入框。Host 将密码交给一次性本地 helper；helper 先执行 `sudo -k -S -p '' -v` 强制校验，再在同一父进程下用 `sudo -n -- ...` 执行获批命令，目标命令的 stdin 不会收到密码。
4. 密码通过同源、已认证的临时通道传给 Host，再经本地管道用于一次认证；不会进入 helper 参数、聊天、会话记录或模型可见结果，也不会由插件持久化。

认证失败、审批拒绝、取消、密码输入超时或没有可用的已认证 Web 页面时，不会绕过保护执行命令。

命令的 stdout 与 stderr 字节数合计不超过 `maxInlineOutputBytes` 时，文本直接作为工具结果返回。超出该值时，stdout 和 stderr 分别作为 Harness 会话附件交付，**附件包含各自从第 0 字节开始的完整输出，不只是超出内联阈值的部分**；不会把大段内容继续塞进模型上下文。若某个流超过 `maxOutputFileBytes`，受文件上限约束只能交付保留的尾部，并在结果中明确标记 `outputTruncated`。附件存储不可用时，结果会标明文件交付失败。

## 每次调用重新认证

插件每次执行命令都会使用 `sudo -k` 忽略已有的系统凭证时间戳，并要求通过密码卡片重新认证。因此，sudoers 的 `timestamp_timeout` 不会改变插件的逐次密码要求；该设置仍按系统策略影响其他 sudo 调用。

## 插件设置

这些设置不包含密码。可在 Harness Web 的「Plugins/插件」页打开 `@local/dsh-sudo-approval` 对应条目的配置页，修改后点击“保存设置”；表单通过 Host 提供的配置表单保存到当前 profile，带有 revision 冲突保护并由 Loader 应用，无需重新安装：

- `sudoPath`：sudo 可执行文件，默认 `sudo`。
- `cwd`：默认工作目录；留空时使用 Host 进程的工作目录。
- `timeoutMs`：命令超时，1,000–300,000 毫秒，默认 120,000。
- `passwordWaitMs`：密码卡片等待时间，10,000–300,000 毫秒，默认 180,000。它只限制输入等待时间，不是 sudo 授权有效期。
- `maxInlineOutputBytes`：stdout 与 stderr 合计的直接返回上限，1 KiB–1 MiB，默认 64 KiB。
- `maxOutputFileBytes`：超限后每个输出流的文件上限，64 KiB–100 MiB，默认 20 MiB；必须不小于 `maxInlineOutputBytes`。超过时只交付保留的尾部，并明确标记截断。

## 使用边界

- 每条命令都需单独人工审批并重新输入密码；系统 sudo 时间戳不会跳过插件密码提示。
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
