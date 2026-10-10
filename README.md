# DSH Sudo 审批插件

DeepSeek Harness 的 sudo 命令工具。每次调用都需要一次单独的人工审批；只有系统 sudo 凭证缓存尚未过期时，才会跳过密码输入。

## 安装

使用 Harness Plugin Manager 安装当前目录 `dsh-sudo/`。插件没有安装脚本。

## 执行与授权

1. 模型以参数数组提交命令；插件不调用 shell。
2. Harness 对每条 `sudo_execute` 调用单独请求人工审批。
3. Host 先用 `sudo -n -v` 检查操作系统的 sudo 时间戳。若仍有效，获批命令通过 `sudo -n -- ...` 执行。
4. 若时间戳不可用，工具卡片显示遮蔽密码输入框。密码通过同源、已认证的临时通道传给 Host，并仅用于本次获批命令：`sudo -S -p '' -- ...`。插件不保存密码，也不把密码放进工具参数、聊天、会话记录或模型可见结果。

认证失败、审批拒绝、取消、密码输入超时或没有可用的已认证 Web 页面时，不会绕过保护执行命令。

命令的 stdout 与 stderr 字节数合计不超过 `maxInlineOutputBytes` 时，文本直接作为工具结果返回。超出该值时，stdout 和 stderr 分别作为 Harness 会话附件交付，**附件包含各自从第 0 字节开始的完整输出，不只是超出内联阈值的部分**；不会把大段内容继续塞进模型上下文。若某个流超过 `maxOutputFileBytes`，受文件上限约束只能交付保留的尾部，并在结果中明确标记 `outputTruncated`。附件存储不可用时，结果会标明文件交付失败。

## 设置 sudo 授权有效期

凭证缓存由操作系统 sudo 管理，不由插件保存密码或自行延长授权。管理员可用 `visudo` 在 sudoers 中配置 `timestamp_timeout`。例如，以下全局设置会将空闲时间设为 5 分钟：

```sudoers
Defaults timestamp_timeout=5
```

如需限定到某个用户，请使用 sudoers 支持的用户级 Defaults 语法。将值设为 `0` 会要求每次重新认证。修改后请根据本机 sudo 版本和策略确认实际生效时间。

## 插件设置

这些设置不包含密码。可在 Harness Web 的「Plugins/插件」页打开 `@local/dsh-sudo-approval` 对应条目的配置页，修改后点击“保存设置”；表单通过 Host 提供的配置表单保存到当前 profile，带有 revision 冲突保护并由 Loader 应用，无需重新安装：

- `sudoPath`：sudo 可执行文件，默认 `sudo`。
- `cwd`：默认工作目录；留空时使用 Host 进程的工作目录。
- `timeoutMs`：命令超时，1,000–300,000 毫秒，默认 120,000。
- `passwordWaitMs`：密码卡片等待时间，10,000–300,000 毫秒，默认 180,000。它只限制输入等待时间，不是 sudo 授权有效期。
- `maxInlineOutputBytes`：stdout 与 stderr 合计的直接返回上限，1 KiB–1 MiB，默认 64 KiB。
- `maxOutputFileBytes`：超限后每个输出流的文件上限，64 KiB–100 MiB，默认 20 MiB；必须不小于 `maxInlineOutputBytes`。超过时只交付保留的尾部，并明确标记截断。

## 使用边界

- 即使系统 sudo 时间戳有效，每条命令仍需单独人工审批。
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
