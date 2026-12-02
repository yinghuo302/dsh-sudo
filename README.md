# DSH Sudo 认证插件

DeepSeek Harness 的 sudo 命令工具。每次调用要求命令说明、可选的 LLM 风险评审和重新输入 sudo 密码；密码卡片同时提供拒绝执行按钮，不再弹出单独的审批步骤。插件不会保存密码。

## 安装

在 Harness Plugin Manager 的安装输入框中使用 `github:yinghuo302/dsh-sudo`，或指定本地目录的绝对路径。插件本身是 JavaScript，不需要编译；`prepare` 仅检查 Host 和 Client 文件的语法。Git 安装时部分 pnpm / DSH 版本会要求批准运行该脚本；请先核实脚本，仅在信任来源时批准。pnpm 可能要求授权包含解析后提交哈希的完整 Git 依赖标识，仅批准包名可能不够；DSH 安装器是否支持该授权取决于版本。安装还需要能通过 HTTPS 访问 GitHub 仓库（私有仓库需要 Git 凭据），并从 npm registry 下载 `@deepseek-ai/schemastery`。安装失败时请保留 Plugin Manager 返回的完整错误、失败阶段和 DSH/pnpm 版本；不要分享令牌或密码。安装已有插件的新版本后按提示重启 Harness，刷新浏览器页面。

## 执行与授权

1. 模型以参数数组提交命令，并提供必填的 `description` 说明命令效果（最多 1,000 字符、不得包含秘密）；插件不调用 shell。密码卡会展示命令和说明。
2. 密码卡片是本次调用的用户确认入口；用户可以输入密码继续，也可以点击“拒绝执行”，不再单独弹出审批步骤。
3. 若 LLM 风险审查开关开启，Host 会把命令参数、说明和工作目录发送给当前会话所用的模型评审。低/中风险且模型允许时，密码卡显示风险等级和理由；高风险、模型拒绝或审查失败会阻止命令。密码仍不会发送给 LLM。
4. 通过审查后，Host 直接启动一次 `sudo -k -S -p '' -- ...`，由同一个 sudo 进程忽略已有时间戳、验证本次密码并执行命令；不做单独的 `sudo -v` 预检，也不依赖票据跨进程复用。
5. 密码通过同源、已认证的临时通道传给 Host，再通过 sudo stdin 用于本次调用；不会进入工具参数、聊天、会话记录或模型可见结果，也不会由插件持久化。正常要求密码的 sudoers 规则会先消费密码再执行命令；`NOPASSWD` 的例外见下方边界说明。

认证失败、用户拒绝、调用取消、密码输入超时或没有可用的已认证 Web 页面时，不会绕过保护执行命令。

命令的 stdout 与 stderr 字节数合计不超过 `maxInlineOutputBytes` 时，文本直接作为工具结果返回。超出该值时，stdout 和 stderr 分别作为 Harness 会话附件交付，**附件包含各自从第 0 字节开始的完整输出，不只是超出内联阈值的部分**；不会把大段内容继续塞进模型上下文。若某个流超过 `maxOutputFileBytes`，受文件上限约束只能交付保留的尾部，并在结果中明确标记 `outputTruncated`。附件存储不可用时，结果会标明文件交付失败。

## 每次调用重新认证

插件每次执行命令都会使用 `sudo -k` 忽略已有的系统凭证时间戳，并通过同一次 `sudo -S` 调用验证本次输入再运行命令。因此，已有时间戳和 `timestamp_timeout` 不会跳过插件密码卡片。

sudoers 的 `NOPASSWD` 或 `!authenticate` 规则仍由系统策略决定是否验证密码；它们可能让 sudo 跳过实际密码校验。若需要每次由 sudo 校验密码，请勿对这些命令配置 `NOPASSWD` / `!authenticate`。

## LLM 命令风险审查

「Plugins/插件 → `@local/dsh-sudo-approval` 配置」中的“启用 LLM 命令风险审查”默认开启。审查使用当前 Agent 会话的 provider/model 和 Harness `llm` 服务。低/中风险且 reviewer 返回 allow 时，结果会显示在密码卡和工具结果中；高风险或 reviewer 返回 deny 时命令不会执行。API 不可用、超时或响应格式无效时同样 fail-closed；关闭开关才会跳过审查，但每次密码输入仍然保留。

启用审查会把 `command`、`description` 和 `cwd` 发送给当前模型提供方，产生额外 API 请求和额度消耗；sudo 密码不发送给 LLM。不要在命令参数或说明中放密钥、密码等秘密。LLM 风险分类是启发式判断，可能误判；仍应阅读密码卡中的命令和风险说明，必要时点击“拒绝执行”。

## 插件设置

这些设置不包含密码。可在 Harness Web 的「Plugins/插件」页打开 `@local/dsh-sudo-approval` 配置页：LLM 审查开关点击后立即保存并作用于后续调用；密码等待时间与输出限制修改后点击“保存设置”。正在进行的调用使用开始时的设置。表单带有 revision 冲突保护：

- `sudoPath`：sudo 可执行文件，默认 `sudo`。
- `cwd`：默认工作目录；留空时使用 Host 进程的工作目录。
- `timeoutMs`：命令超时，1,000–300,000 毫秒，默认 120,000。
- `passwordWaitMs`：密码卡片等待时间，默认 180,000 毫秒；可设为 1–86,400,000 毫秒，设为 `0` 则不因插件计时而超时。取消调用、拒绝或插件卸载仍会结束等待；外部调用方的取消或超时也可能终止调用。这不是 sudo 授权有效期。
- `llmRiskReviewEnabled`：是否使用当前会话模型审查命令风险，默认 `true`。审查失败时不会执行命令；关闭后仍要求每次输入密码。
- `maxInlineOutputBytes`：stdout 与 stderr 合计的直接返回上限，1 KiB–1 MiB，默认 64 KiB。
- `maxOutputFileBytes`：超限后每个输出流的文件上限，64 KiB–100 MiB，默认 20 MiB；必须不小于 `maxInlineOutputBytes`。超过时只交付保留的尾部，并明确标记截断。

## 使用边界

- 每条命令都需要在密码卡片重新输入密码；卡片上的“拒绝执行”会在启动 sudo 前取消命令。系统 sudo 时间戳不会跳过插件密码提示。
- 插件不会限制 sudoers 允许的命令；应由系统管理员在 sudoers 中限制可用权限。对要求密码的命令不要配置 `NOPASSWD` / `!authenticate`：若系统跳过验证，目标进程可能继承 sudo 未消费的 stdin 数据。
- 密码只在浏览器与 Host 的临时认证流程以及 sudo stdin 中短暂存在。受感染的浏览器、恶意同源脚本或受感染的 Host 不在此插件的保护范围内。
- 运行密码提示需要已连接并通过 Harness 认证的 Web 页面。不要把密码输入聊天、命令参数或审批说明。

## 检查

在插件目录运行：

```sh
node --check index.js
node --check client.js
node --test tests/*.test.js
```
