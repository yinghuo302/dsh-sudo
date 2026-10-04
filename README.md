# dsh-sudo-review

An installable DSH plugin bundle for **DeepSeek Harness 0.1.5-rc3 Web profiles**. It registers `sudo_command` and a Web tool-call card with a masked, one-use password field.

This package follows the bundle/patch installation route described in [Discussion #961](https://github.com/deepseek-ai/deepseek-harness/discussions/961): a package manifest advertises its profile patch, and the patch inserts the plugin row. The implementation uses the rc3 Host services for tool registration, approval, subprocess management, and the Web route, plus the rc3 browser Slot API for the masked prompt.

## Behavior

1. The model supplies only a command and optional working directory; there is no password argument in the model-visible tool schema.
2. The Host asks the DSH approval service to approve that exact command on every invocation. No approval means no password request and no execution.
3. After approval, the UI shows a password field on the `sudo_command` tool card. The user enters the password directly there, never into chat or tool arguments.
4. The browser sends the password bytes once to the same-origin Host endpoint. The Host only accepts the body for a live, already-approved call that is currently waiting for a password.
5. The Host pipes the password plus newline to `sudo -S -p ''`; it does not put the password in argv or the environment. Password buffers are cleared after handoff and on error/cancellation/timeout. Passwords are not returned in tool output.

The command itself runs as `/bin/sh -c <command>` through sudo. Review the full command before approving; root commands are not sandboxed by this plugin.

## Install (Web profile)

Requirements: DSH `0.1.5-rc3`, Node.js version supported by that release, pnpm available on `PATH`, and a Web profile that provides Host `webServer`, `approval`, and `subprocess` services and the client tool-call Slot.

From the directory containing this package:

```sh
dsh plugin --profile web add file:$(pwd)
```

Or supply the absolute package path directly:

```sh
dsh plugin --profile web add file:/absolute/path/to/dsh-sudo
```

The package's `dsh.bundle.patch` inserts the Host plugin row and its `dsh.client` manifest loads `client.js` in Web profiles. Restart the profile after installation so the composition and browser module roster reload. Then start/open a session and verify `sudo_command` appears in the tool list.

For local patch-only development without package installation, apply `cordis.patch.yml` using `dsh --profile web --patch ./cordis.patch.yml ...` from a profile that already resolves this package on Node's module path. The patch references `dsh-sudo-review` by package name, so an uninstalled directory must first be linked into the profile's `node_modules`.

## Use

Ask the agent to run a command requiring sudo. For each call:

- inspect the command and explicitly allow or reject it in DSH's approval UI;
- only after approval, enter the sudo password in the masked field on the matching tool card;
- never paste the password in the conversation, a prompt, a tool argument, or the command itself.

If the password field does not appear, do not pass a password by another route. Check that the Web client plugin was loaded and the Host route is active. A five-minute password-entry timeout fails closed. Stop/cancel the call to discard the pending request.

## Uninstall

```sh
dsh plugin --profile web remove dsh-sudo-review
```

Restart the profile to apply the changed composition and unload the client module. Uninstalling removes the DSH tool and route; it does not change system sudoers configuration or revoke OS credentials.

## Security boundaries and caveats

- Password is absent from the model tool schema, chat content, approval reason, process argv, environment, and tool result.
- Host keeps a one-use in-memory request keyed by the active DSH Tool call ID. A same-origin request is accepted only after that call is approved and while it waits for the password. There is no credential persistence or cross-call password reuse.
- The Web transport necessarily carries password bytes between the browser and local Host. The plugin handler does not log request bodies and returns only `{accepted:true}`. A same-origin XSS, browser extension, devtools/network capture, compromised Host, or instrumented HTTP middleware can still observe in-flight secrets; no browser-based password prompt can defend against a compromised page/runtime. Use DSH only on a trusted local Web origin.
- The input is kept in component memory only, then cleared from UI state and its encoded byte array after submit/unmount. JavaScript strings cannot be reliably zeroized by the language runtime; the Host minimizes retention and zeroes mutable Buffer copies.
- This is per-command *approval*, not a permanent authorization. DSH approval policy must allow interactive asks; a policy that rejects or cannot answer the request fails closed.
- Passwords containing NUL, CR, or LF are refused. Empty values and values above 4096 bytes are refused. Incorrect sudo passwords cause sudo to fail; no retry/reuse is attempted.
- Output is bounded to 64 KiB per stream during collection and 16 KiB per stream in the result.
- The `cwd` defaults to `exec.agent.session.header.cwd` when present, otherwise `/`.
- This bundle is intended for rc3 Web sessions. Headless profile use is unsupported because it has no browser masked-password card/route client. The plugin never falls back to a logged password argument.

## Repair: `Cannot read properties of undefined (reading 'prepare')`

The earlier bundle manifest mistakenly declared `@deepseek-ai/dsh-tools` both as a peer and a regular dependency. That can install a second physical tools package inside the plugin/profile closure. `ToolRuntime` stores its scheduler under a module-local Symbol in affected builds; duplicated evaluation can make the consumer look up a different Symbol and fail at `.prepare` before any command runs.

The current manifest keeps `@deepseek-ai/dsh-tools` as an **exact-version peer only** (`0.1.5-rc.3`), so the plugin must share the profile/runtime copy. If this error happened with a previously installed build:

1. Stop the running Web process completely and update the plugin source/package to this revision. A UI reload or disabling the row alone does not remove an already installed package tree.
2. Remove the old bundle and add it again so pnpm regenerates peer links:

   ```sh
   dsh plugin --profile web remove dsh-sudo-review
   dsh plugin --profile web add file:/absolute/path/to/dsh-sudo
   ```

3. Check for a duplicate core package in the profile and plugin installation trees. Compare physical paths and versions before removing anything:

   ```sh
   realpath "$DSH_HOME/profiles/web/node_modules/@deepseek-ai/dsh-tools"
   node -p "require('$DSH_HOME/profiles/web/node_modules/@deepseek-ai/dsh-tools/package.json').version"
   ```

   If the profile path is a private copy and differs from the runtime installation's `@deepseek-ai/dsh-tools`, repair the dependency graph with the package manager/plugin manager. Do not delete an installation-owned copy blindly; remove only the duplicate introduced by the profile/plugin dependency closure, then reinstall and restart DSH.

4. Start a new session after restart. A session that already recorded `tool/call` and then crashed may lack its matching `tool/result`; do not keep using that damaged session or hand-edit its log.

This package-level change addresses duplicate `dsh-tools` caused by this plugin. It cannot fix an upstream DSH source/lib mixed-resolution bug, a different plugin that bundles `dsh-tools`, or an HMR reload that leaves an old runtime alive. The linked report's source-launch and global-symbol fixes require an upstream Harness change; if the crash persists after removing this plugin's duplicate, use the matching upstream fix/release and report the duplicate module paths/versions to the Harness maintainers.

## Development checks

```sh
node --check index.js
node --check client.js
node -e "JSON.parse(require('node:fs').readFileSync('package.json', 'utf8'))"
```

These checks establish syntax/manifest validity only. Perform runtime testing on a disposable Web profile and a harmless command first. Test rejection, cancellation, timeout, wrong password, and successful sudo separately; never test with a real secret until you have verified it does not occur in session logs or tool-call events.
