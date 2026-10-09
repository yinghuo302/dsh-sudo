# dsh-sudo-approval

DeepSeek Harness Host plugin for Web profiles. It exposes `sudo_execute`; every invocation requires a separate, one-time Harness approval. The sudo password is never a tool argument, plugin setting, `cordis.patch.yml` value, session question, or model-visible result.

## Security design

1. The tool call is held for Harness approval before execution. The approval record contains the requested command, never the password.
2. The Host first runs `sudo -n -v`. If the operating system already has a valid sudo timestamp, no password prompt is shown.
3. Otherwise, the tool-call card displays a masked password field. The page submits bytes through a same-origin request to a Host route protected by Harness connection admission. The route accepts data only for the exact pending tool call and only while it is awaiting a password.
4. The Host uses the secret once on the actual approved command with `sudo -S -p '' -- ...`, clears its buffers on completion/failure, and uses `sudo -n -- ...` only when an OS sudo ticket was already valid. It does not run a separate password-check command: some sudo setups do not share a freshly created timestamp between distinct subprocesses, which can otherwise reject a valid password before the command runs. The plugin does not cache or persist the password. No shell is used; the tool takes an argv array.
5. The sudo timestamp is owned by the OS, not by DSH. Configure `timestamp_timeout` in sudoers to choose the credential-cache lifetime. For example, a system administrator can use `Defaults timestamp_timeout=5` for five minutes (or scope it to the intended user). Use `visudo` to edit sudoers and verify the policy for your sudo version. The plugin cannot safely override this OS policy.

The card's password-entry timeout defaults to three minutes and is only the maximum wait for the user to enter a password; it is not the sudo authorization lifetime. Cancellation, rejected approval, expired prompt, invalid password, disconnected/unauthenticated UI, or OS policy denying the command fails closed. A password is not shown in tool output or stored in the session log. As with any password typed into a browser, a compromised browser or malicious same-origin script is outside this plugin's protection boundary.

## Configuration

No password field exists. The optional volatile settings are non-secret:

```yaml
- id: dsh-sudo-approval
  config:
    sudoPath: sudo
    cwd: /absolute/default/working/directory
    timeoutMs: 120000
    passwordWaitMs: 180000
```

`timeoutMs` is the command timeout (1,000–300,000 ms); `passwordWaitMs` is the masked-input wait limit (10,000–300,000 ms). An empty `cwd` uses the profile process working directory. The sudoers timestamp lifetime is configured separately by the OS administrator.

## Limits

- Every command still needs its own human approval, even while the OS timestamp remains valid.
- This plugin does not establish which commands sudoers permits: configure OS policy to restrict root commands where appropriate.
- Do not put passwords in `command`, `cwd`, approval text, or chat. The password field is only for the DSH tool card.
- The Web Client is required for the password card. Without a connected authenticated page, password entry cannot complete and execution fails closed.
- stdout and stderr are bounded to 256 KiB each.

## Install

Install this bundle directory with the Harness Plugin Manager. The bundle has no install scripts.

## Legacy password cleanup

Version 2 removes the config key `sudoPasswordCiphertext` and the embedded fixed AES key. On first activation it asks the Host Config Editor to delete that obsolete override by key only, without reading or logging its value. If that migration fails, the Host logs a generic warning; remove the old key from the plugin's profile config before relying on the password-free setup. The ciphertext is unusable by v2 and should not be retained unnecessarily.
