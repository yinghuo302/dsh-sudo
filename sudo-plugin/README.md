# dsh-sudo-approval

DeepSeek Harness Host plugin for `0.2.0-rc.2`-compatible installs. Exposes one tool, `sudo_execute`, and asks for a separate Harness approval before every dispatch. A rejection, cancellation, unavailable approval path, or missing answerer fails closed. No shell is used: arguments are passed directly to `sudo`.

## Install

Install this bundle directory with the Harness Plugin Manager (or package and publish it). The bundle inserts one Host plugin row. It has no install scripts.

## Configuration

Open the sidebar **Plugins** page, select the installed `@local/dsh-sudo-approval` bundle, open the `dsh-sudo-approval` row, and choose **Configure**. The password field is write-only. The browser encrypts the password with AES-256-GCM before saving ciphertext in the plugin's volatile configuration; the plaintext is not sent to the Host or written to `cordis.patch.yml`.

Per your request, the AES key is embedded in both the Client and Host plugin code, so **this only protects the stored config from casual plaintext inspection; anyone who can read the plugin source can recover the key and decrypt it**. This is not protection from the same OS user, an agent with access to the plugin files, or a malicious plugin. A production secret should use an external secret manager with an independent key.

Other non-secret settings can be configured on the plugin row:

```yaml
- id: dsh-sudo-approval
  config:
    sudoPath: sudo
    cwd: /absolute/default/working/directory
    timeoutMs: 120000
```

The configuration page also exposes the sudo executable path, default working directory, and command timeout (1,000–300,000 ms). Leave the directory blank to use the profile process working directory. These settings are volatile profile configuration. The Host decrypts the saved ciphertext only when an approved command runs. If no password is configured, the plugin uses `sudo -n` (non-interactive; requires passwordless sudo). The password and key never enter argv or model-visible tool results.

## Approval and behavior

- Each `sudo_execute` call triggers the Harness `tools/pre-execute` `ask` decision, which uses the configured interactive approval flow and records the approval outcome with the session. Only a one-time approval proceeds.
- Approval covers the requested executable and exact argument array, not a reusable command grant.
- `sudo -S -p '' -- ...` receives a configured password through stdin; otherwise `sudo -n -- ...` is used.
- stdout/stderr are bounded to 256 KiB each. Use `cwd` only as an absolute path.
- This deliberately does not grant persistent approval or arbitrary shell-string execution.

The feature requires an interactive approval answerer to be connected. Headless sessions without one will deny execution.
