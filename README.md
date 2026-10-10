# DSH Sudo

The only maintained and installable package is [`sudo-plugin/`](sudo-plugin/). Do not install the former experimental root-level `dsh-sudo-review` prototype; it used shell-string execution and has been removed.

## Current package

- Host entry: [`sudo-plugin/index.js`](sudo-plugin/index.js)
- Web password card: [`sudo-plugin/client.js`](sudo-plugin/client.js)
- Bundle patch: [`sudo-plugin/cordis.patch.yml`](sudo-plugin/cordis.patch.yml)
- Security model and sudoers TTL configuration: [`sudo-plugin/README.md`](sudo-plugin/README.md)
- Tests: `sudo-plugin/tests/`

Every `sudo_execute` invocation requires its own Harness approval. Passwords are entered in the masked tool card, sent through a same-origin authenticated Host route, and used only for the approved command; the plugin does not persist them. The OS sudo timestamp, configured through sudoers `timestamp_timeout`, controls how long subsequent calls can avoid another password prompt.

Run the package tests from `sudo-plugin/`:

```sh
node --check index.js
node --check client.js
node --test tests/*.test.js
```
