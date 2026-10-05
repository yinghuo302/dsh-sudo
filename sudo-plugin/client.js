window.__ModuleLoader__.load({
  id: '@local/dsh-sudo-approval',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const PACKAGE = '@local/dsh-sudo-approval'
    const ENTRY = 'dsh-sudo-approval'
    const FIELD = 'sudoPasswordCiphertext'
    const PREFIX = 'dsh-sudo-fixed-v1'
    const FIELD_AAD = 'dsh-sudo-password-ciphertext:v1'
    const FIXED_AES_KEY_HEX = '69f4690e4c31e3d386d5fc1c4139adf4a6513bbabb3e5e9b4b00d1a170e98fa2'
    const NS = 'settings.sudoApproval'

    const en = {
      title: 'Sudo approval',
      summary: 'Configure the credential used by sudo commands.',
      password: 'Sudo password',
      passwordHint: 'The password is encrypted before it is saved and is never shown again.',
      sudoPath: 'Sudo executable',
      cwd: 'Default working directory',
      cwdHint: 'Leave blank to use the profile process working directory.',
      timeout: 'Command timeout (ms)',
      saveSettings: 'Save settings',
      settingsSaved: 'Settings saved.',
      settingsFailed: 'Settings could not be saved. Check the values and profile permissions.',
      invalidSettings: 'Use a non-empty executable, an absolute directory path, and a timeout from 1000 to 300000 ms.',
      savingSettings: 'Saving settings…',
      save: 'Save password',
      clear: 'Remove saved password',
      saving: 'Saving…',
      readOnly: 'This profile does not allow configuration changes.',
      emptyPassword: 'Enter a password before saving.',
      saveFailed: 'The encrypted password could not be saved. Check whether this profile is writable.',
      saveSuccess: 'Encrypted password saved.',
      clearSuccess: 'Saved password removed.',
      clearFailed: 'The saved password could not be removed.'
    }
    const zh = {
      title: 'sudo 审批',
      summary: '配置 sudo 命令使用的密码。',
      password: 'sudo 密码',
      passwordHint: '密码保存前会先加密；保存后不会再次显示。',
      sudoPath: 'sudo 可执行文件',
      cwd: '默认工作目录',
      cwdHint: '留空则使用 profile 进程当前工作目录。',
      timeout: '命令超时（毫秒）',
      saveSettings: '保存设置',
      settingsSaved: '设置已保存。',
      settingsFailed: '无法保存设置，请检查输入值和 profile 写入权限。',
      invalidSettings: '请填写可执行文件、绝对目录路径，并将超时设为 1000 到 300000 毫秒。',
      savingSettings: '正在保存设置…',
      save: '保存密码',
      clear: '删除已保存密码',
      saving: '保存中…',
      readOnly: '此 profile 不允许修改插件配置。',
      emptyPassword: '请输入密码后再保存。',
      saveFailed: '无法保存加密后的密码，请检查当前 profile 是否可写。',
      saveSuccess: '加密密码已保存。',
      clearSuccess: '已删除保存的密码。',
      clearFailed: '无法删除已保存的密码。'
    }
    const inputStyle = {
      boxSizing: 'border-box', width: '100%', minHeight: 36, padding: '8px 10px',
      color: 'var(--dsw-alias-label-primary)', background: 'var(--dsw-alias-bg-base)',
      border: '1px solid var(--dsw-alias-border-l1)', borderRadius: 8, font: 'inherit'
    }
    function buttonStyle(primary, disabled) {
      return {
        minHeight: 34, padding: '7px 12px', borderRadius: 8, font: 'inherit', cursor: disabled ? 'not-allowed' : 'pointer',
        color: primary ? 'var(--dsw-alias-label-primary)' : 'var(--dsw-alias-label-secondary)',
        background: primary ? 'var(--dsw-alias-bg-layer-2)' : 'transparent',
        border: `1px solid var(--dsw-alias-border-${primary ? 'l2' : 'l1'})`, opacity: disabled ? 0.55 : 1
      }
    }
    function hexBytes(hex) {
      const bytes = new Uint8Array(hex.length / 2)
      for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16)
      return bytes
    }
    function base64Url(bytes) {
      let binary = ''
      for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
      return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
    }
    async function encryptPassword(password) {
      const cryptoApi = globalThis.crypto
      if (!cryptoApi?.subtle || !cryptoApi.getRandomValues) throw new Error('Web Crypto unavailable')
      const key = await cryptoApi.subtle.importKey('raw', hexBytes(FIXED_AES_KEY_HEX), { name: 'AES-GCM' }, false, ['encrypt'])
      const iv = cryptoApi.getRandomValues(new Uint8Array(12))
      const ciphertext = await cryptoApi.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(FIELD_AAD), tagLength: 128 }, key, new TextEncoder().encode(password))
      return `${PREFIX}:${base64Url(iv)}:${base64Url(new Uint8Array(ciphertext))}`
    }

    function SudoSettingsPage(props) {
      const [password, setPassword] = React.useState('')
      const [saving, setSaving] = React.useState(false)
      const [message, setMessage] = React.useState('')
      const [sudoPath, setSudoPath] = React.useState(props.form?.state?.value?.sudoPath ?? 'sudo')
      const [cwd, setCwd] = React.useState(props.form?.state?.value?.cwd ?? '')
      const [timeoutMs, setTimeoutMs] = React.useState(String(props.form?.state?.value?.timeoutMs ?? 120000))
      const t = props.t
      const form = props.form
      const state = form?.state
      if (props.view === 'summary') return t('summary')
      const writable = state?.writable === true
      async function save() {
        if (!password) { setMessage('emptyPassword'); return }
        if (!form || !writable || state.revision === undefined) { setMessage('readOnly'); return }
        setSaving(true); setMessage('')
        try {
          const ciphertext = await encryptPassword(password)
          const accepted = await form.mutate([{ op: 'set', path: [FIELD], value: ciphertext }], state.revision)
          if (!accepted) throw new Error('profile write refused')
          setPassword(''); setMessage('saveSuccess')
        } catch {
          setMessage('saveFailed')
        } finally {
          setSaving(false)
        }
      }
      async function saveSettings() {
        const timeout = Number(timeoutMs)
        if (!sudoPath.trim() || (cwd && !cwd.startsWith('/')) || !Number.isInteger(timeout) || timeout < 1000 || timeout > 300000) {
          setMessage('invalidSettings'); return
        }
        if (!form || !writable || state.revision === undefined) { setMessage('readOnly'); return }
        setSaving(true); setMessage('')
        try {
          const ops = [
            { op: 'set', path: ['sudoPath'], value: sudoPath.trim() },
            cwd ? { op: 'set', path: ['cwd'], value: cwd } : { op: 'unset', path: ['cwd'] },
            { op: 'set', path: ['timeoutMs'], value: timeout },
          ]
          const accepted = await form.mutate(ops, state.revision)
          if (!accepted) throw new Error('profile write refused')
          setMessage('settingsSaved')
        } catch {
          setMessage('settingsFailed')
        } finally {
          setSaving(false)
        }
      }
      async function clear() {
        if (!form || !writable || state.revision === undefined) { setMessage('readOnly'); return }
        setSaving(true); setMessage('')
        try {
          const accepted = await form.mutate([{ op: 'unset', path: [FIELD] }], state.revision)
          if (!accepted) throw new Error('profile write refused')
          setMessage('clearSuccess')
        } catch {
          setMessage('clearFailed')
        } finally {
          setSaving(false)
        }
      }
      const error = ['emptyPassword', 'readOnly', 'saveFailed', 'clearFailed', 'settingsFailed', 'invalidSettings'].includes(message)
      return h('div', { style: { display: 'grid', gap: 16, maxWidth: 560, color: 'var(--dsw-alias-label-primary)' } },
        h('p', { style: { margin: 0, color: 'var(--dsw-alias-label-secondary)', lineHeight: 1.5 } }, t('summary')),
        h('label', { style: { display: 'grid', gap: 6, fontSize: 13 } },
          h('span', null, t('sudoPath')),
          h('input', { type: 'text', value: sudoPath, onChange: (event) => setSudoPath(event.target.value), style: inputStyle, disabled: saving })),
        h('label', { style: { display: 'grid', gap: 6, fontSize: 13 } },
          h('span', null, t('cwd')),
          h('input', { type: 'text', value: cwd, onChange: (event) => setCwd(event.target.value), placeholder: '/absolute/path', style: inputStyle, disabled: saving }),
          h('span', { style: { color: 'var(--dsw-alias-label-secondary)', fontSize: 12 } }, t('cwdHint'))),
        h('label', { style: { display: 'grid', gap: 6, fontSize: 13 } },
          h('span', null, t('timeout')),
          h('input', { type: 'number', min: 1000, max: 300000, step: 1, value: timeoutMs, onChange: (event) => setTimeoutMs(event.target.value), style: inputStyle, disabled: saving })),
        h('button', { type: 'button', disabled: saving || !writable, style: buttonStyle(true, saving || !writable), onClick: saveSettings }, saving ? t('savingSettings') : t('saveSettings')),
        h('label', { style: { display: 'grid', gap: 6, fontSize: 13 } },
          h('span', null, t('password')),
          h('input', { type: 'password', value: password, onChange: (event) => setPassword(event.target.value), autoComplete: 'new-password', style: inputStyle, disabled: saving }),
          h('span', { style: { color: 'var(--dsw-alias-label-secondary)', fontSize: 12 } }, t('passwordHint'))),
        !writable ? h('p', { style: { margin: 0, color: 'var(--dsw-alias-state-warn-primary)', fontSize: 13 } }, t('readOnly')) : null,
        h('div', { style: { display: 'flex', flexWrap: 'wrap', gap: 8 } },
          h('button', { type: 'button', disabled: saving || !password || !writable, style: buttonStyle(true, saving || !password || !writable), onClick: save }, saving ? t('saving') : t('save')),
          h('button', { type: 'button', disabled: saving || !writable, style: buttonStyle(false, saving || !writable), onClick: clear }, t('clear'))),
        message ? h('p', { role: error ? 'alert' : 'status', style: { margin: 0, color: error ? 'var(--dsw-alias-state-error-primary)' : 'var(--dsw-alias-state-success-primary)' } }, t(message)) : null)
    }

    const inject = ['slots', 'locale']
    function apply(ctx) {
      const t = ctx.locale.bind(NS)
      ctx.effect(() => ctx.locale.register(NS, { en, zh }), 'sudo-approval: settings locale')
      ctx.effect(() => ctx.slots.inject('plugins.row.config', () => ctx.slots.register({
        name: 'plugins.row.config',
        key: `${PACKAGE}#${ENTRY}`,
        locale: NS,
      }, SudoSettingsPage)), 'sudo-approval: encrypted password configuration')
      return { t }
    }
    return { inject, apply }
  }
})
