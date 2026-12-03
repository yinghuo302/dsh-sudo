window.__ModuleLoader__.load({
  id: '@local/dsh-sudo-approval',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const ENDPOINT = '/api/dsh-sudo/secret-v2'
    const styles = {
      input: { boxSizing: 'border-box', width: '100%', minHeight: 36, padding: '8px 10px', color: 'var(--dsw-alias-label-primary)', background: 'var(--dsw-alias-bg-base)', border: '1px solid var(--dsw-alias-border-l1)', borderRadius: 8, font: 'inherit' },
      button: { minHeight: 34, padding: '7px 12px', borderRadius: 8, color: 'var(--dsw-alias-label-primary)', background: 'var(--dsw-alias-bg-layer-2)', border: '1px solid var(--dsw-alias-border-l2)', font: 'inherit' },
      rejectButton: { minHeight: 34, padding: '7px 12px', borderRadius: 8, color: 'var(--dsw-alias-label-secondary)', background: 'transparent', border: '1px solid var(--dsw-alias-border-l1)', font: 'inherit' },
    }

    function parseArgs(raw) {
      try { return JSON.parse(typeof raw === 'string' ? raw : '') } catch { return {} }
    }

    function SudoCallView(props) {
      const phase = props.phase
      const block = props.block || {}
      const callId = props.callId || block.callId
      const argsRaw = phase === 'result' ? block.call?.argsRaw : phase === 'start' ? block.argsRaw : ''
      const args = parseArgs(argsRaw)
      const active = phase === 'start' && typeof callId === 'string'
      const [stage, setStage] = React.useState(active ? 'checking' : 'closed')
      const [password, setPassword] = React.useState('')
      const [message, setMessage] = React.useState('')
      const [busy, setBusy] = React.useState(false)
      const [riskReview, setRiskReview] = React.useState(null)

      React.useEffect(() => {
        if (!active || !callId) {
          setStage('closed')
          setPassword('')
          setRiskReview(null)
          return undefined
        }
        let stopped = false
        let inFlight = false
        const poll = async () => {
          if (stopped || inFlight) return
          inFlight = true
          try {
            const response = await window.fetch(`${ENDPOINT}?callId=${encodeURIComponent(callId)}`, {
              method: 'GET', credentials: 'same-origin', cache: 'no-store',
              headers: { 'cache-control': 'no-cache' },
            })
            if (stopped) return
            if (response.status === 404) { setStage('closed'); setPassword(''); return }
            if (!response.ok) { setMessage('无法连接已认证的 Host 通道。'); return }
            const result = await response.json()
            if (!stopped) {
              setStage(result.state || 'closed')
              setRiskReview(result.riskReview ?? null)
              setMessage((previous) => previous === '无法连接已认证的 Host 通道。' || previous === 'Host 安全通道暂时不可用。' ? '' : previous)
            }
          } catch {
            if (!stopped) setMessage('Host 安全通道暂时不可用。')
          } finally {
            inFlight = false
          }
        }
        poll()
        const interval = window.setInterval(poll, 600)
        return () => { stopped = true; window.clearInterval(interval); setPassword('') }
      }, [active, callId])

      React.useEffect(() => {
        if (stage !== 'password') setPassword('')
      }, [stage])

      async function submit(event) {
        event.preventDefault()
        if (!active || busy || stage !== 'password' || !password) return
        const bytes = new TextEncoder().encode(password)
        setPassword('')
        setMessage('')
        setBusy(true)
        try {
          const response = await window.fetch(`${ENDPOINT}?callId=${encodeURIComponent(callId)}`, {
            method: 'POST', credentials: 'same-origin', cache: 'no-store',
            headers: { 'content-type': 'application/octet-stream', 'cache-control': 'no-store' },
            body: bytes,
          })
          if (!response.ok) setMessage('Host 未接受本次密码提交。')
          else { setStage('submitted'); setMessage('密码已一次性提交，未写入聊天或工具参数。') }
        } catch {
          setMessage('密码提交失败。请勿将密码粘贴到聊天或工具参数中。')
        } finally {
          bytes.fill(0)
          setBusy(false)
        }
      }

      async function rejectExecution() {
        if (!active || busy || stage !== 'password') return
        setPassword('')
        setMessage('')
        setBusy(true)
        try {
          const response = await window.fetch(`${ENDPOINT}?callId=${encodeURIComponent(callId)}`, {
            method: 'DELETE', credentials: 'same-origin', cache: 'no-store',
            headers: { 'cache-control': 'no-store' },
          })
          if (!response.ok) setMessage('Host 未接受拒绝请求；当前命令状态可能已变化。')
          else {
            setStage('closed')
            setMessage('已拒绝执行；本次命令未运行。')
          }
        } catch {
          setMessage('拒绝请求未能送达 Host。请检查连接状态。')
        } finally {
          setBusy(false)
        }
      }

      let status = '准备本次 sudo 认证…'
      if (stage === 'reviewing') status = '正在使用当前会话模型审查命令风险…'
      else if (stage === 'checking') status = '准备本次命令的 sudo 认证…'
      else if (stage === 'password') status = '请输入本次命令的 sudo 密码，或点击“拒绝执行”。每条命令都需要重新输入。'
      else if (stage === 'receiving' || stage === 'submitted') status = '密码已一次性提交，正在执行命令。'
      else if (stage === 'executing') status = '命令正在执行。'
      else if (stage === 'closed') status = phase === 'result' ? '命令调用已结束。' : '请求已关闭、取消或超时。'

      const command = Array.isArray(args.command) ? args.command.join(' ') : '(参数不可用)'
      const description = typeof args.description === 'string' ? args.description : '(缺少命令作用说明)'
      const riskLabel = riskReview?.risk === 'low' ? '低风险' : riskReview?.risk === 'medium' ? '中风险' : riskReview?.risk === 'high' ? '高风险' : ''
      return h('section', { style: { padding: 12, border: '1px solid var(--dsw-alias-border-l1)', borderRadius: 8, marginTop: 8, color: 'var(--dsw-alias-label-primary)' } },
        h('strong', null, 'sudo_execute · 密码卡确认本次命令'),
        h('pre', { style: { whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: '8px 0' } }, command),
        h('p', { style: { whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: '6px 0' } }, h('strong', null, '命令作用：'), description),
        h('p', { role: 'status' }, status),
        riskReview?.status === 'approved' ? h('p', { role: 'status', style: { whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: '6px 0', color: 'var(--dsw-alias-label-secondary)' } }, `LLM 风险评审：${riskLabel}。${riskReview.reason}`) : null,
        active && stage === 'password' ? h('form', { onSubmit: submit },
          h('label', { htmlFor: `sudo-password-${callId}` }, 'sudo 密码'),
          h('input', {
            id: `sudo-password-${callId}`, type: 'password', autoComplete: 'current-password', autoCapitalize: 'none', spellCheck: false,
            value: password, onChange: (event) => setPassword(event.target.value), disabled: busy, style: { ...styles.input, display: 'block', margin: '6px 0' },
          }),
          h('div', { style: { display: 'flex', gap: 8, marginTop: 8, flexWrap: 'wrap' } },
            h('button', { type: 'submit', disabled: busy || !password, style: styles.button }, busy ? '提交中…' : '输入密码并执行'),
            h('button', { type: 'button', onClick: rejectExecution, disabled: busy, style: styles.rejectButton }, '拒绝执行'),
          ),
        ) : null,
        message ? h('p', { role: 'status' }, message) : null,
      )
    }

    const PACKAGE = '@local/dsh-sudo-approval'
    const ENTRY = 'dsh-sudo-approval'
    const SETTINGS_NS = 'sudo.settings'
    const DEFAULT_INLINE_OUTPUT_BYTES = 64 * 1024
    const DEFAULT_MAX_OUTPUT_FILE_BYTES = 20 * 1024 * 1024
    const DEFAULT_PASSWORD_WAIT_MS = 3 * 60 * 1000
    const en = {
      title: 'Sudo settings',
      summary: 'Configure LLM command risk review and sudo output limits.',
      inlineLabel: 'Inline output limit (KiB)',
      inlineHint: 'Combined stdout and stderr. Range: 1–1,024 KiB. Default: 64 KiB.',
      fileLabel: 'Attachment limit per stream (KiB)',
      fileHint: 'Applied separately to stdout and stderr. Range: 64–102,400 KiB. Must be at least the inline limit. Default: 20,480 KiB.',
      passwordWaitLabel: 'Password entry timeout (seconds)',
      passwordWaitHint: '0 waits indefinitely; otherwise use 0.001–86,400 seconds. Cancellation and rejection still stop the request.',
      riskReviewLabel: 'LLM command risk review',
      riskReviewHint: 'Uses the active session model. The command, description, and working directory are sent to that provider; high-risk, denied, or failed reviews block sudo. This is a heuristic and the password is still required.',
      enabled: 'Enabled',
      disabled: 'Disabled',
      save: 'Save settings',
      saved: 'Settings saved.',
      saveFailed: 'Could not save the settings. Check that this profile allows configuration changes.',
      invalid: 'Enter values in the displayed ranges, with byte and millisecond precision; the attachment limit must be at least the inline limit.',
      saving: 'Saving…',
      loading: 'Loading this plugin’s settings…',
      unavailable: 'Settings are unavailable in this connection.',
      readOnly: 'This profile does not allow configuration changes.',
    }
    const zh = {
      title: 'sudo 设置',
      summary: '配置 LLM 命令风险审查和 sudo 输出限制。',
      inlineLabel: '内联输出上限（KiB）',
      inlineHint: 'stdout 与 stderr 合计。范围：1–1,024 KiB。默认：64 KiB。',
      fileLabel: '每个输出流的附件上限（KiB）',
      fileHint: '分别限制 stdout 和 stderr。范围：64–102,400 KiB，且必须不小于内联上限。默认：20,480 KiB。',
      passwordWaitLabel: '密码输入超时时间（秒）',
      passwordWaitHint: '设为 0 表示永不超时；否则范围为 0.001–86,400 秒。取消或拒绝仍可结束请求。',
      riskReviewLabel: '启用 LLM 命令风险审查',
      riskReviewHint: '使用当前会话模型审查命令。命令参数、作用说明和工作目录会发送给该模型提供方；高风险、拒绝或审查失败都会阻止 sudo。此审查是启发式判断，仍需输入密码确认。',
      enabled: '已启用',
      disabled: '已关闭',
      save: '保存设置',
      saved: '设置已保存。',
      saveFailed: '无法保存设置，请检查当前 profile 是否允许修改配置。',
      invalid: '请输入范围内的数值，精确到字节和毫秒；附件上限必须不小于内联上限。',
      saving: '正在保存…',
      loading: '正在加载插件设置…',
      unavailable: '当前连接无法读取插件设置。',
      readOnly: '当前 profile 不允许修改配置。',
    }
    const fieldStyle = {
      boxSizing: 'border-box', width: '100%', minHeight: 38, padding: '8px 10px',
      color: 'var(--dsw-alias-label-primary)', background: 'var(--dsw-alias-bg-base)',
      border: '1px solid var(--dsw-alias-border-l1)', borderRadius: 8, font: 'inherit',
    }
    const actionStyle = (disabled) => ({
      minHeight: 36, padding: '7px 14px', borderRadius: 8, cursor: disabled ? 'not-allowed' : 'pointer',
      color: 'var(--dsw-alias-label-primary)', background: 'var(--dsw-alias-bg-layer-2)',
      border: '1px solid var(--dsw-alias-border-l2)', font: 'inherit', opacity: disabled ? 0.55 : 1,
    })

    function SudoSettingsPage(props) {
      const t = props.t || ((key) => key)
      const form = props.form
      const state = form?.state
      const values = state?.value || {}
      const [inlineValue, setInlineValue] = React.useState(String((values.maxInlineOutputBytes ?? DEFAULT_INLINE_OUTPUT_BYTES) / 1024))
      const [fileValue, setFileValue] = React.useState(String((values.maxOutputFileBytes ?? DEFAULT_MAX_OUTPUT_FILE_BYTES) / 1024))
      const [passwordWaitValue, setPasswordWaitValue] = React.useState(String((values.passwordWaitMs ?? DEFAULT_PASSWORD_WAIT_MS) / 1000))
      const [riskReviewEnabled, setRiskReviewEnabled] = React.useState(values.llmRiskReviewEnabled !== false)
      const [saving, setSaving] = React.useState(false)
      const [message, setMessage] = React.useState('')
      const [error, setError] = React.useState(false)

      React.useEffect(() => {
        if (state?.status !== 'ready') return
        setInlineValue(String((values.maxInlineOutputBytes ?? DEFAULT_INLINE_OUTPUT_BYTES) / 1024))
        setFileValue(String((values.maxOutputFileBytes ?? DEFAULT_MAX_OUTPUT_FILE_BYTES) / 1024))
        setPasswordWaitValue(String((values.passwordWaitMs ?? DEFAULT_PASSWORD_WAIT_MS) / 1000))
      }, [state?.status, values.maxInlineOutputBytes, values.maxOutputFileBytes, values.passwordWaitMs])
      React.useEffect(() => {
        if (state?.status === 'ready') setRiskReviewEnabled(values.llmRiskReviewEnabled !== false)
      }, [state?.status, values.llmRiskReviewEnabled])

      if (props.view === 'summary') return t('summary')
      if (!form || state?.status === 'unavailable') return h('p', { role: 'status' }, t('unavailable'))
      if (state?.status !== 'ready') return h('p', { role: 'status' }, t('loading'))

      const toBaseUnits = (text, factor) => {
        if (text.trim() === '') return NaN
        const scaled = Number(text) * factor
        const rounded = Math.round(scaled)
        return Number.isFinite(scaled) && Math.abs(scaled - rounded) < 1e-7 ? rounded : NaN
      }
      const inlineBytes = toBaseUnits(inlineValue, 1024)
      const fileBytes = toBaseUnits(fileValue, 1024)
      const passwordWaitMs = toBaseUnits(passwordWaitValue, 1000)
      const valid = passwordWaitValue.trim() !== '' && Number.isInteger(passwordWaitMs) && passwordWaitMs >= 0 && passwordWaitMs <= 86400000
        && inlineValue.trim() !== '' && Number.isInteger(inlineBytes) && inlineBytes >= 1024 && inlineBytes <= 1024 * 1024
        && fileValue.trim() !== '' && Number.isInteger(fileBytes) && fileBytes >= 64 * 1024 && fileBytes <= 100 * 1024 * 1024
        && fileBytes >= inlineBytes
      const writable = state.writable === true && Number.isInteger(state.revision)
      async function save() {
        setMessage('')
        setError(false)
        if (!valid) { setMessage('invalid'); setError(true); return }
        if (!writable) { setMessage('readOnly'); setError(true); return }
        setSaving(true)
        try {
          const accepted = await form.mutate([
            { op: 'set', path: ['maxInlineOutputBytes'], value: inlineBytes },
            { op: 'set', path: ['maxOutputFileBytes'], value: fileBytes },
            { op: 'set', path: ['passwordWaitMs'], value: passwordWaitMs },
          ], state.revision)
          setMessage(accepted ? 'saved' : 'saveFailed')
          setError(!accepted)
        } catch {
          setMessage('saveFailed')
          setError(true)
        } finally {
          setSaving(false)
        }
      }
      async function toggleRiskReview() {
        if (!writable || saving) return
        const previous = riskReviewEnabled
        const next = !previous
        setRiskReviewEnabled(next)
        setMessage('')
        setError(false)
        setSaving(true)
        try {
          const accepted = await form.mutate([{ op: 'set', path: ['llmRiskReviewEnabled'], value: next }], state.revision)
          if (!accepted) { setRiskReviewEnabled(previous); setMessage('saveFailed'); setError(true) }
        } catch {
          setRiskReviewEnabled(previous)
          setMessage('saveFailed')
          setError(true)
        } finally {
          setSaving(false)
        }
      }
      const disabled = !writable || saving || !valid
      const reviewToggleDisabled = !writable || saving
      const field = (id, labelKey, hintKey, value, setValue, min, max) => h('div', { style: { display: 'grid', gap: 6 } },
        h('label', { htmlFor: id, style: { fontWeight: 600 } }, t(labelKey)),
        h('input', {
          id, type: 'number', inputMode: 'decimal', min, max, step: 'any', value,
          disabled: !writable || saving,
          onChange: (event) => { setValue(event.target.value); setMessage('') },
          style: fieldStyle,
        }),
        h('small', { style: { color: 'var(--dsw-alias-label-secondary)', lineHeight: 1.5 } }, t(hintKey)))
      const riskReviewToggle = h('div', { style: { display: 'grid', gap: 6 } },
        h('div', { style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12 } },
          h('span', { id: 'sudo-llm-risk-review-label', style: { fontWeight: 600 } }, t('riskReviewLabel')),
          h('button', {
            id: 'sudo-llm-risk-review', type: 'button', role: 'switch',
            'aria-checked': riskReviewEnabled, 'aria-labelledby': 'sudo-llm-risk-review-label',
            'aria-describedby': 'sudo-llm-risk-review-hint', disabled: reviewToggleDisabled,
            onClick: toggleRiskReview,
            style: actionStyle(reviewToggleDisabled),
          }, riskReviewEnabled ? t('enabled') : t('disabled'))),
        h('small', { id: 'sudo-llm-risk-review-hint', style: { color: 'var(--dsw-alias-label-secondary)', lineHeight: 1.5 } }, t('riskReviewHint')))

      return h('section', { style: { display: 'grid', gap: 16, maxWidth: 680, padding: '8px 0', color: 'var(--dsw-alias-label-primary)' } },
        h('div', { style: { display: 'grid', gap: 6 } },
          h('h2', { style: { margin: 0, fontSize: 20 } }, t('title')),
          h('p', { style: { margin: 0, color: 'var(--dsw-alias-label-secondary)', lineHeight: 1.5 } }, t('summary'))),
        field('sudo-inline-output-bytes', 'inlineLabel', 'inlineHint', inlineValue, setInlineValue, 1, 1024),
        field('sudo-output-file-bytes', 'fileLabel', 'fileHint', fileValue, setFileValue, 64, 100 * 1024),
        field('sudo-password-wait-ms', 'passwordWaitLabel', 'passwordWaitHint', passwordWaitValue, setPasswordWaitValue, 0, 86400),
        riskReviewToggle,
        !valid ? h('p', { role: 'alert', style: { margin: 0, color: 'var(--dsw-alias-state-error-primary)' } }, t('invalid')) : null,
        !writable ? h('p', { role: 'status', style: { margin: 0, color: 'var(--dsw-alias-label-secondary)' } }, t('readOnly')) : null,
        h('div', { style: { display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' } },
          h('button', { type: 'button', disabled, onClick: save, style: actionStyle(disabled) }, saving ? t('saving') : t('save')),
          message ? h('span', {
            role: error ? 'alert' : 'status',
            style: { color: error ? 'var(--dsw-alias-state-error-primary)' : 'var(--dsw-alias-state-success-primary)' },
          }, t(message)) : null))
    }

    function apply(ctx) {
      const t = ctx.locale.bind(SETTINGS_NS)
      ctx.effect(() => ctx.locale.register(SETTINGS_NS, { en, zh }), 'sudo-approval: output-limit locale')
      ctx.effect(() => ctx.slots.inject('tool.call.toolview', () => ctx.slots.register({
        name: 'tool.call.toolview', key: 'sudo_execute',
      }, SudoCallView)), 'sudo-approval: transient password prompt')
      ctx.effect(() => ctx.slots.inject('plugins.row.config', () => ctx.slots.register({
        name: 'plugins.row.config', key: `${PACKAGE}#${ENTRY}`, locale: SETTINGS_NS,
      }, SudoSettingsPage)), 'sudo-approval: output-limit settings page')
      return { t }
    }
    return { inject: ['slots', 'locale'], apply }
  },
})
