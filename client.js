window.__ModuleLoader__.load({
  id: '@local/dsh-sudo-approval',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const ENDPOINT = '/api/dsh-sudo/secret-v2'
    const styles = {
      input: { boxSizing: 'border-box', width: '100%', minHeight: 36, padding: '8px 10px', color: 'var(--dsw-alias-label-primary)', background: 'var(--dsw-alias-bg-base)', border: '1px solid var(--dsw-alias-border-l1)', borderRadius: 8, font: 'inherit' },
      button: { minHeight: 34, padding: '7px 12px', borderRadius: 8, color: 'var(--dsw-alias-label-primary)', background: 'var(--dsw-alias-bg-layer-2)', border: '1px solid var(--dsw-alias-border-l2)', font: 'inherit' },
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

      React.useEffect(() => {
        if (!active || !callId) {
          setStage('closed')
          setPassword('')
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
            if (!stopped) setStage(result.state || 'closed')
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

      let status = '等待 sudo 状态…'
      if (stage === 'checking') status = '检查操作系统的 sudo 认证缓存…'
      else if (stage === 'password') status = '认证已过期。请输入 sudo 密码以续期系统自己的短时凭证。'
      else if (stage === 'receiving' || stage === 'submitted') status = '密码已一次性提交，正在执行命令。'
      else if (stage === 'executing') status = '命令正在执行。'
      else if (stage === 'closed') status = phase === 'result' ? '命令调用已结束。' : '请求已关闭、取消或超时。'

      const command = Array.isArray(args.command) ? args.command.join(' ') : '(参数不可用)'
      return h('section', { style: { padding: 12, border: '1px solid var(--dsw-alias-border-l1)', borderRadius: 8, marginTop: 8, color: 'var(--dsw-alias-label-primary)' } },
        h('strong', null, 'sudo_execute · 每次命令单独审批'),
        h('pre', { style: { whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: '8px 0' } }, command),
        h('p', { role: 'status' }, status),
        active && stage === 'password' ? h('form', { onSubmit: submit },
          h('label', { htmlFor: `sudo-password-${callId}` }, 'sudo 密码'),
          h('input', {
            id: `sudo-password-${callId}`, type: 'password', autoComplete: 'current-password', autoCapitalize: 'none', spellCheck: false,
            value: password, onChange: (event) => setPassword(event.target.value), disabled: busy, style: { ...styles.input, display: 'block', margin: '6px 0' },
          }),
          h('button', { type: 'submit', disabled: busy || !password, style: styles.button }, busy ? '提交中…' : '仅用于本次 sudo 认证'),
        ) : null,
        message ? h('p', { role: 'status' }, message) : null,
        h('small', null, '密码仅经同源、已认证的页面通道提交给 Host；插件不保存密码。缓存有效期由系统 sudoers 的 timestamp_timeout 控制。'),
      )
    }

    function apply(ctx) {
      ctx.effect(() => ctx.slots.inject('tool.call.toolview', () => ctx.slots.register({
        name: 'tool.call.toolview', key: 'sudo_execute',
      }, SudoCallView)), 'sudo-approval: transient password prompt')
    }
    return { inject: ['slots'], apply }
  },
})
