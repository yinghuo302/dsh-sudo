import React, { useEffect, useState } from 'react';

export const name = 'dsh-sudo-review-client';
export const inject = ['slots'];

const ENDPOINT = '/api/dsh-sudo/secret';

function parseArguments(block) {
  const raw = block && typeof block.argsRaw === 'string' ? block.argsRaw : '';
  try {
    const value = JSON.parse(raw);
    return value && typeof value === 'object' ? value : {};
  } catch {
    return {};
  }
}

function SudoCommandCard(props) {
  const block = props.block || {};
  const callId = props.callId || block.callId;
  const running = typeof block.argsRaw === 'string';
  const args = parseArguments(block);
  const [state, setState] = useState(running ? 'checking' : 'finished');
  const [password, setPassword] = useState('');
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!running || !callId) {
      setState('finished');
      setPassword('');
      return undefined;
    }
    let stopped = false;
    let requestInFlight = false;
    const poll = async () => {
      if (requestInFlight || stopped) return;
      requestInFlight = true;
      try {
        const response = await fetch(`${ENDPOINT}?callId=${encodeURIComponent(callId)}`, {
          method: 'GET', credentials: 'same-origin', cache: 'no-store',
          headers: { 'cache-control': 'no-cache' }
        });
        if (stopped) return;
        if (response.status === 404) {
          setState('closed');
          setPassword('');
          return;
        }
        if (!response.ok) return;
        const value = await response.json();
        if (!stopped) setState(value.state || 'closed');
      } catch {
        if (!stopped) setMessage('与本机 DSH Host 的安全通道暂时不可用。');
      } finally {
        requestInFlight = false;
      }
    };
    poll();
    const timer = setInterval(poll, 800);
    return () => {
      stopped = true;
      clearInterval(timer);
      setPassword('');
    };
  }, [callId, running]);

  useEffect(() => {
    if (!running || state !== 'password') setPassword('');
  }, [running, state]);

  const submit = async (event) => {
    event.preventDefault();
    if (busy || state !== 'password' || !callId || !password) return;
    const secretBytes = new TextEncoder().encode(password);
    setPassword('');
    setMessage('');
    setBusy(true);
    try {
      const response = await fetch(`${ENDPOINT}?callId=${encodeURIComponent(callId)}`, {
        method: 'POST', credentials: 'same-origin', cache: 'no-store',
        headers: { 'content-type': 'application/octet-stream', 'cache-control': 'no-store' },
        body: secretBytes
      });
      if (!response.ok) {
        let detail = 'Host 拒绝了本次密码提交。';
        try { detail = (await response.json()).error || detail; } catch {}
        setMessage(detail);
      } else {
        setState('submitted');
        setMessage('密码已一次性提交；不会在会话中显示。');
      }
    } catch {
      setMessage('提交失败；请勿将密码粘贴到聊天消息或工具参数中。');
    } finally {
      secretBytes.fill(0);
      setBusy(false);
    }
  };

  const command = typeof args.command === 'string' ? args.command : '(命令参数不可读)';
  let prompt;
  if (state === 'approval') prompt = '等待你审核本次命令。批准后才会要求输入密码。';
  else if (state === 'password') prompt = '命令已获本次人工批准。请在下方遮蔽输入框中输入 sudo 密码。';
  else if (state === 'submitted' || state === 'receiving') prompt = '密码已提交，Host 正在执行或等待结果。';
  else if (state === 'closed') prompt = '请求已关闭、取消或超时。';
  else if (state === 'finished') prompt = '命令调用已结束。';
  else prompt = '等待 Host 准备本次请求…';

  return React.createElement('section', { className: 'dsh-sudo-card', style: { padding: 12, border: '1px solid var(--border-color, #888)', borderRadius: 8, marginTop: 8 } },
    React.createElement('strong', null, 'sudo_command — 每次调用均需人工审核'),
    React.createElement('pre', { style: { whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: '8px 0' } }, command),
    React.createElement('p', { role: 'status' }, prompt),
    state === 'password' ? React.createElement('form', { onSubmit: submit },
      React.createElement('label', { htmlFor: `sudo-password-${callId}` }, 'sudo 密码'),
      React.createElement('input', {
        id: `sudo-password-${callId}`,
        type: 'password',
        autoComplete: 'current-password',
        autoCapitalize: 'none',
        spellCheck: false,
        value: password,
        onChange: (event) => setPassword(event.target.value),
        disabled: busy,
        style: { display: 'block', width: '100%', margin: '6px 0', padding: 8 }
      }),
      React.createElement('button', { type: 'submit', disabled: busy || !password }, busy ? '提交中…' : '仅为本次命令提交密码')
    ) : null,
    message ? React.createElement('p', { role: 'status' }, message) : null,
    React.createElement('small', null, '密码不作为模型工具参数或聊天消息发送；仅通过当前页面的同源临时请求发送给 Host。')
  );
}

export function apply(ctx) {
  ctx.slots.inject('tool.call.toolview', () => ctx.slots.register({
    name: 'tool.call.toolview',
    key: 'sudo_command'
  }, SudoCommandCard));
}
