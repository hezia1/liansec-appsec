import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { apiStream, explain, post } from './api';
import { useIdentity } from './auth';
import { AssistantContext } from './assistant-context';
import { Heading, State, useRemote } from './ui';
import { Action, Detail, idOf, items, row, text, useRefresh } from './workbench';

export function Assistant() {
    const identity = useIdentity();
    const initial=new URLSearchParams(location.search);const requestedScope=initial.get('scope_type')||'general';
    const [scope, setScope] = useState(['general','scan','sca','vulnerability'].includes(requestedScope)?requestedScope:'general'); const [scopeId, setScopeId] = useState(initial.get('scope_id')||'');
    const [selected, select] = useState(''); const [revision, refresh] = useRefresh();
    const [creating,setCreating]=useState(false);
    const [message, setMessage] = useState(''); const [live, setLive] = useState('');
    const [events, setEvents] = useState<{type: string; payload: unknown}[]>([]);
    const [error, setError] = useState(''); const [busy, setBusy] = useState(false);
    const abort = useRef<AbortController | null>(null);
    const scopeQuery = new URLSearchParams({scope_type: scope}); if (scopeId) scopeQuery.set('scope_id', scopeId);
    const sessions = useRemote<unknown>('/api/chat/sessions?'+scopeQuery, revision);
    const messages = useRemote<unknown>(selected ? `/api/chat/sessions/${selected}/messages` : undefined, revision);
    useEffect(() => () => abort.current?.abort(), []);
    function changeScope(value: string) { abort.current?.abort(); setScope(value);setScopeId(''); select(''); setLive(''); setEvents([]); }
    async function create() {
        setCreating(true);setError('');
        try { const response = await post<{id: number}>('/api/chat/sessions',{scope_type:scope,scope_id:scope === 'general' ? null : scopeId}); select(String(response.id));setLive('');setEvents([]); refresh(); }
        catch(e) {setError(explain(e));}
        finally {setCreating(false);}
    }
    async function submit(event: FormEvent) {
        event.preventDefault(); if (!selected || !message.trim()) return;
        const controller = new AbortController(); abort.current = controller;
        setBusy(true); setError(''); setLive(''); setEvents([]);
        try {
            const response = await apiStream(`/api/chat/sessions/${selected}/turns`, {
                method: 'POST',
                body: JSON.stringify({ message: message.trim(), stream: true }),
                signal: controller.signal,
            });
            if (!response.body) throw new Error('服务未返回响应流');
            setMessage('');
            const reader=response.body.getReader(), decoder=new TextDecoder(); let buffer=''; let completed=false;
            function consume(block: string) {
                const lines=block.split('\n'); const type=lines.find(line=>line.startsWith('event:'))?.slice(6).trim() || 'message';
                const raw=lines.filter(line=>line.startsWith('data:')).map(line=>line.slice(5).trimStart()).join('\n');
                if (!raw) return; const payload=row(JSON.parse(raw));
                if(type==='message.delta') setLive(previous=>previous+String(payload.text ?? payload.delta ?? ''));
                if(type==='message.completed') setLive(String(payload.text ?? ''));
                if(type==='turn.completed') completed=true;
                if(type==='turn.failed') throw new Error(text(payload.error || 'AI 分析失败'));
                if(type.startsWith('tool.') || type==='turn.started') setEvents(previous=>[...previous,{type,payload}]);
            }
            while(true) {const {value,done}=await reader.read();buffer+=decoder.decode(value,{stream:!done});buffer=buffer.replace(/\r\n/g,'\n');let index;while((index=buffer.indexOf('\n\n'))>=0){consume(buffer.slice(0,index));buffer=buffer.slice(index+2);}if(done)break;}
            if(buffer.trim())consume(buffer);
            if(!completed)throw new Error('响应流提前结束，请检查本轮记录后重试。');
        } catch(e) {setError(e instanceof Error && e.name==='AbortError' ? '已停止接收本轮响应。' : e instanceof Error ? e.message : explain(e));}
        finally {if(abort.current===controller){setBusy(false);abort.current=null;refresh();}}
    }
    return <><Heading eyebrow="AI ASSISTANT" title="AI 安全助手">围绕项目、扫描与漏洞开展持续分析，保留会话和工具执行记录。</Heading><div className="chat-layout"><section className="panel chat-sessions"><div className="panel-title"><h2>会话</h2></div><label>分析范围<select aria-label="分析范围" disabled={busy||creating} value={scope} onChange={e=>changeScope(e.target.value)}><option value="general">通用</option><option value="scan">扫描</option><option value="sca">软件供应链</option><option value="vulnerability">漏洞台账</option></select></label><AssistantContext key={scope} scope={scope} value={scopeId} disabled={busy||creating} change={value=>{setScopeId(value);select('');setLive('');setEvents([]);setError('');}}/><button disabled={busy || creating || !identity.canWrite('ai_assistant') || (scope!=='general'&&!scopeId)} onClick={create}>{creating?'正在创建…':'＋ 新建会话'}</button><State loading={sessions.loading} error={sessions.error}><nav aria-label="分析会话">{items(sessions.data).map(value=><button key={idOf(value)} disabled={busy} className={selected===idOf(value)?'session selected':'session'} onClick={()=>{select(idOf(value));setScopeId(String(value.scope_id||''));setLive('');setEvents([]);setError('');}}>{text(value.title)}</button>)}</nav></State></section><section className="panel chat-thread"><div className="panel-title"><h2>{text(items(sessions.data).find(value=>idOf(value)===selected)?.title||'分析对话')}</h2>{selected && !busy && identity.canWrite('ai_assistant') && <div className="actions"><Action title="重命名" method="PATCH" path={`/api/chat/sessions/${selected}`} after={refresh}/><Action title="删除会话" danger method="DELETE" path={`/api/chat/sessions/${selected}`} after={()=>{select('');refresh();}}/></div>}</div>{selected ? <><p className="muted">{scope==='general'?'通用分析':scope==='sca'?'供应链上下文':scope==='vulnerability'?'漏洞台账上下文':scope==='scan'?'扫描上下文':'动态验证上下文'}{scopeId?' · '+scopeId:''}。停止接收会断开当前响应流，请读取会话历史确认执行结果。</p><State loading={messages.loading} error={messages.error}><div className="chat-messages" aria-live="polite">{items(messages.data).map(value=><article className={'message '+text(value.role)} key={idOf(value)}><strong>{value.role==='user'?'你':'砺安助手'}</strong><div className="pre-wrap">{text(value.content)}</div>{(value.tool_calls!=null||value.action_results!=null) && <details><summary>工具调用</summary><Detail value={value.tool_calls}/><Detail value={value.action_results}/></details>}</article>)}{(busy||!!error) && live && <article className="message assistant"><strong>砺安助手</strong><div className="pre-wrap">{live}</div></article>}</div></State>{events.length>0 && <details open><summary>本轮工具与执行事件（{events.length}）</summary>{events.map((event,index)=><div key={index}><strong>{event.type}</strong><Detail value={event.payload}/></div>)}</details>}{error && <div className="notice error" role="alert">{error}</div>}<form className="chat-composer" onSubmit={submit}><label className="sr-only" htmlFor="chat-message">输入分析问题</label><textarea id="chat-message" placeholder="描述你希望分析的问题…" value={message} onChange={e=>setMessage(e.target.value)} required disabled={busy || creating || !identity.canWrite('ai_assistant')}/><div className="actions">{busy ? <button type="button" className="secondary" onClick={()=>abort.current?.abort()}>停止接收</button> : <button disabled={!message.trim() || !identity.canWrite('ai_assistant')}>发送</button>}</div></form></> : <div className="state"><h3>开始一次有上下文的安全分析</h3><p>新建会话或选择左侧已有会话。</p>{error && <p className="notice error" role="alert">{error}</p>}</div>}</section></div></>;
}
