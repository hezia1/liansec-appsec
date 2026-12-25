import { useState } from 'react';
import type { FormEvent } from 'react';
import { api, explain, post } from './api';
import { State, useRemote } from './ui';
import type { Row } from './workbench';

type Channel = 'source';
const channels = {
    source:{title:'源码审计与智能体分析',description:'用于源码安全审计和智能体分析的模型执行通道。',protocol:'Anthropic Messages',example:'https://gateway.example/anthropic',format:'填写服务商提供的 Anthropic 兼容基础地址，可包含网关前缀。末尾 /v1 会自动去除。',path:'/v1/messages',index:'01'},
};

export function ModelConnection({channel,after}:{channel:Channel;after:()=>void}) {
    const [revision,refresh]=useState(0),[notice,setNotice]=useState('');
    const result=useRemote<Row>('/api/system/ai/channels/'+channel,revision);
    const info=channels[channel];
    return <section className="panel model-channel" aria-label={info.title}><header className="model-channel-header"><span className="model-channel-number">{info.index}</span><div><h2>{info.title}</h2><p>{info.description}</p></div></header><div className="model-channel-body"><div className="model-channel-protocol"><span className="tag">{info.protocol}</span><span className="muted">接口密钥认证</span></div><State loading={result.loading} error={result.error}>{result.data&&<ConnectionForm key={JSON.stringify(result.data)} channel={channel} initial={result.data} saved={()=>{setNotice('配置已保存，未发起模型请求。');refresh(value=>value+1);after();}} editing={()=>setNotice('')}/>}</State>{notice&&<p className="notice success" role="status">{notice}</p>}</div></section>;
}

function ConnectionForm({channel,initial,saved,editing}:{channel:Channel;initial:Row;saved:()=>void;editing:()=>void}) {
    const info=channels[channel];
    const [endpoint,setEndpoint]=useState(String(initial.endpoint||'')),[model,setModel]=useState(String(initial.model||'')),[key,setKey]=useState('');
    const [busy,setBusy]=useState(''),[error,setError]=useState(''),[test,setTest]=useState<Row>();
    function edit(){editing();setError('');setTest(undefined);}
    async function submit(event:FormEvent) {
        event.preventDefault();setBusy('save');setError('');setTest(undefined);
        try {await api('/api/system/ai/channels/'+channel,{method:'PUT',body:JSON.stringify({endpoint:endpoint.trim(),model:model.trim(),...(key?{api_key:key}:{})})});setKey('');saved();}
        catch(error){setError(explain(error));}finally{setBusy('');}
    }
    async function probe() {
        setBusy('test');setError('');setTest(undefined);
        try {setTest(await post<Row>('/api/system/ai/channels/'+channel+'/probe',{}));}
        catch(error){setError(explain(error));}finally{setBusy('');}
    }
    return <><p className="model-channel-state">{initial.configured?'已保存基础配置，连接状态需单独测试。':'尚未完整配置此通道。'}</p>{initial.auth_type==='oauth'&&initial.configured!==true&&<p className="notice">此通道当前使用旧版 OAuth 设置；在这里保存接口密钥配置后会切换认证方式。</p>}<form className="model-channel-form" onSubmit={submit}><fieldset disabled={!!busy}><label>基础地址<input aria-label="基础地址" type="url" required maxLength={2048} autoComplete="off" placeholder={info.example} value={endpoint} onChange={event=>{setEndpoint(event.target.value);edit();}}/><small>{info.format}不要填写完整的 <code>{info.path}</code> 路径。</small></label><label>模型名称<input aria-label="模型名称" required maxLength={200} autoComplete="off" placeholder="填写服务商提供的完整模型 ID" value={model} onChange={event=>{setModel(event.target.value);edit();}}/><small>与该地址下可用的模型 ID 完全一致。</small></label><label>接口密钥<input aria-label="API Key" type="password" autoComplete="new-password" maxLength={4096} placeholder={initial.api_key_configured?'已保存；留空保留当前密钥':'首次配置请填写接口密钥'} value={key} onChange={event=>{setKey(event.target.value);edit();}}/><small>仅填写密钥本身，不包含 <code>Bearer</code> 前缀。{initial.api_key_configured?'密钥已保存，不会回显。':'此通道尚未保存密钥。'}</small></label><div className="model-address-example"><span>地址填写示例</span><code>{info.example}</code><small>系统会按 {info.protocol} 协议追加请求路径。</small></div><div className="model-channel-actions"><button disabled={!endpoint.trim()||!model.trim()}>{busy==='save'?'正在保存…':'保存此通道'}</button><button type="button" className="secondary" disabled={initial.configured!==true} onClick={probe}>{busy==='test'?'正在测试…':'测试已保存连接'}</button></div></fieldset></form><p className="muted model-test-note">连接测试只使用本通道已保存的配置，发送一次简短请求（最多 256 个输出 token），可能产生少量费用，不会自动重试。编辑后的内容请先保存。</p>{busy==='test'&&<p role="status">正在请求此通道的模型服务…</p>}{error&&<p className="notice error" role="alert">{error}</p>}{test&&<p className={'notice '+(test.ok?'success':'error')} role="status">{String(test.message||'连接测试未通过。')}</p>}</>;
}
