import { useState } from 'react';
import { api, explain } from './api';
import { useRemote, State } from './ui';
import type { Row } from './workbench';

export function ModelStatus({revision,changed}:{revision:number;changed:()=>void}) {
    const result=useRemote<Row>('/api/system/ai/channels',revision);
    const [busy,setBusy]=useState(false),[error,setError]=useState('');
    const enabled=result.data?.mode==='external';
    async function toggle() {
        setBusy(true);setError('');
        try {await api('/api/system/ai/mode',{method:'PUT',body:JSON.stringify({mode:enabled?'disabled':'external'})});changed();}
        catch(error){setError(explain(error));}finally{setBusy(false);}
    }
    return <section className="panel model-mode-panel"><State loading={result.loading} error={result.error}>{result.data&&<><div className="model-mode-summary"><div><p className="eyebrow">模型连接</p><h2>按分析用途配置模型</h2><p className="subtitle">配置源码审计与智能体分析使用的模型。保存配置不会发起模型请求。</p></div><div className="model-mode-control"><span className={'model-state '+(enabled?'enabled':'')}>{enabled?'模型调用已开启':'模型调用已停用'}</span><button type="button" className={enabled?'secondary':''} disabled={busy||result.loading} onClick={toggle}>{busy?'正在更新…':enabled?'停用模型调用':'开启模型调用'}</button></div></div>{result.data.external_enabled!==true&&<p className="notice">当前部署未允许外部模型请求。可以先保存配置，实际调用需由部署管理员开启。</p>}{error&&<p className="notice error" role="alert">{error}</p>}<p className="muted model-mode-note">此开关控制平台审计的模型调用，不控制独立渗透工作区。切换时保留已保存的配置。</p></>}</State></section>;
}
