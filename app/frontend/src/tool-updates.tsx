import { useEffect, useState } from 'react';
import { api, explain } from './api';
import { State, useRemote } from './ui';

type Group = 'data'|'engines';
type Settings = Record<Group, {enabled:boolean; interval_days:number}>;
type Progress = {status?:string; last_success?:number; next_due?:number; retry_at?:number; current_component?:string; errors?:Record<string,string>};
type UpdateStatus = {settings:Settings; updater_online:boolean; pending:Group[]; catalog:Record<string,{version:string; updated_at:number}>; data?:Progress; engines?:Progress};
const names:Record<Group,string>={data:'漏洞库与扫描规则',engines:'扫描引擎'};
const states:Record<string,string>={running:'正在更新',success:'更新成功',partial:'部分更新失败，保留对应旧版本',failed:'更新失败，保留旧版本'};
const date=(n?:number)=>n?new Date(n*1000).toLocaleString('zh-CN',{timeZone:'Asia/Shanghai'}):'暂无';

export function ToolUpdates(){
    const [revision,refresh]=useState(0), remote=useRemote<UpdateStatus>('/api/tools/updates',revision);
    const [form,setForm]=useState<Settings>(),[busy,setBusy]=useState(false),[message,setMessage]=useState('');
    const activeUpdate = !remote.data || !remote.data.updater_online || remote.data.pending.length > 0 || remote.data.data?.status === 'running' || remote.data.engines?.status === 'running';
    useEffect(()=>{
        if (!activeUpdate) return;
        const tick = () => { if (!document.hidden) refresh(n => n + 1); };
        const timer = window.setInterval(tick, 15000);
        document.addEventListener('visibilitychange', tick);
        return () => { window.clearInterval(timer); document.removeEventListener('visibilitychange', tick); };
    },[activeUpdate]);
    useEffect(()=>{if(remote.data&&!form)setForm(remote.data.settings);},[remote.data,form]);
    async function save(){if(!form)return;setBusy(true);try{await api('/api/tools/updates/settings',{method:'PUT',body:JSON.stringify(form)});setMessage('更新计划已保存，下一分钟内生效。');refresh(n=>n+1);}catch(e){setMessage(explain(e));}finally{setBusy(false);}}
    async function run(group:Group){setBusy(true);try{await api(`/api/tools/updates/run/${group}`,{method:'POST'});setMessage('已加入更新队列。');refresh(n=>n+1);}catch(e){setMessage(explain(e));}finally{setBusy(false);}}
    return <section className="panel tool-updates"><div className="panel-title"><h2>扫描组件自动更新</h2>{remote.data&&form&&<button type="button" disabled={busy||Object.values(form).some(g=>!Number.isInteger(g.interval_days)||g.interval_days<1||g.interval_days>365)} onClick={save}>保存更新设置</button>}</div><p className="muted">自动更新默认关闭，上线后可自行开启。默认更新间隔为 7 天；启用后按计划执行，或点击“立即更新”。更新失败一小时后重试，继续使用旧版本。下方时间均为北京时间。</p>
        <State loading={remote.loading} error={remote.error}>{remote.data&&form&&<>
            {!remote.data.updater_online&&<p className="notice error">更新服务暂未就绪，计划已保存，恢复后继续执行。</p>}
            <div className="tool-update-grid">{(['data','engines'] as Group[]).map(group=>{const p=remote.data?.[group];const stateLabel=remote.data?.pending.includes(group)?'等待更新':states[p?.status||'']||'尚未执行';return <section key={group} className="tool-update-card"><header className="tool-update-head"><h3>{names[group]}</h3><span className={'model-state'+(form[group].enabled?' enabled':'')}>{form[group].enabled?'计划已启用':'自动更新已关闭'}</span></header>
                <label className="checkbox"><input type="checkbox" checked={form[group].enabled} onChange={e=>setForm({...form,[group]:{...form[group],enabled:e.target.checked}})}/>启用自动更新</label>
                <label>更新间隔（天）<input type="number" min={1} max={365} step={1} value={form[group].interval_days} onChange={e=>setForm({...form,[group]:{...form[group],interval_days:Number(e.target.value)}})}/></label>
                <dl className="tool-update-meta"><div><dt>最近成功</dt><dd>{date(p?.last_success)}</dd></div><div><dt>下次计划</dt><dd>{form[group].enabled?date(p?.next_due):'已关闭'}</dd></div><div><dt>当前状态</dt><dd>{stateLabel}{p?.current_component?`：${p.current_component}`:''}</dd></div>{p?.retry_at&&<div><dt>下次重试</dt><dd>{date(p.retry_at)}</dd></div>}</dl>
                {Object.entries(p?.errors||{}).map(([tool,error])=><p className="notice error" key={tool}>{tool}：{error}</p>)}
                <div className="actions"><button type="button" className="secondary" disabled={busy||p?.status==='running'||remote.data?.pending.includes(group)} onClick={()=>run(group)}>立即更新</button></div>
            </section>;})}</div>
            <div className="tool-update-catalog"><h3>已启用的更新版本</h3><div className="table-wrap"><table><thead><tr><th>组件</th><th>版本</th><th>更新时间</th></tr></thead><tbody>{Object.entries(remote.data.catalog).map(([name,value])=><tr key={name}><td>{name}</td><td>{value.version}</td><td>{date(value.updated_at)}</td></tr>)}</tbody></table></div>
            {!Object.keys(remote.data.catalog).length&&<p className="muted">尚无更新记录，当前使用随部署安装的版本。</p>}</div>
            <p className="muted">管理 Semgrep、Gitleaks、Grype、Syft、Trivy、Checkov、TFLint、Kubesec、Nuclei 引擎，Semgrep 规则、Grype/Trivy 数据库、Nuclei 模板和 Nikto。操作系统工具、浏览器及第三方商业情报源随部署维护。</p>
        </>}</State>{message&&<p className="notice success" role="status">{message}</p>}
    </section>;
}
