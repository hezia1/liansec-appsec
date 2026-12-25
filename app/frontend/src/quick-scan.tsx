import { useState } from 'react';
import type { FormEvent } from 'react';
import { api, explain } from './api';
import { Dialog } from './ui';
import { navigate } from './ui';

function StandaloneSourceScan({kind,onBusy}:{kind:'sast'|'sca';onBusy:(busy:boolean)=>void}) {
    const [snippet, setSnippet] = useState(false);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    async function submit(event: FormEvent<HTMLFormElement>) {
        event.preventDefault();
        if (busy) return;
        const form = new FormData(event.currentTarget);
        form.set('scan_mode',kind==='sca'?'sca':'full');
        setBusy(true);
        onBusy(true);
        setError('');
        try {
            const task = await api<{task_id:number}>('/api/scans/quick?standalone=true',{method:'POST',body:form});
            navigate(`/scans/${task.task_id}`);
        } catch (error) { setError(explain(error)); }
        finally { setBusy(false); onBusy(false); }
    }
    return <form onSubmit={submit}>
        <fieldset disabled={busy}>
            {kind==='sast'&&<label className="checkbox"><input type="checkbox" checked={snippet} onChange={event=>setSnippet(event.target.checked)}/>粘贴代码片段</label>}
            {snippet?<>
                <label>文件名<input name="filename" placeholder="例如 example.py" maxLength={160} required/></label>
                <label>代码片段<textarea name="code" rows={8} required/></label>
            </>:<label>{kind==='sca'?'项目源码包或依赖清单':'源码包或源码文件'}<input name="file" type="file" required/></label>}
            {error&&<p className="notice error" role="alert">{error}</p>}
            <button>{busy?'正在提交…':'提交快速扫描'}</button>
        </fieldset>
    </form>;
}

type QuickKind = 'sast'|'sca';

export function NewQuickScan({close}:{close:()=>void}) {
    const [kind, setKind] = useState<QuickKind>();
    const [busy, setBusy] = useState(false);
    const types: {value:QuickKind;title:string;description:string}[] = [
        {value:'sast',title:'源码审计',description:'上传文件或粘贴代码，检查实现中的安全问题。'},
        {value:'sca',title:'软件供应链',description:'上传含依赖清单的源码包，匹配已知依赖漏洞。'},
    ];
    return <Dialog title="新建任务" close={()=>{if(!busy)close();}}>
        <p className="subtitle">快速扫描无需创建或选择项目。</p>
        <fieldset className="scan-types" disabled={busy}><legend>任务类型</legend>
            {types.map(type=><label key={type.value}>
                <input type="radio" name="quick-scan-type" value={type.value} checked={kind===type.value} onChange={()=>setKind(type.value)}/>
                <span><strong>{type.title}</strong><small>{type.description}</small></span>
            </label>)}
        </fieldset>
        {kind&&<StandaloneSourceScan key={kind} kind={kind} onBusy={setBusy}/>}
    </Dialog>;
}
