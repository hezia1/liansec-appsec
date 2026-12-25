import { useState } from 'react';
import type { FormEvent } from 'react';
import { explain, post } from './api';
import { Dialog } from './ui';
import { State, useRemote } from './ui';
import { idOf, items, RequestForm, Tabs, text } from './workbench';
import type { Row } from './workbench';

export function AgentCreateButton({ after }: { after: () => void }) {
    const [show, setShow] = useState(false);
    const [kind, setKind] = useState('target');
    function done() { setShow(false); after(); }
    return <><button className="secondary" onClick={()=>{setKind('target');setShow(true);}}>添加对象</button>
        {show && <Dialog title="添加对象" close={() => setShow(false)}>
            <Tabs value={kind} change={setKind} options={[['target','登记对象'],['config','登记 MCP 配置']]}/>
            {kind === 'config' ? <MCPRegistration done={done}/> : <AgentTargetForm select={done}/>}
        </Dialog>}
    </>;
}

function MCPRegistration({ done }: { done: () => void }) {
    const [imported, setImported] = useState<Row>();
    if (!imported) return <>
        <p className="muted">配置中的凭据交给本地凭据库保存。登记后可在对象列表查看。</p>
        <RequestForm key="import" title="导入 MCP 配置" path="/api/agent-scan/import/mcp-config" after={setImported}/>
    </>;
    const servers = Array.isArray(imported.server_names) ? imported.server_names.join('、') : 'MCP';
    const missing = Array.isArray(imported.missing_bindings) ? imported.missing_bindings : [];
    return <>
        <p>已读取服务 · {servers}</p>
        {missing.length ? <p className="notice warning">待补充的凭据 · {missing.join('、')}</p>
            : <RequestForm key="save" title="保存 MCP 对象" path="/api/agent-scan/targets" fields={['name']} initial={{name: servers}}
                fixed={{ target_type:'mcp', source_type:'mcp_config', source_value:JSON.stringify(imported.template),
                    credential_profile_id:imported.credential_profile_id, secret_bindings:imported.secret_bindings }} after={done}/>}
        <button className="secondary" onClick={() => setImported(undefined)}>重新导入</button>
    </>;
}
function AgentTargetForm({ select }: { select: (value: Row) => void }) {
    const [type, setType] = useState('skill');
    const [source, setSource] = useState('url');
    const [name, setName] = useState('');
    const [content, setContent] = useState('');
    const [credential, setCredential] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const credentials = useRemote<unknown>('/api/credentials');

    function changeSource(value: string) {
        setSource(value);
        setContent('');
    }

    async function submit(event: FormEvent<HTMLFormElement>) {
        event.preventDefault();
        setBusy(true);
        setError('');
        try {
            const fields = new FormData(event.currentTarget);
            const payload: Row = { name, target_type: type, source_type: source, source_value: content };
            if (credential) payload.credential_profile_id = Number(credential);
            for (const key of ['git_ref', 'source_subdir', 'start_cmd']) {
                if (fields.get(key)) payload[key] = String(fields.get(key));
            }
            if (fields.get('secret_bindings')) {
                const bindings: unknown = JSON.parse(String(fields.get('secret_bindings')));
                if (!bindings || typeof bindings !== 'object' || Array.isArray(bindings)) {
                    throw new SyntaxError();
                }
                payload.secret_bindings = bindings;
            }
            select(await post<Row>('/api/agent-scan/targets', payload));
        } catch (error) {
            setError(error instanceof SyntaxError ? '秘密绑定需要是有效的 JSON 对象。' : explain(error));
        } finally {
            setBusy(false);
        }
    }

    return <form onSubmit={submit} className="request-form"><fieldset disabled={busy}>
        <label>目标名称<input required value={name} onChange={e => setName(e.target.value)}/></label>
        <label>目标类型<select required value={type} onChange={e => {
            setType(e.target.value);
            if (e.target.value === 'ai_agent' && source === 'mcp_address') changeSource('url');
        }}>
            <option value="skill">技能</option><option value="mcp">MCP 服务</option>
            <option value="plugin">插件</option><option value="ai_agent">智能体</option>
        </select></label>
        <label>来源方式<select value={source} onChange={e => changeSource(e.target.value)}>
            <option value="url">仓库或下载地址</option><option value="source_code">粘贴源码</option>
            {type !== 'ai_agent' && <option value="mcp_address">MCP 服务地址</option>}
        </select></label>
        {source === 'source_code'
            ? <label>源码内容<textarea value={content} onChange={e => setContent(e.target.value)} className="code-input" rows={12} required/></label>
            : <label>{source === 'mcp_address' ? 'MCP 服务地址' : '仓库或制品地址'}<input required value={content} onChange={e => setContent(e.target.value)}/></label>}
        {source === 'url' && <>
            <label>Git 分支或提交<input name="git_ref" placeholder="可选"/></label>
            <label>审计子目录<input name="source_subdir" placeholder="留空审计全部内容"/></label>
        </>}
        <State loading={credentials.loading} error={credentials.error}>
            <label>访问凭据<select value={credential} onChange={e => setCredential(e.target.value)}>
                <option value="">不指定（仓库可自动匹配自己的凭据）</option>
                {items(credentials.data).map(profile => <option key={idOf(profile)} value={idOf(profile)}>{text(profile.name)} · {text(profile.kind)}</option>)}
            </select></label>
        </State>
        {type === 'mcp' && <label>MCP 启动命令<input name="start_cmd" placeholder="可选，保留默认启动方式"/></label>}
        <details>
            <summary>高级秘密绑定</summary>
            <p className="muted">秘密绑定使用已保存的引用。含原始秘密的配置可在「登记 MCP 配置」中导入。</p>
            <label>来源秘密绑定 JSON<textarea name="secret_bindings" className="code-input" placeholder="{}"/></label>
        </details>
        {error && <p className="notice error" role="alert">{error}</p>}
        <button disabled={busy || !name.trim() || !content.trim()}>{busy ? '正在登记…' : '登记目标'}</button>
    </fieldset></form>;
}
