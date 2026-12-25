import { ModelStatus } from './model-status';
import { ToolUpdates } from './tool-updates';
import { CredentialEditor } from './credential-editor';
import { ModelConnection } from './model-connection';
import { useState } from 'react';
import type { ReactNode } from 'react';
import { Heading, Link } from './ui';
import { Action, Collection, Detail, idOf, ReadPanel, RemoteForm, Tabs, useRefresh } from './workbench';

function ModelSettings() {
    const [revision,refresh]=useRefresh();
    return <>
        <ModelStatus revision={revision} changed={refresh}/>
        <div className="model-connections-grid">
            <ModelConnection channel="source" after={refresh}/>
            <section className="panel model-channel model-channel-companion" aria-label="渗透测试工作区模型">
                <header className="model-channel-header">
                    <span className="model-channel-number">02</span>
                    <div>
                        <h2>渗透测试工作区模型</h2>
                        <p>独立管理渗透测试与工具调用所使用的模型通道及凭据。</p>
                    </div>
                </header>
                <div className="model-channel-body">
                    <div className="model-channel-protocol">
                        <span className="tag">独立工作区管理</span>
                        <span className="muted">不与平台审计通道共享密钥</span>
                    </div>
                    <p className="model-channel-state">渗透测试由独立的原生工作区运行，其模型服务地址、模型名称、密钥与开关均在渗透工作区「系统设置」中单独维护。</p>
                    <div className="model-address-example">
                        <span>隔离说明</span>
                        <small>• 上方「模型调用」总开关仅控制平台 SAST / SCA / 智能体审计，不影响渗透工作区。</small>
                        <small>• 两者可使用不同厂商或不同额度的模型通道，凭据各自加密隔离存储。</small>
                        <small>• 如需切换或测试渗透模型，请直接进入渗透测试工作区配置。</small>
                    </div>
                    <div className="model-channel-actions">
                        <Link className="button" href="/pentest">打开渗透测试工作区 ↗</Link>
                    </div>
                </div>
            </section>
        </div>
    </>;
}

function Credentials() {
    const [revision,refresh]=useRefresh();
    return <><p className="notice">密钥引用只显示掩码。编辑时仅发送修改的可选字段，未修改的引用、密钥和配置继续保留；输入新的秘密引用 JSON 可替换绑定。</p>
        <Collection refreshKey={revision} title="凭据配置" path="/api/credentials" columns={['name','kind','allowed_hosts','created_at']} create={<CredentialEditor after={refresh}/>} detail={(value,update)=><><Detail value={value}/><div className="actions">
            <CredentialEditor initial={value} after={update}/>
            <Action title="测试凭据" path={`/api/credentials/${idOf(value)}/test`}/><Action danger title="删除凭据" method="DELETE" path={`/api/credentials/${idOf(value)}`} after={update}/>
        </div></>}/></>;
}

function SsoSettings() {
    const [revision,refresh]=useRefresh();
    return <><section className="panel sso-panel"><div className="panel-title"><div><h2>身份提供方</h2><span className="muted">保存已有提供方的公开配置。客户端秘密留空保留原值；首次配置后可测试连接和发现端点。</span></div></div>
        <RemoteForm title="保存身份提供方" method="PUT" path="/api/sso/provider" readPath="/api/sso/provider" allowMissing revision={revision} initial={{scopes:'openid profile email',username_claim:'preferred_username',email_claim:'email',groups_claim:'groups'}} prepare={value=>({...value,client_secret:''})} after={refresh}/>
        <div className="actions sso-actions"><Action title="发现 OIDC 端点" path="/api/sso/provider/discover" allowMissing loadPath="/api/sso/provider" fields={['issuer_url']}/><Action title="测试 SSO 连接" path="/api/sso/provider/test"/><Action danger title="移除身份提供方" method="DELETE" path="/api/sso/provider" after={refresh}/></div>
    </section></>;
}

export function ConfigurationSettings({parameters}:{parameters:ReactNode}) {
    const [tab,change]=useState('settings');
    return <><Heading eyebrow="CONFIGURATION" title="系统设置">管理扫描、模型接入、仓库、身份认证与凭据。</Heading><Tabs value={tab} change={change} options={[["settings","系统参数"],["updates","引擎与漏洞库更新"],["ai","模型接入"],["credentials","凭据配置"],["sso","单点登录"]]}/>{tab==='settings'?parameters:tab==='updates'?<ToolUpdates/>:tab==='ai'?<ModelSettings/>:tab==='credentials'?<Credentials/>:<SsoSettings/>}</>;
}
