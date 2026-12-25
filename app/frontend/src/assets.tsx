import { SecurityMap } from './security-map';
import { ProjectKnowledge } from './project-knowledge';
import { ProjectAssociation } from './project-pickers';
import { SupplyChain } from './supply-chain';
import { ProjectOperations } from './project-operations';
import { ProjectVulnerabilities } from './vulnerabilities';
import { useState } from 'react';
import { useIdentity } from './auth';
import { useRemote, State, Link } from './ui';
import { Action, Collection, Detail, Download, idOf, ReadPanel, RequestForm, row, Tabs, text, useRefresh } from './workbench';

export function ProjectAssets({id, editor, owner, analysisOnly=false}: {id: string; editor: boolean; owner:boolean; analysisOnly?:boolean}) {
    const [tab, change] = useState(analysisOnly?(new URLSearchParams(location.search).get('view')==='supply'?'supply':'graph'):'vulnerabilities'); const [branch, setBranch] = useState(''); const [revision, refresh] = useRefresh();
    const identity = useIdentity(); const base = `/api/projects/${id}`;
    const query = branch ? '?branch='+encodeURIComponent(branch) : '';
    return <section className="project-assets"><Tabs options={analysisOnly?[["graph","代码引用"],["supply","软件供应链"]]:[["vulnerabilities","漏洞台账"],["supply","软件供应链"],["graph","安全图谱"],["facts","项目知识"],["members","成员"],["runtime","运行环境"],["skills","项目技能"],["settings","项目设置"]]} value={tab} change={change} />{tab === 'vulnerabilities' && <label className="branch-field">分支<input aria-label="资产分支" placeholder="默认分支" value={branch} onChange={e => setBranch(e.target.value)} /></label>}
    {tab === 'vulnerabilities' && <><ProjectVulnerabilities id={id} branch={branch} editor={editor}/><Download path={`/api/report-shares/html?report_type=project_vuln&project_id=${id}${branch ? "&branch="+encodeURIComponent(branch) : ""}`} filename="liansec-project-report.html">下载项目安全报告</Download>{editor && <Action title="分享项目报告" path="/api/report-shares" initial={{report_type:"project_vuln",project_id:Number(id),...(branch?{branch}:{})}}/>}</>}
    {tab === 'supply' && <SupplyChain key={id+branch} id={id} branch={branch} editor={editor}/>}
    {tab === 'graph' && <>{editor && <div className="actions"><Action title="更新代码索引" path={base+'/build-graph'} after={refresh}/></div>}<SecurityMap path={base+'/security-graph'} revision={revision}/></>}
    {tab === 'facts' && <ProjectKnowledge base={base} editor={editor}/>}
    {tab === 'members' && <Collection refreshKey={revision} title="项目成员" path={base+'/members'} columns={['username','user_id','role','created_at']} create={owner && <ProjectAssociation id={id} kind="member" after={refresh}/>} detail={(value, update) => <><Detail value={value}/>{owner && <Action title="修改成员角色" path={base+'/members'} fixed={{user_id:value.user_id}} fields={['role']} initial={{role:value.role}} after={update}/>}{owner && <Action danger title="移除成员" method="DELETE" path={base+'/members/'+idOf(value)} after={update}/>}</>} />}
    {tab === 'runtime' && <Collection refreshKey={revision} title="运行环境" path={base+'/runtime-profiles'} columns={['name','environment','base_url','is_default','safe_mode']} create={editor && <Action title="添加运行环境" path={base+'/runtime-profiles'} initial={{safe_mode:true,is_default:false,auth_mode:'none'}} after={refresh}/>} detail={(value, update) => <><ReadPanel title="环境详情" path={base+'/runtime-profiles/'+idOf(value)}/>{editor && <div className="actions"><Action title="编辑运行环境" method="PUT" path={base+'/runtime-profiles/'+idOf(value)} loadPath={base+'/runtime-profiles/'+idOf(value)} dirtyOnly after={update}/><Action title="验证运行环境" path={base+'/runtime-profiles/'+idOf(value)+'/validate'}/><Action danger title="删除运行环境" method="DELETE" path={base+'/runtime-profiles/'+idOf(value)} after={update}/></div>}</>} />}
    {tab === 'skills' && <Collection refreshKey={revision} title="项目技能" path={base+'/skills'} columns={['skill_name','display_name','is_primary']} create={editor && <ProjectAssociation id={id} kind="skill" after={refresh}/>} detail={(value, update) => <><Detail value={value}/>{editor && <div className="actions"><Action title="设为主要技能" method="PUT" path={base+'/skills/'+text(value.skill_id ?? value.id)+'/primary'} after={update}/><Action danger title="解除关联" method="DELETE" path={base+'/skills/'+text(value.skill_id ?? value.id)} after={update}/></div>}</>} />}
    {tab === 'settings' && <><ReadPanel title="项目配置" path={base} revision={revision}/>{editor && <Action title="编辑项目" method="PUT" path={base} loadPath={base} dirtyOnly after={refresh}/>}<ReadPanel title="质量门禁" path={base+'/gate-status'+query}/>{editor&&<Collection refreshKey={revision} title="项目接口密钥" path={base+'/api-keys'} columns={['name','key_prefix','is_active','created_at']} create={owner && <Action title="创建项目密钥" path={base+'/api-keys'} after={refresh}/>} detail={(value, update) => <><Detail value={value}/>{owner && <Action danger title="撤销项目密钥" method="DELETE" path={base+'/api-keys/'+idOf(value)} after={update}/>}</>} />}{editor && <><Action title="生成 Dockerfile" path={base+'/generate-dockerfile'}/><Download path={base+'/diagnostic/export?type=project'} filename="liansec-project-diagnostic.json">导出项目诊断</Download></>}</>}
    {tab === 'settings' && <ProjectOperations id={id} editor={editor} owner={owner}/>}
    </section>;
}
