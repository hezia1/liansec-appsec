import { navigate } from './ui';
import { useIdentity } from './auth';
import { Action, Collection, Detail, idOf, ReadPanel, RemoteForm, useRefresh } from './workbench';

export function ProjectOperations({id,editor,owner}:{id:string;editor:boolean;owner:boolean}) {
    const base='/api/projects/'+id;const [revision,refresh]=useRefresh();
    const identity=useIdentity();
    const scheduleEditor=editor && identity.canWrite('scans');
    return <><section className="panel"><h2>扫描策略</h2><p className="subtitle">配置本项目默认扫描范围与门禁。模型相关开关仍受系统模型配置和部署状态约束。</p>{editor?<RemoteForm readPath={base+'/policy'} path={base+'/policy'} method="PUT" title="保存扫描策略" dirtyOnly revision={revision} after={refresh}/>:<ReadPanel title="当前扫描策略" path={base+'/policy'}/>}</section>
        <Collection title="定时扫描" path={base+'/schedules'} refreshKey={revision} columns={['id','cron_expression','is_active','last_run_at','next_run_at']} create={scheduleEditor && <Action title="添加定时扫描" path={base+'/schedules'} initial={{is_active:false,scan_config:{scan_type:'sca',scan_mode:'sca'}}} after={refresh}/>} detail={(value,update)=><><Detail value={value}/>{scheduleEditor && <div className="actions"><Action title="编辑定时扫描" method="PUT" path={base+'/schedules/'+idOf(value)} initial={value} dirtyOnly after={update}/><Action title="立即触发扫描" path={base+'/schedules/'+idOf(value)+'/trigger'} disabled={!value.is_active} after={()=>{update();window.dispatchEvent(new Event('scans-updated'));}}/><Action danger title="删除定时扫描" method="DELETE" path={base+'/schedules/'+idOf(value)} after={update}/></div>}</>}/>
        {editor && <section className="panel"><h2>GRC 集成</h2><p className="subtitle">秘密留空保留当前值。移除配置会清除本项目的回调设置。</p><RemoteForm title="保存 GRC 集成" path={base+'/grc-integration'} readPath={base+'/grc-integration'} method="PUT" prepare={value=>({...value,secret:''})} revision={revision} after={refresh}/><Action danger title="移除 GRC 集成" method="DELETE" path={base+'/grc-integration'} after={refresh}/></section>}
        {owner && <section className="panel"><h2>项目生命周期</h2><p className="subtitle">归档后项目不再显示于活动列表。永久删除会同时移除关联数据。</p><div className="actions"><Action danger title="归档项目" method="DELETE" path={base} after={()=>navigate('/projects')}/><Action danger title="永久删除项目" method="DELETE" path={base+'?hard_delete=true'} after={()=>navigate('/projects')}/></div></section>}
    </>;
}
