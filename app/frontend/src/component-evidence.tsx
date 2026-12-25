import { readable } from './report-view';
import { Detail, text } from './workbench';
import type { Column, Row } from './workbench';

export const componentVersionColumn:Column = {
    key:'version',
    render:value=>value.npm_declaration ? '仅声明 · 版本待解析' : text(value.version),
};

const npmSections:Record<string,string> = {
    dependencies:'生产依赖', devDependencies:'开发依赖',
    optionalDependencies:'可选依赖', peerDependencies:'对等依赖',
};

export function InstallEvidence({value}:{value:Row}) {
    const {install_evidence,npm_declaration,...fields}=value;
    const records=install_evidence as {file:string;alerts:{stage:string;reason:string}[]}[]|undefined;
    const declaration=npm_declaration as {file:string;requirements:Record<string,string>}|undefined;
    return <>{fields.source_evidence ? <ComponentEvidence value={fields}/> : <Detail value={fields}/>} {declaration && <><h3>npm 依赖声明</h3>
        <p>{declaration.file} · 仅声明，实际版本待解析。</p>
        {Object.entries(declaration.requirements).map(([section,range])=><p key={section}>{npmSections[section] || section} · {range || '来源待解析'}</p>)}
        <p>此组件尚未参与版本漏洞匹配。</p></>}{!!records?.length && <><h3>安装与初始化静态检查</h3>
        {records.map(r=><article key={r.file}><strong>{r.file}</strong>{r.alerts.length ?
            r.alerts.map(a=><p key={a.stage+a.reason}>{a.stage} · {readable(a.reason || '')}</p>) : <p>该文件未匹配已检查的行为。</p>}</article>)}
        <p>结果来自包文件声明，实际执行情况待核实。</p></>}</>;
}

export function ComponentEvidence({value}:{value:Row}) {
    const {source_evidence,...fields}=value;
    type Locked = {version:string;relation:string;lock:string;module_inventory?:boolean;wheel_hash?:string;workspaces?:string[]};
    const evidence=source_evidence as {sbom_id:number;status:string;npm_lock?:Locked;npm_syntaxes?:string[];python_lock?:Locked;go_lock?:Locked;rust_lock?:Locked;java_advisory?:{reason:string;source?:string;targets?:string[];matches?:{file:string;line:number;target:string}[]};uses:{file:string;line:number;caller:string;target:string;kind?:string;callers:{file:string;line:number;caller:string}[]}[]}|undefined;
    const advisory=evidence?.java_advisory;
    const ecosystem=String(value.package_purl||value.purl||'').split('/')[0];
    const imports:Record<string,{language:string;locked?:Locked;scope:string}>={
        'pkg:npm':{language:'Node',locked:evidence?.npm_lock,scope:evidence?.npm_syntaxes?.includes('commonjs_require')?
            '核对 ESM、CommonJS 字符串引用与 TypeScript 的运行值导入和再导出。':'仅核对静态 ESM 导入和再导出。'},
        'pkg:pypi':{language:'Python',locked:evidence?.python_lock,scope:'仅核对源码中的绝对静态导入。'},
        'pkg:golang':{language:'Go',locked:evidence?.go_lock,scope:'核对 Go 源码 import 声明，包括测试和条件编译文件。'},
        'pkg:cargo':{language:'Rust',locked:evidence?.rust_lock,scope:'按 Cargo 依赖别名匹配 use 和 extern crate 声明。局部同名和条件编译仍需核实。'},
    };
    if(Object.hasOwn(imports,ecosystem)) {
        const {locked,language,scope}=imports[ecosystem];
        const python=ecosystem==='pkg:pypi';
        return <><Detail value={fields}/><h3>{language} 静态导入证据</h3>
            {evidence && <p>依赖清单 #{evidence.sbom_id}</p>}
            <p>{locked ? locked.lock+' · '+locked.version+' · '+(locked.relation==='direct'?'直接依赖':'传递依赖') :
                '此清单没有能与该组件精确版本对齐的锁文件记录。'}</p>
            {!!locked?.workspaces?.length && <p>工作区成员 · {locked.workspaces.join('、')}</p>}
            {evidence?.uses?.map((s,i)=><p key={i}>{s.file}:{s.line} · {s.target}{s.kind==='commonjs_require'?' · CommonJS':s.kind==='typescript_import'?' · TypeScript':''}</p>)}
            {python && locked && <p>{locked.module_inventory?'已核对 wheel 指纹 · '+locked.wheel_hash:'缺少经锁文件哈希验证的 wheel 模块清单，导入归属未知。'}</p>}
            {locked && (!python || locked.module_inventory) && !evidence?.uses?.length && <p>已检查的源码中未记录该组件的静态导入。</p>}
            {evidence?.status==='partial' && <p>部分源码未解析或已达到采集上限。</p>}
            {evidence?.status==='analysis_failed' && <p>本次源码解析未完成。</p>}
            {evidence?.status==='unresolved_lock' && <p>{ecosystem==='pkg:cargo'?'未能使用项目的 Cargo.lock 和 vendor 目录离线解析依赖。':'未取得适用的根项目锁文件与依赖声明。'}</p>}
            {evidence?.status==='no_python_sources' && <p>没有适用的 Python 源文件。</p>}
            {evidence?.status==='no_go_sources' && <p>没有适用的 Go 源文件。</p>}
            {['no_esm_sources','no_node_sources'].includes(evidence?.status||'') && <p>没有适用的 Node 源文件。</p>}
            <p>{scope}函数调用与运行时触发条件尚未验证。</p></>;
    }
    if (ecosystem !== 'pkg:maven') return <Detail value={fields}/>;
    const statuses:Record<string,string>={historical:'此历史清单未记录源码证据',no_maven_components:'没有 Maven 组件',no_java_sources:'没有 Java 源码',missing_dependency_jars:'缺少与清单坐标匹配的依赖 JAR',partial:'部分符号未解析或已达到调用数量上限',input_limit:'输入超过源码分析上限',analysis_failed:'源码解析未完成',analyzed:'已完成静态调用分析'};
    return <><Detail value={fields}/><h3>组件调用证据</h3><p>{statuses[evidence?.status??'historical']} {evidence && ' · SBOM #'+evidence.sbom_id}</p>
    {evidence?.uses?.map((site,i)=><article key={i}><strong>{site.file}:{site.line}</strong><p>{site.caller} → {site.target}</p>
    {site.callers.map((c,j)=><p key={j}>上游调用 · {c.file}:{c.line} · {c.caller}</p>)}</article>)}
    <p>每个组件最多展示 50 处已解析的直接调用。</p>
    {advisory && <><h3>公告受影响功能对照</h3><p>{readable(advisory.reason || '')}</p>
        {advisory.source && <p>映射来源 · {advisory.source}</p>}
        {advisory.targets?.map(t=><p key={t}>{t}</p>)}
        {advisory.matches?.map((s,i)=><p key={i}>命中位置 · {s.file}:{s.line} · {s.target}</p>)}
        <p>运行时触发条件尚未验证。</p></>}</>;
}
