import { useState } from 'react';
import { State, useRemote } from './ui';
import './security-map.css';

type SymbolNode = {id:string; label:string; file_path:string; community:string};
type Snapshot = {nodes:SymbolNode[]; edges:{source:string; target:string; kind:string}[]; combos:{id:string;label:string}[]};

function sourcePath(path:string) {
    return path.replace(/^.*?\/workspaces\/[^/]+\//, '');
}

export function SecurityMap({path,revision}:{path:string;revision:number}) {
    const result=useRemote<Snapshot>(path,revision);
    const [search,find]=useState('');
    const [selected,select]=useState('');
    const nodes=result.data?.nodes??[];
    const byId=new Map(nodes.map(n=>[n.id,n]));
    const edges=result.data?.edges??[];
    const active=byId.get(selected);
    const term=search.trim().toLowerCase();
    const matches=nodes.filter(n=>(n.label+' '+sourcePath(n.file_path)).toLowerCase().includes(term));
    return <section className="panel code-lookup"><h2>代码引用查询</h2>
        <State loading={result.loading} error={result.error}>{nodes.length?<><label>查找函数、类或文件<input type="search" value={search} onChange={e=>{find(e.target.value);select('');}}/></label>
        {active?<><button className="text-button" onClick={()=>select('')}>返回符号列表</button><h3>{active.label}</h3><code>{sourcePath(active.file_path)}</code>
        {(['in','out'] as const).map(dir=>{
            const related=edges.filter(e=>(dir==='in'?e.target:e.source)===selected);
            const links=Array.from(new Map(related.map(e=>[JSON.stringify([e.source,e.target,e.kind]),e])).values());
            return <section key={dir}><h4>{dir==='in'?'谁引用了它':'它引用了谁'}（{links.length}）</h4>
            {links.length?<ul>{links.map((e,i)=>{const n=byId.get(dir==='in'?e.source:e.target);return n&&<li key={i}><span>{e.kind==='CALLS'?'调用':'导入'}</span><button className="text-button" onClick={()=>select(n.id)}>{n.label}</button><small>{sourcePath(n.file_path)}</small></li>;})}</ul>:<p>当前索引中没有对应记录。</p>}</section>;
        })}</>:<><p>当前索引含 {nodes.length} 个符号，显示 {Math.min(matches.length,10)} 个匹配项。</p><ul>{matches.slice(0,10).map(n=><li key={n.id}><button className="text-button" onClick={()=>select(n.id)}>{n.label}</button><small>{sourcePath(n.file_path)}</small></li>)}</ul></>}</>:<p>当前项目尚无代码索引。</p>}</State></section>;
}
