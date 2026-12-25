// Inspect source references without loading project modules or running npm.
const fs = require('node:fs');
const path = require('node:path');
const {isBuiltin} = require('node:module');
const {parse} = require('acorn');
const semver = require('semver');

const root = process.argv[2];
const result = {status:'unresolved_lock', packages:Object.create(null), uses:Object.create(null)};
const packageName = /^(?:@[a-z0-9._-]+\/)?[a-z0-9][a-z0-9._-]*$/;
const declarations = (p, dev=false) => ({
    ...(dev ? p.devDependencies : {}), ...p.dependencies, ...p.optionalDependencies,
});
function read(file, limit) {
    const stat = fs.lstatSync(file);
    if (!stat.isFile() || stat.size > limit) throw Error('unsupported file');
    return fs.readFileSync(file,'utf8');
}

function sameDeclarations(manifest, locked) {
    const direct = declarations(manifest,true);
    const recorded = declarations(locked,true);
    return Object.keys(direct).length === Object.keys(recorded).length &&
        Object.entries(direct).every(([name,spec])=>recorded[name] === spec);
}

function staticImports(tree, kind) {
    const references = [];
    for (const node of tree.body) {
        if (!['ImportDeclaration','ExportNamedDeclaration','ExportAllDeclaration'].includes(node.type)) continue;
        if (node.importKind === 'type' || node.exportKind === 'type' ||
            (node.specifiers?.length && node.specifiers.every(specifier =>
                specifier.importKind === 'type' || specifier.exportKind === 'type'))) continue;
        if (node.source) references.push({target:node.source.value,line:node.loc.start.line,kind});
    }
    return references;
}

function commonJsImports(tree) {
    const {analyze} = require('eslint-scope');
    const {simple} = require('acorn-walk');
    const {globalScope} = analyze(tree,{ecmaVersion:2022,sourceType:'script'});
    const references = globalScope.through.filter(ref=>ref.identifier.name === 'require');
    if (globalScope.set.has('require') || globalScope.directCallToEvalScope ||
        references.some(ref=>ref.isWrite())) return [];
    const unbound = new Set(references.filter(ref=>{
        for (let scope=ref.from; scope && scope!==globalScope; scope=scope.upper) {
            if (scope.dynamic) return false;
        }
        return true;
    }).map(ref=>ref.identifier));
    const imports = [];
    simple(tree,{CallExpression(node) {
        const [arg] = node.arguments;
        if (!node.optional && unbound.has(node.callee) &&
            node.arguments.length === 1 && arg.type === 'Literal' && typeof arg.value === 'string') {
            imports.push({target:arg.value,line:node.loc.start.line,kind:'commonjs_require'});
        }
    }});
    return imports;
}

function sourceImports(source, extension, packageType) {
    if (['.ts','.tsx','.mts'].includes(extension)) {
        const {parse:parseTypeScript} = require('@babel/parser');
        const plugins = extension === '.tsx' ? ['typescript','jsx'] : ['typescript'];
        return staticImports(parseTypeScript(source,{sourceType:'module',plugins}).program,'typescript_import');
    }
    const options = {ecmaVersion:'latest',locations:true,ranges:true};
    const commonJs = () => parse(source,{...options,sourceType:'script',allowReturnOutsideFunction:true});
    if (extension === '.cjs') return commonJsImports(commonJs());
    if (extension === '.mjs' || packageType === 'module') {
        return staticImports(parse(source,{...options,sourceType:'module'}),'esm_import');
    }
    let tree;
    try {
        tree = commonJs();
    } catch {
        return staticImports(parse(source,{...options,sourceType:'module'}),'esm_import');
    }
    return commonJsImports(tree);
}

function npmWorkspace(manifest) {
    if (fs.existsSync(path.join(root,'npm-shrinkwrap.json'))) return;
    const lock = JSON.parse(read(path.join(root,'package-lock.json'), 8*1024*1024));
    if (![2,3].includes(lock.lockfileVersion) || !lock.packages?.[''] || manifest.workspaces ||
        !sameDeclarations(manifest,lock.packages[''])) return;
    const direct = declarations(manifest,true);
    // Resolve dependency edges through the nearest installed location recorded in the lock.
    function resolve(parent,name) {
        if (!packageName.test(name)) return;
        for (;;) {
            const loc = path.posix.join(parent,'node_modules',name);
            if (Object.hasOwn(lock.packages,loc)) return loc;
            if (!parent) return;
            const offset = parent.lastIndexOf('node_modules/');
            if (offset < 0) return;
            parent = parent.slice(0,offset).replace(/\/$/,'');
        }
    }
    const packages = Object.create(null);
    const paths = new Set();
    const queue = [['', direct]];
    for (let i=0;i<queue.length;i++) {
        const [parent,deps] = queue[i];
        for (const [name,spec] of Object.entries(deps)) {
            const loc = resolve(parent,name);
            if (!loc || paths.has(loc)) continue;
            const pkg = lock.packages[loc];
            if (pkg.link || (pkg.name && pkg.name !== name) || !semver.valid(pkg.version) ||
                typeof spec !== 'string' || !semver.satisfies(pkg.version,spec) ||
                (pkg.resolved && !/^https?:\/\//.test(pkg.resolved))) continue;
            paths.add(loc);
            queue.push([loc,declarations(pkg)]);
            if (loc !== 'node_modules/'+name) continue;
            packages[name] = {version:pkg.version, relation:parent?'transitive':'direct',lock:'package-lock.json'};
        }
    }
    return [{dir:root, manifest, packages}];
}

function bunWorkspaces(rootManifest) {
    const lock = require('json5').parse(read(path.join(root,'bun.lock'),8*1024*1024));
    if (lock.lockfileVersion !== 1 || !lock.workspaces?.[''] || !lock.packages) return;
    const patterns = Array.isArray(rootManifest.workspaces) ? rootManifest.workspaces : rootManifest.workspaces?.packages;
    const glob = require('minimatch');
    const matches = glob.minimatch || glob;
    const workspaces = [];
    const records = Object.entries(lock.workspaces);
    if (records.length > 64) return;
    for (const [member, locked] of records) {
        if (!locked || typeof locked !== 'object') continue;
        if (member && (!/^[\w.-]+(?:\/[\w.-]+)*$/.test(member) || member.split('/').some(p=>p==='.' || p==='..') ||
            !Array.isArray(patterns) || !patterns.some(pattern=>typeof pattern==='string' && pattern.length<256 &&
                matches(member,pattern.replace(/^\.\//,''),{nonegate:true,nocomment:true,nobrace:true})))) continue;
        const dir = path.join(root,member);
        let manifest;
        try {
            if (fs.realpathSync(dir) !== dir) continue;
            manifest = member ? JSON.parse(read(path.join(dir,'package.json'),1024*1024)) : rootManifest;
        } catch {continue;}
        if (member && (!packageName.test(manifest.name) || manifest.name !== locked.name ||
            lock.packages[manifest.name]?.[0] !== `${manifest.name}@workspace:${member}`)) continue;
        if (!sameDeclarations(manifest,locked)) continue;

        const packages = Object.create(null);
        // A direct declaration in this member supplies the import's resolution
        // scope. A package nested under some other dependency supplies none.
        for (const [name,spec] of Object.entries(declarations(manifest,true))) {
            if (!packageName.test(name) || typeof spec !== 'string' || Object.hasOwn(lock.overrides || {},name)) continue;
            const own = member && lock.packages[`${manifest.name}/${name}`];
            const entry = own || lock.packages[name];
            if (!Array.isArray(entry) || typeof entry[0] !== 'string' || !entry[0].startsWith(name+'@')) continue;
            const version = entry[0].slice(name.length+1);
            if (!semver.valid(version) || !semver.satisfies(version,spec) ||
                typeof entry[1] !== 'string' || (entry[1] && !/^https?:\/\//.test(entry[1])) ||
                typeof entry[3] !== 'string' || !/^sha(?:256|384|512)-[A-Za-z0-9+/=]+$/.test(entry[3]) ||
                Object.hasOwn(lock.patchedDependencies || {},entry[0])) continue;
            packages[name] = {version, relation:'direct', lock:'bun.lock'};
        }
        workspaces.push({dir,manifest,packages,member:member || '.'});
    }
    return workspaces;
}

function inspect() {
    const manifest = JSON.parse(read(path.join(root,'package.json'),1024*1024));
    const workspaces = fs.existsSync(path.join(root,'package-lock.json'))
        ? npmWorkspace(manifest) : bunWorkspaces(manifest);
    if (!workspaces?.length) return;
    result.syntaxes = ['esm_import','commonjs_require','typescript_import'];
    let files=0, bytes=0, entries=0, partial=false;
    function walk(dir, workspace) {
        if (entries>30000 || files>1500 || bytes>24*1024*1024) {partial=true;return;}
        for (const entry of fs.readdirSync(dir,{withFileTypes:true})) {
            if (++entries>30000 || files>1500 || bytes>24*1024*1024) {partial=true;return;}
            const file = path.join(dir,entry.name);
            if (entry.isDirectory()) {
                if (entry.name.startsWith('.') || ['node_modules','dist','build','coverage'].includes(entry.name)) continue;
                if (fs.existsSync(path.join(file,'package.json')) || fs.existsSync(path.join(file,'node_modules'))) {
                    if (!workspaces.some(member=>member.dir===file)) partial=true;
                    continue;
                }
                walk(file,workspace);
            } else if (entry.isFile() && /\.(js|mjs|cjs|ts|tsx|mts)$/.test(entry.name) &&
                !/\.d\.(ts|mts)$/.test(entry.name)) {
                files++;
                try {
                    const source = read(file,256*1024);
                    bytes+=Buffer.byteLength(source);
                    for (const {target,line,kind} of sourceImports(source,path.extname(entry.name),workspace.manifest.type)) {
                        if (typeof target !== 'string' || !target || target.length>500 || isBuiltin(target)) continue;
                        const name=target.split('/').slice(0,target.startsWith('@')?2:1).join('/');
                        if (!Object.hasOwn(workspace.packages,name) || workspace.manifest.name===name) continue;
                        const key=`${name}@${workspace.packages[name].version}`;
                        const sites=result.uses[key] ||= [];
                        const site={file:path.relative(root,file),line,target,kind,callers:[]};
                        if (workspace.member) site.workspace=workspace.member;
                        if (sites.length<50) sites.push(site);
                        else partial=true;
                    }
                } catch {partial=true;}
            }
        }
    }
    for (const workspace of workspaces) {
        for (const [name,pkg] of Object.entries(workspace.packages)) {
            const key=`${name}@${pkg.version}`;
            const record=result.packages[key] ||= {...pkg};
            if (workspace.member) (record.workspaces ||= []).push(workspace.member);
        }
        if (Object.keys(workspace.packages).length || workspace.member===undefined) walk(workspace.dir,workspace);
    }
    result.status=partial?'partial':files?'analyzed':'no_node_sources';
}
try {inspect();} catch {result.status='unresolved_lock';result.uses={};result.packages={};}
process.stdout.write(JSON.stringify(result));
