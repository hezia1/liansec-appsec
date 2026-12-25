import { humanError } from './presentation';
export class ApiError extends Error {
    constructor(public status: number, message: string) {
        super(message);
        this.name = 'ApiError';
    }
}
const tokenKey = 'liansec.session';
export const session = {
    token: () => sessionStorage.getItem(tokenKey),
    set: (token: string) => sessionStorage.setItem(tokenKey, token),
    clear: () => {
        sessionStorage.removeItem(tokenKey);
        void fetch('/api/pentest/session', {method:'DELETE', credentials:'same-origin', keepalive:true}).catch(()=>{});
    },
};
function message(detail: unknown): string {
    if (typeof detail === 'string')
        return humanError(detail);
    if (Array.isArray(detail))
        return detail.map(item => humanError(item.msg || '请求参数无效')).join('；');
    if(detail && typeof detail==='object') {
        const value=detail as Record<string,unknown>;
        if(typeof value.message==='string') return value.message;
        if(typeof value.error==='string') return value.error;
        if(typeof value.code==='string') return value.code==='AI_NOT_CONFIGURED'?'模型尚未配置或当前部署未允许真实调用。':value.code;
    }
    return '请求未能完成，请重试。';
}
export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
    if (!path.startsWith('/api/'))
        throw new Error('Only same-origin API paths are allowed');
    const headers = new Headers(options.headers);
    const token = session.token();
    if (token)
        headers.set('Authorization', `Bearer ${token}`);
    if (options.body && !(options.body instanceof FormData))
        headers.set('Content-Type', 'application/json');
    const response = await fetch(path, { ...options, headers, cache: 'no-store' });
    const json = (response.headers.get('content-type') || '').includes('json');
    const payload = response.status === 204 ? undefined : json ? await response.json() : await response.text();
    if (!response.ok) {
        if (response.status === 401 && token && path !== '/api/auth/login') {
            session.clear();
            window.dispatchEvent(new Event('session-expired'));
        }
        throw new ApiError(response.status, message(typeof payload === 'string' ? payload : payload?.detail));
    }
    return payload as T;
}
export const post = <T,>(path: string, data: unknown, signal?: AbortSignal) => api<T>(path, { method: 'POST', body: JSON.stringify(data), signal });
export async function apiStream(path: string, options: RequestInit = {}): Promise<Response> {
    if (!path.startsWith('/api/'))
        throw new Error('Only same-origin API paths are allowed');
    const headers = new Headers(options.headers);
    const token = session.token();
    if (token)
        headers.set('Authorization', `Bearer ${token}`);
    if (options.body && !(options.body instanceof FormData) && !headers.has('Content-Type'))
        headers.set('Content-Type', 'application/json');
    const response = await fetch(path, { ...options, headers, cache: 'no-store' });
    if (!response.ok) {
        if (response.status === 401 && token && path !== '/api/auth/login') {
            session.clear();
            window.dispatchEvent(new Event('session-expired'));
        }
        const contentType = response.headers.get('content-type') || '';
        const payload = contentType.includes('json') ? await response.json().catch(() => undefined) : await response.text().catch(() => '');
        throw new ApiError(response.status, message(typeof payload === 'string' ? payload : payload?.detail));
    }
    return response;
}
export function explain(error: unknown): string {
    if (error instanceof ApiError)
        return error.status === 403 ? '你没有执行此操作的权限。' : error.message;
    return error instanceof Error && error.name === 'AbortError' ? '操作已取消。' : '无法连接服务，请检查连接后重试。';
}
export type User = {
    id: number;
    username: string;
    role: string;
};
export type Permissions = {
    restricted: boolean;
    roles: Record<string, string>;
    modules: Record<string, {
        label: string;
        path: string;
    }>;
};
export type Project = {
    id: number;
    name: string;
    project_type: string;
    vendor_name?: string;
    language?: string;
    framework?: string;
    repo_url?: string;
    local_path?: string;
    created_at?: string;
    member_count?: number;
};
export type Member = {
    user_id: number;
    role: string;
};
export type Finding = {
    review_note?:Record<string,string>;
    result_scope?:string;
    review_state?:string;
    id: number;
    title?: string;
    vuln_name?: string;
    severity: string;
    file_path?: string;
    line_number?: number;
    description?: string;
    source?: string;
    recommendation?: string;
    vulnerable_code?: string;
    cwe_id?: string;
    cve_id?: string;
    status?: string;
    is_fp?: boolean;
};
export type Scan = {
    capabilities?: {manage:boolean;review_sources?:boolean};
    id: number;
    project_id: number|null;
    project_name: string;
    display_name?: string;
    status: string;
    completion_kind?: string | null;
    coverage_counts?: {versions:number;missing:number};
    scan_history?: {runs:number[];graph_runs:number[];records:{
        review_note?:Record<string,string>;title:string;count:number;current:boolean;disputed:boolean;verdict:string;
        observations:{scan:number;severity:string;verdict:string}[]
    }[]} | null;
    scope_counts?: Record<string,number>;
    review_counts?: Record<string,number>;
    result_quality?:Record<string,string>;
    scan_type: string;
    scan_mode?: string;
    trigger_type?: string;
    progress: number;
    created_at?: string;
    error_message?: string;
    summary?: Record<string, unknown>;
    findings?: Finding[];
    branch?: string;
};
export type Page<T> = {
    items: T[];
    total: number;
    page: number;
    page_size: number;
};
