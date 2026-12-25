import { displayValue } from './presentation';
import { useEffect, useRef, useState } from 'react';
import type { AnchorHTMLAttributes, ReactNode } from 'react';
import { api, ApiError, explain } from './api';

export function useDebouncedValue<T>(value: T, delay = 250): T {
    const [debounced, setDebounced] = useState(value);
    useEffect(() => {
        const timer = window.setTimeout(() => setDebounced(value), delay);
        return () => window.clearTimeout(timer);
    }, [value, delay]);
    return debounced;
}

export function Dialog({ title, children, close }: {
    title: string;
    children: ReactNode;
    close: () => void;
}) {
    const ref = useRef<HTMLDialogElement>(null);
    useEffect(() => {
        const dialog = ref.current;
        if (dialog && !dialog.open) dialog.showModal();
        return () => {
            if (dialog?.open) dialog.close();
        };
    }, []);
    return (
        <dialog
            ref={ref}
            aria-label={title}
            onCancel={event => {
                event.preventDefault();
                close();
            }}
            onClick={event => {
                if (event.target === ref.current) close();
            }}
        >
            <header className="dialog-header">
                <h2>{title}</h2>
                <button type="button" className="icon-button dialog-close" aria-label="关闭" onClick={close}>×</button>
            </header>
            <div className="dialog-body">{children}</div>
        </dialog>
    );
}
export function navigate(path: string, replace = false) {
    const target = new URL(path, location.origin);
    if (target.origin !== location.origin)
        throw new Error('Navigation must stay on this origin');
    history[replace ? 'replaceState' : 'pushState']({}, '', target.pathname + target.search);
    window.dispatchEvent(new PopStateEvent('popstate'));
}
export function useLocation() {
    const [path, setPath] = useState(location.pathname + location.search);
    useEffect(() => { const update = () => setPath(location.pathname + location.search); window.addEventListener('popstate', update); return () => window.removeEventListener('popstate', update); }, []);
    return path;
}
export function Link({ href = '/', children, ...props }: AnchorHTMLAttributes<HTMLAnchorElement>) {
    return <a {...props} href={href} onClick={event => { props.onClick?.(event); if (!event.defaultPrevented && event.button === 0 && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey && !props.target) {
        event.preventDefault();
        navigate(href);
    } }}>{children}</a>;
}
export function useRemote<T>(path: string | undefined, revision = 0) {
    const [state, setState] = useState<{
        data?: T;
        loading: boolean;
        error?: string;
        status?: number;
        path?: string;
    }>({ loading: !!path, path });
    useEffect(() => {
        if (!path) {
            setState({ loading: false });
            return;
        }
        const controller = new AbortController();
        setState(previous => previous.path === path && previous.data ? { ...previous, error: undefined } : { loading: true, path });
        api<T>(path, { signal: controller.signal }).then(data => { if (!controller.signal.aborted)
            setState({ data, loading: false, path }); })
            .catch(error => { if (!controller.signal.aborted)
            setState({ error: explain(error), status:error instanceof ApiError?error.status:undefined, loading: false, path }); });
        return () => controller.abort();
    }, [path, revision]);
    return state.path === path ? state : { loading: !!path };
}
export function State({ loading, error, children }: {
    loading: boolean;
    error?: string;
    children: ReactNode;
}) {
    if (loading)
        return <div className="state loading-lines" role="status"><span>正在读取数据…</span><i/><i/><i/></div>;
    if (error)
        return <div className="notice error" role="alert">{error}</div>;
    return <>{children}</>;
}
export function Heading({ eyebrow, title, children, actions }: {
    eyebrow: string;
    title: string;
    children?: ReactNode;
    actions?: ReactNode;
}) {
    return <header className="page-heading"><div>{/\d/.test(eyebrow)&&<p className="eyebrow">{eyebrow.replace(/^SCAN #/,'任务 #')}</p>}<h1>{title}</h1>{children && <p className="subtitle">{children}</p>}</div>{actions && <div className="actions">{actions}</div>}</header>;
}
const statuses: Record<string, string> = { pending: '排队中', running: '运行中', completed: '已完成', completed_partial: '部分完成', failed: '失败', cancelled: '已取消', cancelling:'正在取消', awaiting_review:'等待审阅',awaiting_credentials:'等待凭据',verifying:'正在验证',submitting:'正在提交', timeout: '超时', partial: '部分完成', partial_success: '部分完成', success: '已完成', open:'待处理', suppressed:'已抑制', accepted_risk:'接受风险', fixed:'已修复' };
export const isActive = (status: string) => ['pending', 'running'].includes(status);
export function Badge({ value }: {
    value: string;
}) { return <span className={`badge ${value.toLowerCase().replace(/[^a-z_]/g, '')}`}>{statuses[value] || displayValue(['CRITICAL','HIGH','MEDIUM','LOW','INFO','INFORMATIONAL'].includes(value)?'severity':'status',value)}</span>; }
export const formatDate = (value?: string) => value ? new Date(value.endsWith('Z') || /[+-]\d\d:\d\d$/.test(value) ? value : value + 'Z').toLocaleString('zh-CN', { hour12: false }) : '—';
