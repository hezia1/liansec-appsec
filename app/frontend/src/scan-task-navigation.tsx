import { useIdentity } from './auth';
import { Link } from './ui';
import { useUIVersion } from './ui-version';

export function ScanTaskNavigation({ current }: { current: 'project' | 'agent' }) {
    const identity = useIdentity();
    const [version] = useUIVersion();
    if (version !== 'v2' || !identity.can('scans') || !identity.can('agent_scan')) return null;

    return <nav className="scan-task-navigation" aria-label="扫描任务类型">
        <Link href="/scans" aria-current={current === 'project' ? 'page' : undefined}>项目扫描</Link>
        <Link href="/agent-scan" aria-current={current === 'agent' ? 'page' : undefined}>智能体与扩展审计</Link>
    </nav>;
}
