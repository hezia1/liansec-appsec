"""Read-only outcome labels. Storage status still governs closure, CI and retries."""
import json


def completion_kind(task, summary=None):
    if task.status not in ('completed_partial', 'completed'):
        return None
    if summary is None:
        if task.status == 'completed' and 'independent_review_incomplete' not in (getattr(task,'error_message',None) or ''):
            return None
        try:
            summary = json.loads(getattr(task, 'summary', None) or '{}')
        except (TypeError, ValueError):
            return None
    if not isinstance(summary, dict):
        return None
    reason = summary.get('partial_reason')
    audit = summary.get('audit_completion')
    gaps = any(isinstance(summary.get(k), int) and summary[k] > 0 for k in ('sca_version_gaps','sca_unresolved'))
    if (reason == 'independent_review_incomplete' and isinstance(audit, dict)
            and audit.get('reported') is True and not audit.get('candidates_pending')
            and not gaps and not summary.get('fallback_used') and not summary.get('coverage_warnings')):
        return 'review_pending'
    if (task.status == 'completed_partial' and getattr(task,'scan_type',None) == 'sca'
            and gaps and not reason and not summary.get('grype_error')
            and summary.get('total_vulnerabilities') is not None and not summary.get('denoise_failed')):
        return 'coverage_limited'
    return None
