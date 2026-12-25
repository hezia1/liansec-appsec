import { items, row } from './workbench';
import type { Row } from './workbench';

export function sandboxEvidence(summary: Row) {
    const coverage = row(summary.runtime_coverage);
    const ledger = row(coverage.invocation_ledger);
    const skillCalls = new Map<string, Set<string>>();
    for (const evidence of items(ledger.evidence_refs)) {
        if (evidence.kind !== 'edr_event' || evidence.source !== 'hook' || typeof evidence.summary !== 'string') continue;
        try {
            const event = row(JSON.parse(evidence.summary));
            if (event.tool !== 'Skill' || event.hook_type !== 'PostToolUse' ||
                typeof event.skill !== 'string' || !event.skill ||
                typeof event.tool_use_id !== 'string' || !event.tool_use_id) continue;
            const calls = skillCalls.get(event.skill) ?? new Set<string>();
            calls.add(event.tool_use_id);
            skillCalls.set(event.skill, calls);
        } catch {
            // Some older runs contain free-form evidence summaries.
        }
    }

    const output = typeof summary.probe_output === 'string' ? summary.probe_output : '';
    let responseModel: string | undefined;
    let configuredModel: string | undefined;
    let response = false;
    let modelNameWarning = false;
    for (const line of output.split('\n')) {
        const warning = '[claude-code:unrecognized_model] ';
        if (!line.startsWith('{') && !line.startsWith(warning)) continue;
        try {
            const event = row(JSON.parse(line.startsWith(warning) ? line.slice(warning.length) : line));
            if (line.startsWith(warning)) {
                modelNameWarning = true;
                if (typeof event.model === 'string') configuredModel = event.model;
            } else if (event.type === 'mcp_model_probe' && event.status === 'completed') {
                response = true;
                if (typeof event.response_model === 'string') responseModel = event.response_model;
            }
        } catch {
            // The stored output can be truncated or contain unstructured logs.
        }
    }

    return {
        skillCalls: [...skillCalls].map(([name, calls]) => ({name, count: calls.size})),
        modelStatus: response ? '已收到模型响应' : skillCalls.size ? '已记录模型发起的工具调用' : undefined,
        responseModel,
        configuredModel,
        modelNameWarning,
    };
}
