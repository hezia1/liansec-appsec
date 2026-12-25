import { useEffect, useState } from 'react';

export type ContractSchema = {
    $ref?: string;
    type?: string;
    nullable?: boolean;
    booleanLabels?: [string, string, string];
    preserveBlank?: boolean;
    properties?: Record<string, ContractSchema>;
    required?: string[];
    anyOf?: ContractSchema[];
    items?: ContractSchema;
    enum?: (string | number)[];
    title?: string;
    description?: string;
    format?: string;
    contentMediaType?: string;
    minimum?: number;
    maximum?: number;
    minLength?: number;
    maxLength?: number;
};

export type ContractOperation = {
    media: string;
    body: ContractSchema;
    summary: string;
    parameters: { name: string; in: string; schema: ContractSchema }[];
};

export type ContractsBundle = {
    schemas: Record<string, ContractSchema>;
    operations: Record<string, ContractOperation>;
};

const EMPTY_CONTRACTS: ContractsBundle = { schemas: {}, operations: {} };
let cachedBundle: ContractsBundle | undefined;
let inflightBundle: Promise<ContractsBundle> | undefined;

export function getLoadedContracts(): ContractsBundle {
    return cachedBundle || EMPTY_CONTRACTS;
}

export function isContractsLoaded(): boolean {
    return cachedBundle !== undefined;
}

export function loadContracts(): Promise<ContractsBundle> {
    if (cachedBundle) return Promise.resolve(cachedBundle);
    if (!inflightBundle) {
        inflightBundle = import('./contracts.generated.json').then(module => {
            cachedBundle = (module.default ?? module) as unknown as ContractsBundle;
            return cachedBundle;
        });
    }
    return inflightBundle;
}

export function useContracts(needed = true): { bundle: ContractsBundle; loading: boolean } {
    const [bundle, setBundle] = useState<ContractsBundle | undefined>(() => cachedBundle);
    useEffect(() => {
        if (!needed || cachedBundle) {
            if (cachedBundle && !bundle) setBundle(cachedBundle);
            return;
        }
        let active = true;
        void loadContracts().then(loaded => {
            if (active) setBundle(loaded);
        });
        return () => {
            active = false;
        };
    }, [needed, bundle]);
    return {
        bundle: bundle || EMPTY_CONTRACTS,
        loading: needed && !bundle,
    };
}
