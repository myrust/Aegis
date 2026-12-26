import apiClient from '../api/Api';

let cachedWarpDomains: string[] = [];
let cachedWarpEnabled = true;
let isFetching = false;
let lastFetchTime = 0;

export const loadRoutingConfig = async (): Promise<void> => {
    const now = Date.now();
    // Cache for 20 seconds to prevent spamming
    if (now - lastFetchTime < 20000 && cachedWarpDomains.length > 0) {
        return;
    }
    if (isFetching) {
        return;
    }
    isFetching = true;
    try {
        const config = await apiClient.getSingboxConfig();
        if (config) {
            cachedWarpDomains = (config.warp_domains || [])
                .map((d: string) => d.trim().toLowerCase())
                .filter(Boolean);
            cachedWarpEnabled = config.warp_enabled ?? true;
            lastFetchTime = Date.now();
        }
    } catch {
        // Silently fallback if singbox endpoint is unreachable
    } finally {
        isFetching = false;
    }
};

export const getWarpDomains = (): string[] => cachedWarpDomains;
export const isWarpEnabled = (): boolean => cachedWarpEnabled;

export const checkDomainRouting = (domain: string): 'WARP' | 'DIRECT' => {
    if (!domain) {
        return 'DIRECT';
    }
    if (!cachedWarpEnabled || cachedWarpDomains.length === 0) {
        return 'DIRECT';
    }
    const clean = domain.trim().toLowerCase().replace(/\.$/, '');
    for (const rule of cachedWarpDomains) {
        if (clean === rule || clean.endsWith('.' + rule)) {
            return 'WARP';
        }
    }
    return 'DIRECT';
};
