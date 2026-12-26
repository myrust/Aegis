import React, { useCallback, useEffect, useState } from 'react';

import Card from '../ui/Card';
import apiClient from '../../api/Api';
import { formatDateTime } from '../../helpers/helpers';

interface SingboxStatus {
    enabled: boolean;
    running: boolean;
    pid?: number;
    start_time?: string;
    version?: string;
    tun_enabled?: boolean;
    warp_enabled?: boolean;
    last_error?: string;
}

interface RuleSyncStats {
    last_sync?: string;
    rule_count?: number;
}

interface ProtectionEngineProps {
    refreshButton: React.ReactNode;
    subtitle: string;
}

const formatUptime = (startTime?: string) => {
    if (!startTime) {
        return undefined;
    }

    const startedAt = new Date(startTime).getTime();
    if (Number.isNaN(startedAt)) {
        return undefined;
    }

    const totalMinutes = Math.max(0, Math.floor((Date.now() - startedAt) / 60000));
    const days = Math.floor(totalMinutes / 1440);
    const hours = Math.floor((totalMinutes % 1440) / 60);
    const minutes = totalMinutes % 60;

    if (days > 0) {
        return `${days} 天 ${hours} 小时`;
    }

    if (hours > 0) {
        return `${hours} 小时 ${minutes} 分钟`;
    }

    return `${minutes} 分钟`;
};

const renderStatusBadge = (running: boolean, enabled: boolean) => {
    if (running) {
        return <span className="adm-pill adm-pill--mint">● 运行中</span>;
    }

    if (enabled) {
        return <span className="adm-pill adm-pill--warn">● 已启用未运行</span>;
    }

    return <span className="adm-pill adm-pill--muted">● 未启用</span>;
};

const renderRow = (label: string, value: React.ReactNode) => (
    <div className="adm-engine-row">
        <span>{label}</span>
        <b className="adm-mono">{value}</b>
    </div>
);

const ProtectionEngine = ({ refreshButton, subtitle }: ProtectionEngineProps) => {
    const [status, setStatus] = useState<SingboxStatus | null>(null);
    const [rulesync, setRulesync] = useState<RuleSyncStats | null>(null);
    const [processing, setProcessing] = useState(true);

    const getStatus = useCallback(async () => {
        try {
            setProcessing(true);
            const res = await apiClient.getSingboxStatus();
            if (res && res.status) {
                setStatus(res.status);
                setRulesync(res.rulesync);
            }
        } catch (error) {
            console.error(error);
            setStatus(null);
        } finally {
            setProcessing(false);
        }
    }, []);

    useEffect(() => {
        getStatus();
        const intervalId = setInterval(getStatus, 10000);
        return () => clearInterval(intervalId);
    }, [getStatus]);

    const running = status?.running ?? false;
    const enabled = status?.enabled ?? false;
    const uptime = formatUptime(status?.start_time);

    const renderEngineBody = () => {
        if (processing && !status) {
            return <div className="adm-engine-loading">加载中…</div>;
        }

        if (!status) {
            return <div className="adm-engine-loading">防护引擎未初始化</div>;
        }

        return (
            <div className="adm-engine">
                <div className="adm-engine-head">
                    {renderStatusBadge(running, enabled)}
                    <span className="adm-mono adm-engine-version">
                        {status.version ? 'sb' : '未知版本'}
                    </span>
                </div>

                {renderRow('运行时长', uptime ?? '–')}
                {renderRow('拦截规则条数', rulesync?.rule_count !== undefined
                    ? rulesync.rule_count.toLocaleString()
                    : '–')}
                {renderRow('规则最近同步', rulesync?.last_sync ? formatDateTime(rulesync.last_sync) : '–')}
                {renderRow('TUN 透明接管', status.tun_enabled ? '已启用' : '未启用')}
                {renderRow('WARP 隔离隧道', status.warp_enabled ? '已启用' : '未启用')}
                {running && status.pid !== undefined ? renderRow('进程 PID', status.pid) : null}

                <div className="adm-pills">
                    <span className={`adm-pill ${status.tun_enabled ? '' : 'adm-pill--danger'}`}>
                        {status.tun_enabled ? 'TUN · 透明接管' : 'TUN 未启用'}
                    </span>
                    <span className={`adm-pill ${status.warp_enabled ? 'adm-pill--mint' : ''}`}>
                        {status.warp_enabled ? 'WARP · 隔离分流' : 'WARP 未启用'}
                    </span>
                </div>

                {status.last_error && (
                    <div className="alert alert-danger" role="alert">
                        {status.last_error}
                    </div>
                )}
            </div>
        );
    };

    return (
        <Card
            title="防护引擎 (sing-box)"
            subtitle={subtitle}
            refresh={refreshButton}
        >
            {renderEngineBody()}
        </Card>
    );
};

export default ProtectionEngine;
