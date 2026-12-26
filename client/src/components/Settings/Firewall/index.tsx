import React, { useEffect, useState } from 'react';

import Card from '../../ui/Card';
import PageTitle from '../../ui/PageTitle';
import Loading from '../../ui/Loading';
import apiClient from '../../../api/Api';

interface FirewallStatus {
    applied: boolean;
    applied_at?: string;
    rate_limit_present: boolean;
    icmp_flood_present: boolean;
    block_private_present: boolean;
    drift: boolean;
    drift_reason?: string;
}

interface FirewallConfig {
    enabled: boolean;
    tenant_interface: string;
    rate_limit: { enabled: boolean; new_conn_per_sec: number };
    icmp_flood: { enabled: boolean; burst: number };
    block_private: { enabled: boolean; cidrs: string[] };
}

const DEFAULT_CONFIG: FirewallConfig = {
    enabled: false,
    tenant_interface: 'incusbr0',
    rate_limit: { enabled: false, new_conn_per_sec: 50 },
    icmp_flood: { enabled: false, burst: 10 },
    block_private: { enabled: false, cidrs: [] },
};

const renderStatusPill = (status: FirewallStatus | null) => {
    if (!status) {
        return <span className="badge badge-secondary">● 状态未知</span>;
    }

    if (status.drift) {
        return <span className="badge badge-warning">● 配置漂移</span>;
    }

    if (status.applied) {
        return <span className="badge badge-success">● 规则已生效</span>;
    }

    return <span className="badge badge-secondary">● 未应用</span>;
};

const Firewall = () => {
    const [loading, setLoading] = useState(true);
    const [processing, setProcessing] = useState(false);
    const [status, setStatus] = useState<FirewallStatus | null>(null);
    const [cfg, setCfg] = useState<FirewallConfig>(DEFAULT_CONFIG);
    const [cidrsText, setCidrsText] = useState('');
    const [actionMsg, setActionMsg] = useState<{ text: string; type: 'success' | 'danger' } | null>(null);

    const showMsg = (text: string, type: 'success' | 'danger' = 'success') => {
        setActionMsg({ text, type });
        setTimeout(() => setActionMsg(null), 5000);
    };

    const loadData = async () => {
        try {
            const statusRes = await apiClient.getFirewallStatus();
            if (statusRes) {
                setStatus(statusRes.status || null);
                if (statusRes.config) {
                    setCfg(statusRes.config);
                    setCidrsText((statusRes.config.block_private?.cidrs || []).join('\n'));
                }
            }
        } catch (err: any) {
            showMsg(`加载防火墙配置失败: ${err.message}`, 'danger');
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        loadData();
    }, []);

    const handleSave = async () => {
        setProcessing(true);
        try {
            const cidrs = cidrsText
                .split('\n')
                .map((s) => s.trim())
                .filter(Boolean);

            const data: FirewallConfig = {
                ...cfg,
                block_private: { ...cfg.block_private, cidrs },
            };

            await apiClient.updateFirewallConfig(data);
            showMsg('防火墙配置已保存。需要点击「应用到内核」才会真正写入 nftables。');
        } catch (err: any) {
            showMsg(`保存失败: ${err.message}`, 'danger');
        } finally {
            setProcessing(false);
        }
    };

    const handleApply = async () => {
        setProcessing(true);
        try {
            await apiClient.firewallApply();
            showMsg('规则已写入内核 nftables（表 aegis_fallback）。');
            await loadData();
        } catch (err: any) {
            showMsg(`应用失败: ${err.message}`, 'danger');
        } finally {
            setProcessing(false);
        }
    };

    const handleRemove = async () => {
        setProcessing(true);
        try {
            await apiClient.firewallRemove();
            showMsg('已从内核移除 aegis_fallback 表。');
            await loadData();
        } catch (err: any) {
            showMsg(`移除失败: ${err.message}`, 'danger');
        } finally {
            setProcessing(false);
        }
    };

    if (loading) {
        return <Loading />;
    }

    const rulesEnabledCount = [
        cfg.rate_limit.enabled,
        cfg.icmp_flood.enabled,
        cfg.block_private.enabled,
    ].filter(Boolean).length;

    return (
        <div className="aegis-routing-page">
            <PageTitle
                title="主机内核防护 (nftables)"
                subtitle="网关进程外的主机级兜底防线：限速、ICMP 防洪与私网阻断。规则只写入独立的 aegis_fallback 表，绝不影响系统其它 nftables 配置。"
            />

            {actionMsg && (
                <div className={`alert alert-${actionMsg.type}`} role="alert">
                    {actionMsg.text}
                </div>
            )}

            {status?.drift && (
                <div className="alert alert-warning" role="alert">
                    <strong>配置与内核状态不一致：</strong>{status.drift_reason}
                    。请在下方点击「应用到内核」以重新写入。
                </div>
            )}

            <div className="row">
                {/* 左列：三条规则配置 */}
                <div className="col-lg-7 col-12">
                    <Card title="防护规则" subtitle="每条规则可独立开关">
                        <div className="form-group mb-3">
                            <div className="custom-control custom-switch">
                                <input
                                    type="checkbox"
                                    id="fw-enabled"
                                    className="custom-control-input"
                                    checked={cfg.enabled}
                                    onChange={(e) => setCfg({ ...cfg, enabled: e.target.checked })}
                                />
                                <label className="custom-control-label font-weight-bold" htmlFor="fw-enabled">
                                    启用主机内核防护
                                </label>
                            </div>
                        </div>

                        <div className="form-group mb-3">
                            <label className="form-label font-weight-bold small">租户网络接口</label>
                            <input
                                type="text"
                                className="form-control"
                                value={cfg.tenant_interface}
                                onChange={(e) => setCfg({ ...cfg, tenant_interface: e.target.value })}
                                placeholder="如 incusbr0（留空则对所有来源生效）"
                            />
                            <small className="form-text text-muted">
                                面向租户 VM 的网桥/网卡名，限速与私网阻断将只作用于该接口的流量。
                            </small>
                        </div>

                        <hr />

                        <div className="form-group mb-3">
                            <div className="custom-control custom-switch">
                                <input
                                    type="checkbox"
                                    id="fw-ratelimit"
                                    className="custom-control-input"
                                    checked={cfg.rate_limit.enabled}
                                    onChange={(e) => setCfg({
                                        ...cfg,
                                        rate_limit: { ...cfg.rate_limit, enabled: e.target.checked },
                                    })}
                                />
                                <label className="custom-control-label font-weight-bold" htmlFor="fw-ratelimit">
                                    新建连接限速 (rate limit)
                                </label>
                            </div>
                        </div>
                        {cfg.rate_limit.enabled && (
                            <div className="form-group mb-3 ml-4">
                                <label className="form-label small">每租户 IP 每秒新建连接上限</label>
                                <input
                                    type="number"
                                    min={1}
                                    className="form-control"
                                    style={{ maxWidth: 200 }}
                                    value={cfg.rate_limit.new_conn_per_sec}
                                    onChange={(e) => setCfg({
                                        ...cfg,
                                        rate_limit: {
                                            ...cfg.rate_limit,
                                            new_conn_per_sec: Number(e.target.value),
                                        },
                                    })}
                                />
                                <small className="form-text text-muted">
                                    超过阈值的 NEW 连接将被丢弃，抑制端口扫描与暴力连接。
                                </small>
                            </div>
                        )}

                        <hr />

                        <div className="form-group mb-3">
                            <div className="custom-control custom-switch">
                                <input
                                    type="checkbox"
                                    id="fw-icmp"
                                    className="custom-control-input"
                                    checked={cfg.icmp_flood.enabled}
                                    onChange={(e) => setCfg({
                                        ...cfg,
                                        icmp_flood: { ...cfg.icmp_flood, enabled: e.target.checked },
                                    })}
                                />
                                <label className="custom-control-label font-weight-bold" htmlFor="fw-icmp">
                                    ICMP 防洪 (flood drop)
                                </label>
                            </div>
                        </div>
                        {cfg.icmp_flood.enabled && (
                            <div className="form-group mb-3 ml-4">
                                <label className="form-label small">每秒 ICMP 包上限</label>
                                <input
                                    type="number"
                                    min={1}
                                    className="form-control"
                                    style={{ maxWidth: 200 }}
                                    value={cfg.icmp_flood.burst}
                                    onChange={(e) => setCfg({
                                        ...cfg,
                                        icmp_flood: { ...cfg.icmp_flood, burst: Number(e.target.value) },
                                    })}
                                />
                                <small className="form-text text-muted">
                                    超过该速率的 ICMP 将被丢弃。
                                </small>
                            </div>
                        )}

                        <hr />

                        <div className="form-group mb-3">
                            <div className="custom-control custom-switch">
                                <input
                                    type="checkbox"
                                    id="fw-private"
                                    className="custom-control-input"
                                    checked={cfg.block_private.enabled}
                                    onChange={(e) => setCfg({
                                        ...cfg,
                                        block_private: { ...cfg.block_private, enabled: e.target.checked },
                                    })}
                                />
                                <label className="custom-control-label font-weight-bold" htmlFor="fw-private">
                                    私网网段阻断 (block private)
                                </label>
                            </div>
                        </div>
                        {cfg.block_private.enabled && (
                            <div className="form-group mb-3 ml-4">
                                <label className="form-label small">阻断的网段列表（每行一个 CIDR）</label>
                                <textarea
                                    rows={4}
                                    className="form-control"
                                    value={cidrsText}
                                    onChange={(e) => setCidrsText(e.target.value)}
                                    placeholder={'按您的实际网络拓扑填写，例如：\n192.168.0.0/16\n172.16.0.0/12'}
                                />
                                <small className="form-text text-muted">
                                    完全自定义：填什么拦什么，代码不预置任何网段。网关本机地址会自动放行，不影响租户使用网关 DNS。
                                </small>
                            </div>
                        )}

                        <button
                            type="button"
                            className="btn btn-primary mr-2"
                            disabled={processing || rulesEnabledCount === 0}
                            onClick={handleSave}>
                            {processing ? '处理中...' : '保存配置'}
                        </button>
                        <button
                            type="button"
                            className="btn btn-success mr-2"
                            disabled={processing || !cfg.enabled || rulesEnabledCount === 0}
                            onClick={handleApply}>
                            应用到内核
                        </button>
                        <button
                            type="button"
                            className="btn btn-outline-danger"
                            disabled={processing || !status?.applied}
                            onClick={handleRemove}>
                            从内核移除
                        </button>
                    </Card>
                </div>

                {/* 右列：内核真值状态 */}
                <div className="col-lg-5 col-12">
                    <Card title="内核状态" subtitle="直接读取 nftables 内核真值，而非配置声明">
                        <div className="mb-3">{renderStatusPill(status)}</div>

                        <div className="d-flex justify-content-between mb-2">
                            <span className="text-muted">限速规则</span>
                            <span>{status?.rate_limit_present ? '✅ 存在' : '— 不存在'}</span>
                        </div>
                        <div className="d-flex justify-content-between mb-2">
                            <span className="text-muted">ICMP 防洪</span>
                            <span>{status?.icmp_flood_present ? '✅ 存在' : '— 不存在'}</span>
                        </div>
                        <div className="d-flex justify-content-between mb-2">
                            <span className="text-muted">私网阻断</span>
                            <span>{status?.block_private_present ? '✅ 存在' : '— 不存在'}</span>
                        </div>

                        <hr />

                        <small className="text-muted">
                            「应用到内核」与「从内核移除」是对主机防火墙的显式操作，仅影响 aegis_fallback 独立表。
                            网关进程的启停不会自动改写这些规则 —— 兜底防御独立于网关存活。
                        </small>
                    </Card>
                </div>
            </div>
        </div>
    );
};

export default Firewall;
