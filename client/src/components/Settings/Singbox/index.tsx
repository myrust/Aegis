import React, { useState, useEffect } from 'react';
import Card from '../../ui/Card';
import PageTitle from '../../ui/PageTitle';
import Loading from '../../ui/Loading';
import apiClient from '../../../api/Api';
import './Singbox.css';

interface SingboxStatus {
    enabled: boolean;
    running: boolean;
    pid?: number;
    start_time?: string;
    version?: string;
    binary_path: string;
    tun_enabled?: boolean;
    tun_interface?: string;
    clash_api_port: number;
    warp_enabled: boolean;
    last_error?: string;
}

interface RuleSyncStats {
    last_sync: string;
    rule_count: number;
    output_path: string;
}

interface UpdateInfo {
    current_version: string;
    latest_version: string;
    update_available: boolean;
    asset_name?: string;
}

interface RuleSetSubscription {
    tag: string;
    name: string;
    url: string;
    format: 'binary' | 'source';
    enabled: boolean;
    update_interval: string;
}

interface ThreatFeedDef {
    key: string;
    title: string;
    url: string;
    name: string;
    desc: string;
    homepage: string;
}

// Advanced threat-intelligence DNS blocklists.  Adding them through the
// AGH filter API also compiles them into the sing-box reject rule-set, so
// threats are blocked at both the DNS layer and the connection layer.
const THREAT_FEEDS: ThreatFeedDef[] = [
    {
        key: 'hagezi_tif',
        title: "HaGeZi's Threat Intelligence Feeds",
        url: 'https://adguardteam.github.io/HostlistsRegistry/assets/filter_44.txt',
        name: "HaGeZi's Threat Intelligence Feeds (恶意软件/钓鱼/僵尸网络C2/挖矿域名拦截)",
        desc: '涵盖恶意软件、钓鱼、垃圾邮件、诈骗、挖矿与僵尸网络 C2 域名，误杀率极低（官方建议搭配任意主过滤列表使用）。',
        homepage: 'https://github.com/hagezi/dns-blocklists#tif',
    },
    {
        key: 'urlhaus',
        title: 'URLHaus Malicious URL Blocklist',
        url: 'https://adguardteam.github.io/HostlistsRegistry/assets/filter_11.txt',
        name: 'URLHaus Malicious URL Blocklist (活跃木马分发域名拦截)',
        desc: '基于 abuse.ch URLHaus 数据库，专拦正在分发木马/恶意载荷的活跃恶意域名，数小时级高频更新。',
        homepage: 'https://urlhaus.abuse.ch/',
    },
];

const DEFAULT_ABUSE_SUBSCRIPTIONS: RuleSetSubscription[] = [
    {
        tag: 'ruleset-finance',
        name: '金融支付与高风控域名',
        url: 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-finance.srs',
        format: 'binary',
        enabled: true,
        update_interval: '1d',
    },
    {
        tag: 'ruleset-porn',
        name: '18+ 成人与高危风险网站',
        url: 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-porn.srs',
        format: 'binary',
        enabled: true,
        update_interval: '1d',
    },
];

const Singbox = () => {
    const [loading, setLoading] = useState(true);
    const [status, setStatus] = useState<SingboxStatus | null>(null);
    const [rulesync, setRulesync] = useState<RuleSyncStats | null>(null);
    const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);

    // Form fields
    const [enabled, setEnabled] = useState(false);
    const [autoUpdate, setAutoUpdate] = useState(true);
    const [tunEnabled, setTunEnabled] = useState(true);
    const [cloudflareTunnelToken, setCloudflareTunnelToken] = useState('');
    const [clashApiPort, setClashApiPort] = useState(9090);

    // WARP
    const [warpEnabled, setWarpEnabled] = useState(false);
    const [warpEndpoint, setWarpEndpoint] = useState('162.159.192.1:2408');
    const [warpPrivateKey, setWarpPrivateKey] = useState('');
    const [warpPublicKey, setWarpPublicKey] = useState('bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=');
    const [warpAddress, setWarpAddress] = useState('172.16.0.2/32');

    // Routing
    const [warpDomainsText, setWarpDomainsText] = useState('');
    const [subscriptions, setSubscriptions] = useState<RuleSetSubscription[]>([]);

    // Outbound security
    const [blockBitTorrent, setBlockBitTorrent] = useState(false);
    const [blockSmtp, setBlockSmtp] = useState(false);
    const [smtpPortsText, setSmtpPortsText] = useState('25, 465, 587, 2525');
    const [forceDns, setForceDns] = useState(false);
    const [dnsServer, setDnsServer] = useState('');
    const [blockDoh, setBlockDoh] = useState(false);

    // New Subscription Form Input
    const [newSubName, setNewSubName] = useState('');
    const [newSubUrl, setNewSubUrl] = useState('');
    const [newSubFormat, setNewSubFormat] = useState<'binary' | 'source'>('binary');
    const [newSubInterval, setNewSubInterval] = useState('1d');

    // Edit Subscription Modal State
    const [editingSubIndex, setEditingSubIndex] = useState<number | null>(null);
    const [editSubForm, setEditSubForm] = useState<RuleSetSubscription | null>(null);

    // Actions state
    const [actionMsg, setActionMsg] = useState<{ text: string; type: 'success' | 'danger' } | null>(null);
    const [processing, setProcessing] = useState(false);
    const [checkingWARP, setCheckingWARP] = useState(false);
    const [warpCheckResult, setWarpCheckResult] = useState<{
        ok: boolean;
        delay_ms?: number;
        endpoint: string;
        message: string;
    } | null>(null);

    // Threat feed installation state, keyed by THREAT_FEEDS[].key
    const [threatFeedStates, setThreatFeedStates] = useState<Record<string, 'installed' | 'disabled' | 'missing'>>({});
    const [threatFeedsBusy, setThreatFeedsBusy] = useState(false);

    const loadData = async () => {
        try {
            setLoading(true);
            const statusRes = await apiClient.getSingboxStatus();
            if (statusRes && statusRes.status) {
                setStatus(statusRes.status);
                setRulesync(statusRes.rulesync);
            }

            const configRes = await apiClient.getSingboxConfig();
            if (configRes) {
                setEnabled(configRes.enabled || false);
                setAutoUpdate(configRes.auto_update ?? true);
                setTunEnabled(configRes.tun_enabled ?? true);
                setCloudflareTunnelToken(configRes.cloudflare_tunnel_token || '');
                setClashApiPort(configRes.clash_api_port || 9090);

                if (configRes.warp) {
                    setWarpEnabled(configRes.warp.enabled || false);
                    setWarpEndpoint(configRes.warp.endpoint || '162.159.192.1:2408');
                    setWarpPrivateKey(configRes.warp.private_key || '');
                    setWarpPublicKey(configRes.warp.peer_public_key || 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=');
                    setWarpAddress((configRes.warp.address || ['172.16.0.2/32']).join(', '));
                }

                if (configRes.routing) {
                    setWarpDomainsText((configRes.routing.warp_domains || []).join('\n'));
                    const subs = configRes.routing.rule_set_subscriptions || [];
                    setSubscriptions(subs.length > 0 ? subs : DEFAULT_ABUSE_SUBSCRIPTIONS);
                    setBlockBitTorrent(configRes.routing.block_bittorrent || false);
                    setBlockSmtp(configRes.routing.block_smtp || false);
                    setForceDns(configRes.routing.force_dns || false);
                    setDnsServer(configRes.routing.dns_server || '');
                    setBlockDoh(configRes.routing.block_doh || false);
                    const savedPorts = configRes.routing.smtp_ports;
                    setSmtpPortsText(
                        savedPorts && savedPorts.length > 0
                            ? savedPorts.join(', ')
                            : '25, 465, 587, 2525',
                    );
                }
            }

            // Detect which threat feeds are already installed as AGH filters.
            try {
                const filtering = await apiClient.getFilteringStatus();
                const installed: Record<string, 'installed' | 'disabled' | 'missing'> = {};
                const filters = (filtering && filtering.filters) || [];
                THREAT_FEEDS.forEach((feed) => {
                    const found = filters.find((f: any) => f.url === feed.url);
                    installed[feed.key] = !found
                        ? 'missing'
                        : found.enabled
                            ? 'installed'
                            : 'disabled';
                });
                setThreatFeedStates(installed);
            } catch {
                // Filtering status is optional here; the card just shows
                // unknown state until the next reload.
            }
        } catch (err: any) {
            setActionMsg({ text: `加载配置失败: ${err.message}`, type: 'danger' });
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        loadData();
    }, []);

    const showMsg = (text: string, type: 'success' | 'danger' = 'success') => {
        setActionMsg({ text, type });
        setTimeout(() => setActionMsg(null), 5000);
    };

    const handleSave = async (e?: React.FormEvent) => {
        if (e) e.preventDefault();
        setProcessing(true);
        try {
            const warpDomains = warpDomainsText
                .split('\n')
                .map((s) => s.trim())
                .filter(Boolean);
            const addresses = warpAddress
                .split(',')
                .map((s) => s.trim())
                .filter(Boolean);
            const smtpPorts = smtpPortsText
                .split(/[,\s]+/)
                .map((s) => parseInt(s, 10))
                .filter((p) => Number.isInteger(p) && p > 0 && p < 65536);
            if (blockSmtp && smtpPorts.length === 0) {
                showMsg('封禁 SMTP 需要至少一个有效端口（如 25, 465, 587, 2525）', 'danger');
                return;
            }

            const payload = {
                enabled,
                auto_update: autoUpdate,
                tun_enabled: tunEnabled,
                cloudflare_tunnel_token: cloudflareTunnelToken.trim(),
                clash_api_port: Number(clashApiPort),
                warp: {
                    enabled: warpEnabled,
                    endpoint: warpEndpoint,
                    private_key: warpPrivateKey,
                    peer_public_key: warpPublicKey,
                    address: addresses,
                },
                routing: {
                    warp_domains: warpDomains,
                    rule_set_subscriptions: subscriptions,
                    block_bittorrent: blockBitTorrent,
                    block_smtp: blockSmtp,
                    smtp_ports: smtpPorts,
                    force_dns: forceDns,
                    dns_server: dnsServer.trim(),
                    block_doh: blockDoh,
                },
            };

            await apiClient.updateSingboxConfig(payload);
            showMsg('分流规则已成功保存并即时热重载生效！');
            await loadData();
        } catch (err: any) {
            showMsg(`保存失败: ${err.message}`, 'danger');
        } finally {
            setProcessing(false);
        }
    };

    const handleServiceControl = async (action: 'start' | 'stop' | 'restart') => {
        setProcessing(true);
        try {
            if (action === 'start') await apiClient.singboxStart();
            if (action === 'stop') await apiClient.singboxStop();
            if (action === 'restart') await apiClient.singboxRestart();
            showMsg(`网关操作 [${action}] 执行成功！`);
            await loadData();
        } catch (err: any) {
            showMsg(`网关操作失败: ${err.message}`, 'danger');
        } finally {
            setProcessing(false);
        }
    };

    const handleSyncRules = async () => {
        setProcessing(true);
        try {
            const res = await apiClient.singboxSyncRules();
            showMsg(`阻断规则已手动刷新！共聚合编译 ${res.rule_count} 条二进制 SRS 规则`);
            await loadData();
        } catch (err: any) {
            showMsg(`同步失败: ${err.message}`, 'danger');
        } finally {
            setProcessing(false);
        }
    };

    // Install a threat feed as an AGH filter.  The filter name carries a
    // content note, and once added the backend automatically compiles it
    // into the sing-box reject rule-set (DNS + connection dual-layer).
    const handleEnableThreatFeed = async (feed: ThreatFeedDef) => {
        setThreatFeedsBusy(true);
        try {
            await apiClient.addFilter({
                url: feed.url,
                name: feed.name,
                whitelist: false,
            });
            // Push the freshly downloaded lists into the sing-box
            // reject rule-set right away instead of waiting for the
            // next background sync.
            try {
                await apiClient.singboxSyncRules();
            } catch {
                // Rule sync is best-effort here; the backend also
                // re-syncs on filter updates.
            }
            showMsg(`「${feed.title}」已启用并同步进双层拦截规则库！`);
            await loadData();
        } catch (err: any) {
            showMsg(`启用「${feed.title}」失败: ${err.message}`, 'danger');
        } finally {
            setThreatFeedsBusy(false);
        }
    };

    const handleCheckUpdate = async () => {
        setProcessing(true);
        try {
            const res = await apiClient.singboxUpdateCheck();
            setUpdateInfo(res);
            if (!res.update_available) {
                showMsg(`当前内核已是最新稳定版本 (v${res.current_version})`);
            }
        } catch (err: any) {
            showMsg(`检查更新失败: ${err.message}`, 'danger');
        } finally {
            setProcessing(false);
        }
    };

    const handlePerformUpdate = async () => {
        setProcessing(true);
        try {
            await apiClient.singboxUpdatePerform();
            showMsg('sing-box 内核已成功在线热升级！');
            setUpdateInfo(null);
            await loadData();
        } catch (err: any) {
            showMsg(`升级失败: ${err.message}`, 'danger');
        } finally {
            setProcessing(false);
        }
    };

    const handleGenerateKey = async () => {
        setProcessing(true);
        try {
            const res = await apiClient.generateWARPKeyPair();
            if (res && res.private_key) {
                setWarpPrivateKey(res.private_key);
                showMsg('已成功生成 RFC 7748 X25519 密钥对！');
            }
        } catch (err: any) {
            showMsg(`生成密钥对失败: ${err.message}`, 'danger');
        } finally {
            setProcessing(false);
        }
    };

    const handleCheckWARP = async () => {
        setCheckingWARP(true);
        try {
            const res = await apiClient.checkWARPConnectivity();
            setWarpCheckResult(res);
            if (res && res.ok) {
                showMsg(`WARP 出口连通正常！握手延迟: ${res.delay_ms} ms`);
            } else {
                showMsg(res?.message || 'WARP 探测未连通', 'danger');
            }
        } catch (err: any) {
            setWarpCheckResult({
                ok: false,
                endpoint: warpEndpoint,
                message: err.message || '连通性测试请求失败',
            });
            showMsg(`连通性测试请求失败: ${err.message}`, 'danger');
        } finally {
            setCheckingWARP(false);
        }
    };

    const handleAddCustomSubscription = () => {
        if (!newSubName.trim() || !newSubUrl.trim()) {
            showMsg('请完整填写规则列表名称与规则直链 URL', 'danger');
            return;
        }
        const tag = 'ruleset-' + Math.random().toString(36).substring(2, 8);
        const newSub: RuleSetSubscription = {
            name: newSubName.trim(),
            tag,
            url: newSubUrl.trim(),
            format: newSubFormat,
            enabled: true,
            update_interval: newSubInterval,
        };
        setSubscriptions([...subscriptions, newSub]);
        setNewSubName('');
        setNewSubUrl('');
        showMsg('新规则列表已加入，请点击底部「保存并应用所有配置」生效！');
    };

    const handleRemoveSubscription = (index: number) => {
        const updated = subscriptions.filter((_, i) => i !== index);
        setSubscriptions(updated);
    };

    const handleToggleSubscription = (index: number) => {
        const updated = [...subscriptions];
        updated[index].enabled = !updated[index].enabled;
        setSubscriptions(updated);
    };

    const handleStartEditSubscription = (index: number) => {
        setEditingSubIndex(index);
        setEditSubForm({ ...subscriptions[index] });
    };

    const handleSaveEditedSubscription = () => {
        if (editingSubIndex === null || !editSubForm) return;
        if (!editSubForm.name.trim() || !editSubForm.url.trim()) {
            showMsg('规则名称与规则直链 URL 不能为空', 'danger');
            return;
        }
        const updated = [...subscriptions];
        updated[editingSubIndex] = {
            ...editSubForm,
            name: editSubForm.name.trim(),
            url: editSubForm.url.trim(),
            update_interval: editSubForm.update_interval?.trim() || '1d',
        };
        setSubscriptions(updated);
        setEditingSubIndex(null);
        setEditSubForm(null);
        showMsg('已成功修改规则订阅，请点击底部「保存并应用所有配置」生效！');
    };

    const handleCancelEditSubscription = () => {
        setEditingSubIndex(null);
        setEditSubForm(null);
    };

    if (loading) {
        return <Loading />;
    }

    const manualDomainCount = warpDomainsText.split('\n').filter((s) => s.trim()).length;

    return (
        <div className="aegis-routing-page">
            <PageTitle
                title="分流规则"
                subtitle="出站流量隔离与分流管控：自动阻断违规请求，将高风控与敏感目标隔离分流至 WARP 出站，其余流量正常出站。"
            />

            {actionMsg && (
                <div className={`alert alert-${actionMsg.type} mb-4`} role="alert">
                    {actionMsg.text}
                </div>
            )}

            {updateInfo && updateInfo.update_available && (
                <div className="alert alert-info d-flex justify-content-between align-items-center mb-4">
                    <div>
                        <strong>发现 sing-box 内核新版本：v{updateInfo.latest_version}</strong>（当前版本：v{updateInfo.current_version}）
                    </div>
                    <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        disabled={processing}
                        onClick={handlePerformUpdate}>
                        一键在线热更新
                    </button>
                </div>
            )}

            {/* 1. 顶部 4 个核心指标卡片 (整齐排列) */}
            <div className="aegis-metrics-grid">
                {/* Metric 1: 出站防护引擎 */}
                <div className="aegis-metric-card aegis-metric-card--active">
                    <div className="aegis-metric-header">
                        <span className="aegis-metric-title">出站防护网关</span>
                        <span className={`aegis-metric-pill ${status?.running ? 'aegis-metric-pill--active' : 'aegis-metric-pill--inactive'}`}>
                            {status?.running ? '运行中' : '已停止'}
                        </span>
                    </div>
                    <div className="aegis-metric-value">
                        sb
                        {status?.running && status.pid && (
                            <span className="text-muted" style={{ fontSize: '0.85rem', fontWeight: 500 }}>
                                PID: {status.pid}
                            </span>
                        )}
                    </div>
                    <div className="aegis-metric-sub">
                        {tunEnabled || status?.tun_enabled
                            ? `TUN: ${status?.tun_interface || 'aegis-tun'} (出站接管) · API: ${status?.clash_api_port || 9090}`
                            : `API: ${status?.clash_api_port || 9090} · 未启用 TUN 接管`}
                    </div>
                    <div className="aegis-metric-actions">
                        <button
                            type="button"
                            className="btn btn-xs btn-outline-success"
                            disabled={processing || status?.running}
                            onClick={() => handleServiceControl('start')}>
                            启动
                        </button>
                        <button
                            type="button"
                            className="btn btn-xs btn-outline-primary"
                            disabled={processing || !status?.running}
                            onClick={() => handleServiceControl('restart')}>
                            重启
                        </button>
                        <button
                            type="button"
                            className="btn btn-xs btn-outline-danger"
                            disabled={processing || !status?.running}
                            onClick={() => handleServiceControl('stop')}>
                            停止
                        </button>
                    </div>
                </div>

                {/* Metric 2: WARP 隔离出口 */}
                <div className="aegis-metric-card aegis-metric-card--warp">
                    <div className="aegis-metric-header">
                        <span className="aegis-metric-title">WARP 出口隔离</span>
                        <span className={`aegis-metric-pill ${warpEnabled ? 'aegis-metric-pill--warp' : 'aegis-metric-pill--inactive'}`}>
                            {warpEnabled ? '已启用' : '未开启'}
                        </span>
                    </div>
                    <div className="aegis-metric-value">
                        {manualDomainCount}
                        <span className="text-muted" style={{ fontSize: '0.85rem', fontWeight: 500 }}>
                            个敏感域名
                        </span>
                    </div>
                    <div className="aegis-metric-sub">
                        对端: {warpEndpoint || '162.159.192.1:2408'}
                    </div>
                    <div className="aegis-metric-actions">
                        <button
                            type="button"
                            className="btn btn-xs btn-outline-primary"
                            disabled={checkingWARP || !status?.running || !warpEnabled}
                            onClick={handleCheckWARP}>
                            {checkingWARP ? '探测中...' : '⚡ 测试连通性'}
                        </button>
                    </div>
                </div>

                {/* Metric 3: 出站阻断 (REJECT) */}
                <div className="aegis-metric-card aegis-metric-card--block">
                    <div className="aegis-metric-header">
                        <span className="aegis-metric-title">出站阻断 (REJECT)</span>
                        <span className="aegis-metric-pill aegis-metric-pill--active">自动同步</span>
                    </div>
                    <div className="aegis-metric-value">
                        {(rulesync?.rule_count ?? 0).toLocaleString()}
                        <span className="text-muted" style={{ fontSize: '0.85rem', fontWeight: 500 }}>
                            条规则 (SRS)
                        </span>
                    </div>
                    <div className="aegis-metric-sub">
                        阻断恶意、欺诈与风控请求
                    </div>
                    <div className="aegis-metric-actions">
                        <span className="text-muted small">
                            默认自动刷新 ·{' '}
                            <button
                                type="button"
                                className="btn btn-link btn-xs p-0 text-primary font-weight-bold"
                                style={{ verticalAlign: 'baseline', textDecoration: 'none' }}
                                disabled={processing}
                                onClick={handleSyncRules}>
                                {processing ? '刷新中...' : '手动刷新'}
                            </button>
                        </span>
                    </div>
                </div>

                {/* Metric 4: 未匹配流量 Direct */}
                <div className="aegis-metric-card aegis-metric-card--direct">
                    <div className="aegis-metric-header">
                        <span className="aegis-metric-title">常规流量出站</span>
                        <span className="aegis-metric-pill aegis-metric-pill--active">DIRECT</span>
                    </div>
                    <div className="aegis-metric-value">
                        正常出站
                        <span className="text-muted" style={{ fontSize: '0.85rem', fontWeight: 500 }}>
                            (直连)
                        </span>
                    </div>
                    <div className="aegis-metric-sub">
                        未匹配分流规则的正常流量直接出站
                    </div>
                    <div className="aegis-metric-actions">
                        <span className="text-success small font-weight-bold">
                            ✓ 默认正常直连出站
                        </span>
                    </div>
                </div>
            </div>

            {/* 2. 主体区域：两列现代控制台栅格布局 (左列：规则分流，右列：网络参数与运维) */}
            <div className="row row-cards no-gutters aegis-singbox-cols">
                {/* 左列：核心分流规则 (7 列) */}
                <div className="col-xl-7 col-lg-7 col-12">
                    {/* 敏感域名手动指定 */}
                    <Card
                        title="敏感域名分流 (走 WARP)"
                        subtitle="指定易引发风控或敏感目标域名，强制分流至 WARP 代理出站，其余流量正常直连。">
                        <div className="form-group mb-0">
                            <textarea
                                className="form-control aegis-domain-textarea"
                                rows={8}
                                value={warpDomainsText}
                                onChange={(e) => setWarpDomainsText(e.target.value)}
                                placeholder={'example-bank.com\npaypal.com\nstripe.com\nsensitive-target.org'}
                            />
                            <div className="d-flex justify-content-between align-items-center mt-2">
                                <small className="form-text text-muted">
                                    每行一个域名后缀（如填写 <code>paypal.com</code> 会自动匹配其全部子域名）。
                                </small>
                                <span className="badge badge-light">
                                    已配置 <strong>{manualDomainCount}</strong> 个隔离域名
                                </span>
                            </div>
                        </div>
                    </Card>

                    {/* 出站安全防护 */}
                    <Card
                        title="出站安全防护"
                        subtitle="网关级出站加固：阻断 BitTorrent 协议与 SMTP 垃圾邮件端口，防止内网设备滥用带宽或沦为发信僵尸。">
                        <div className="form-group mb-3">
                            <label className="custom-control custom-checkbox mb-1">
                                <input
                                    type="checkbox"
                                    className="custom-control-input"
                                    checked={blockBitTorrent}
                                    onChange={(e) => setBlockBitTorrent(e.target.checked)}
                                />
                                <span className="custom-control-label font-weight-bold">
                                    禁止 BitTorrent 协议出站
                                </span>
                            </label>
                            <div className="text-muted small" style={{ paddingLeft: '1.5rem' }}>
                                基于协议嗅探识别 BT 流量并直接拒绝，规避版权风险与带宽滥用；启用后需保存并热重载内核生效。
                            </div>
                        </div>

                        <div className="form-group mb-3">
                            <label className="custom-control custom-checkbox mb-1">
                                <input
                                    type="checkbox"
                                    className="custom-control-input"
                                    checked={blockSmtp}
                                    onChange={(e) => setBlockSmtp(e.target.checked)}
                                />
                                <span className="custom-control-label font-weight-bold">
                                    封禁 SMTP 发信端口 (仅 TCP)
                                </span>
                            </label>
                            <div className="text-muted small" style={{ paddingLeft: '1.5rem' }}>
                                防止内网被控设备对外大量发送垃圾邮件；家庭网关通常无正当发信需求，建议保持开启。
                            </div>
                        </div>

                        <div className="form-group mb-0">
                            <label className="form-label font-weight-bold small">封禁端口列表 (逗号分隔)</label>
                            <input
                                type="text"
                                className="form-control form-control-sm font-monospace"
                                value={smtpPortsText}
                                onChange={(e) => setSmtpPortsText(e.target.value)}
                                disabled={!blockSmtp}
                                placeholder="25, 465, 587, 2525"
                            />
                            <small className="form-text text-muted">
                                默认覆盖明文 25 / SSL 465 / STARTTLS 587 / 备用 2525 四个标准发信端口。
                            </small>
                        </div>

                        <hr className="my-3" />

                        {/* 强制 DNS 走网关 */}
                        <div className="form-group mb-3">
                            <label className="custom-control custom-checkbox mb-1">
                                <input
                                    type="checkbox"
                                    className="custom-control-input"
                                    checked={forceDns}
                                    onChange={(e) => setForceDns(e.target.checked)}
                                />
                                <span className="custom-control-label font-weight-bold">
                                    强制租户 DNS 走网关 (劫持 53 端口)
                                </span>
                            </label>
                            <div className="text-muted small" style={{ paddingLeft: '1.5rem' }}>
                                租户容器把 resolv.conf 指向任何外部解析器（如 8.8.8.8）时，网关一律劫持并转回本机 AdGuard，令 HaGeZi / URLHaus 过滤不可绕过；启用后需保存并热重载内核生效。
                            </div>
                        </div>

                        {forceDns && (
                            <div className="form-group mb-3" style={{ paddingLeft: '1.5rem' }}>
                                <label className="form-label font-weight-bold small">劫持目标 DNS 地址 (可选)</label>
                                <input
                                    type="text"
                                    className="form-control form-control-sm font-monospace"
                                    value={dnsServer}
                                    onChange={(e) => setDnsServer(e.target.value)}
                                    placeholder="留空 = 172.19.0.1 (TUN 接口地址，AdGuard 需监听该地址)"
                                />
                                <small className="form-text text-muted">
                                    AdGuard 的 DNS 监听地址需覆盖该地址（默认已监听 0.0.0.0 即可覆盖）。
                                </small>
                            </div>
                        )}

                        {/* 封锁公共 DoH */}
                        <div className="form-group mb-0">
                            <label className="custom-control custom-checkbox mb-1">
                                <input
                                    type="checkbox"
                                    className="custom-control-input"
                                    checked={blockDoh}
                                    onChange={(e) => setBlockDoh(e.target.checked)}
                                />
                                <span className="custom-control-label font-weight-bold">
                                    封锁公共 DoH 出口 (防加密 DNS 绕过)
                                </span>
                            </label>
                            <div className="text-muted small" style={{ paddingLeft: '1.5rem' }}>
                                强制 DNS 只覆盖明文 53 端口；租户仍可用 DoH 加密绕过。开启后按域名名单拒绝已知公共 DoH 提供商（MetaCubeX 社区名单，每日自动更新）。
                            </div>
                        </div>
                    </Card>

                    {/* 高级威胁拦截库 */}
                    <Card
                        title="高级威胁拦截库"
                        subtitle="启用社区维护的威胁情报 DNS 拦截列表。添加后会同时进入 AdGuard 过滤器与 sing-box REJECT 规则集，实现 DNS 解析层 + 出站连接层双重拦截。">
                        {THREAT_FEEDS.map((feed) => {
                            const state = threatFeedStates[feed.key] || 'missing';
                            return (
                                <div key={feed.key} className="form-group mb-3">
                                    <div className="d-flex justify-content-between align-items-center mb-1">
                                        <span className="font-weight-bold">{feed.title}</span>
                                        {state === 'installed' && (
                                            <span className="badge badge-success">已启用 · 双层拦截中</span>
                                        )}
                                        {state === 'disabled' && (
                                            <span className="badge badge-warning">已添加未启用</span>
                                        )}
                                        {state === 'missing' && (
                                            <button
                                                type="button"
                                                className="btn btn-xs btn-outline-danger"
                                                disabled={threatFeedsBusy}
                                                onClick={() => handleEnableThreatFeed(feed)}>
                                                {threatFeedsBusy ? '启用中...' : '一键启用'}
                                            </button>
                                        )}
                                    </div>
                                    <div className="text-muted small" style={{ paddingLeft: '0' }}>
                                        {feed.desc}
                                    </div>
                                    <div className="text-muted small mt-1">
                                        添加备注名：
                                        <code style={{ fontSize: '0.75rem' }}>{feed.name}</code>
                                    </div>
                                </div>
                            );
                        })}
                        <small className="form-text text-muted">
                            列表由上游每数小时自动更新（走 AdGuard 过滤器常规刷新周期），更新后会自动重新编译进 sing-box 规则集。也可在
                            「过滤器」页面单独管理或停用。
                        </small>
                    </Card>

                    {/* 外部规则列表 / URL 同步 */}
                    <Card
                        title="Abuse 防护规则集订阅 (URL 规则列表)"
                        subtitle="支持添加外部维护的风险防护规则列表直链（支持 sing-box 编译规则集 .srs 或 JSON 规则源），后台将定期拉取并自动分流至 WARP 隔离。">
                        <div className="table-responsive">
                            <table className="table table-hover aegis-sub-table">
                                <thead>
                                    <tr>
                                        <th style={{ width: '50px' }}>状态</th>
                                        <th>规则列表名称</th>
                                        <th>订阅直链 (URL)</th>
                                        <th style={{ width: '90px' }}>格式</th>
                                        <th style={{ width: '80px' }}>周期</th>
                                        <th style={{ width: '110px', textAlign: 'center' }}>操作</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {subscriptions.length === 0 ? (
                                        <tr>
                                            <td colSpan={6} className="text-center py-4 text-muted">
                                                暂无外部规则列表，请在下方表单添加自定义 URL 直链。
                                            </td>
                                        </tr>
                                    ) : (
                                        subscriptions.map((sub, idx) => (
                                            <tr key={sub.tag || idx}>
                                                <td>
                                                    <input
                                                        type="checkbox"
                                                        checked={sub.enabled}
                                                        onChange={() => handleToggleSubscription(idx)}
                                                    />
                                                </td>
                                                <td>
                                                    <div className="font-weight-bold">{sub.name}</div>
                                                    <div className="text-muted small">#{sub.tag}</div>
                                                </td>
                                                <td>
                                                    <span className="aegis-sub-table-url">
                                                        <code>{sub.url}</code>
                                                    </span>
                                                </td>
                                                <td>
                                                    <span className={`badge ${sub.format === 'binary' ? 'badge-success' : 'badge-info'}`}>
                                                        {sub.format === 'binary' ? 'SRS' : 'JSON'}
                                                    </span>
                                                </td>
                                                <td>{sub.update_interval || '1d'}</td>
                                                <td style={{ textAlign: 'center' }}>
                                                    <div className="btn-group btn-group-sm">
                                                        <button
                                                            type="button"
                                                            className="btn btn-xs btn-outline-primary mr-1"
                                                            onClick={() => handleStartEditSubscription(idx)}
                                                            title="编辑规则列表">
                                                            编辑
                                                        </button>
                                                        <button
                                                            type="button"
                                                            className="btn btn-xs btn-outline-danger"
                                                            onClick={() => handleRemoveSubscription(idx)}
                                                            title="删除规则列表">
                                                            删除
                                                        </button>
                                                    </div>
                                                </td>
                                            </tr>
                                        ))
                                    )}
                                </tbody>
                            </table>
                        </div>

                        {/* 添加自定义规则列表表单 */}
                        <div className="aegis-add-sub-box">
                            <div className="font-weight-bold small mb-2 text-dark">+ 添加自定义规则列表：</div>
                            <div className="form-row align-items-center">
                                <div className="col-md-4 mb-2 mb-md-0">
                                    <input
                                        type="text"
                                        className="form-control form-control-sm"
                                        placeholder="规则名称（如：高风险名单）"
                                        value={newSubName}
                                        onChange={(e) => setNewSubName(e.target.value)}
                                    />
                                </div>
                                <div className="col-md-5 mb-2 mb-md-0">
                                    <input
                                        type="text"
                                        className="form-control form-control-sm font-monospace"
                                        placeholder="https://.../rules.srs"
                                        value={newSubUrl}
                                        onChange={(e) => setNewSubUrl(e.target.value)}
                                    />
                                </div>
                                <div className="col-md-3">
                                    <button
                                        type="button"
                                        className="btn btn-sm btn-primary btn-block"
                                        onClick={handleAddCustomSubscription}>
                                        加入列表
                                    </button>
                                </div>
                            </div>
                        </div>
                    </Card>

                    {/* 编辑规则集订阅弹窗 Modal */}
                    {editingSubIndex !== null && editSubForm && (
                        <div
                            className="modal fade show"
                            style={{ display: 'block', backgroundColor: 'rgba(0, 0, 0, 0.55)', zIndex: 1060 }}
                            tabIndex={-1}>
                            <div className="modal-dialog modal-dialog-centered">
                                <div className="modal-content" style={{ borderRadius: '12px', border: '1px solid var(--border-color)', boxShadow: '0 20px 40px rgba(0,0,0,0.3)' }}>
                                    <div className="modal-header">
                                        <h5 className="modal-title font-weight-bold">
                                            编辑规则集订阅
                                        </h5>
                                        <button
                                            type="button"
                                            className="close"
                                            onClick={handleCancelEditSubscription}
                                            aria-label="Close">
                                            <span aria-hidden="true">&times;</span>
                                        </button>
                                    </div>
                                    <div className="modal-body">
                                        <div className="form-group mb-3">
                                            <label className="form-label font-weight-bold small">规则列表名称</label>
                                            <input
                                                type="text"
                                                className="form-control"
                                                value={editSubForm.name}
                                                onChange={(e) => setEditSubForm({ ...editSubForm, name: e.target.value })}
                                                placeholder="如：金融支付与高风控域名"
                                            />
                                        </div>
                                        <div className="form-group mb-3">
                                            <label className="form-label font-weight-bold small">订阅直链 (URL)</label>
                                            <input
                                                type="text"
                                                className="form-control font-monospace"
                                                value={editSubForm.url}
                                                onChange={(e) => setEditSubForm({ ...editSubForm, url: e.target.value })}
                                                placeholder="https://.../category.srs"
                                            />
                                            <small className="form-text text-muted">
                                                支持 sing-box 编译规则集 .srs 或 JSON 规则源
                                            </small>
                                        </div>
                                        <div className="form-row">
                                            <div className="col-md-6 form-group mb-3">
                                                <label className="form-label font-weight-bold small">规则集格式</label>
                                                <select
                                                    className="form-control"
                                                    value={editSubForm.format}
                                                    onChange={(e) => setEditSubForm({ ...editSubForm, format: e.target.value as any })}>
                                                    <option value="binary">SRS (二进制编译格式)</option>
                                                    <option value="source">JSON (源码格式)</option>
                                                </select>
                                            </div>
                                            <div className="col-md-6 form-group mb-3">
                                                <label className="form-label font-weight-bold small">更新周期</label>
                                                <input
                                                    type="text"
                                                    className="form-control"
                                                    value={editSubForm.update_interval}
                                                    onChange={(e) => setEditSubForm({ ...editSubForm, update_interval: e.target.value })}
                                                    placeholder="如：1d, 12h, 7d"
                                                />
                                            </div>
                                        </div>
                                    </div>
                                    <div className="modal-footer">
                                        <button
                                            type="button"
                                            className="btn btn-secondary"
                                            onClick={handleCancelEditSubscription}>
                                            取消
                                        </button>
                                        <button
                                            type="button"
                                            className="btn btn-primary"
                                            onClick={handleSaveEditedSubscription}>
                                            确认更新
                                        </button>
                                    </div>
                                </div>
                            </div>
                        </div>
                    )}
                </div>

                {/* 右列：网关参数与内核运维 (5 列) */}
                <div className="col-xl-5 col-lg-5 col-12">
                    {/* Cloudflare WARP 参数 */}
                    <Card
                        title="WARP (WireGuard) 出口参数"
                        subtitle="配置 Cloudflare WARP WireGuard 出站代理出口对端及密钥参数。">
                        <div className="aegis-check-box">
                            <span className="small text-secondary font-weight-bold">
                                出口连通性检测
                            </span>
                            <button
                                type="button"
                                className="btn btn-xs btn-outline-primary"
                                disabled={checkingWARP || !status?.running || !warpEnabled}
                                onClick={handleCheckWARP}>
                                {checkingWARP ? '正在探测...' : '⚡ 测试 WARP 连通性'}
                            </button>
                        </div>
                        {warpCheckResult && (
                            <div
                                className={`alert ${warpCheckResult.ok ? 'alert-success' : 'alert-warning'} py-2 px-3 mb-3 small d-flex align-items-center justify-content-between`}>
                                <div>
                                    <span className="font-weight-bold mr-1">
                                        {warpCheckResult.ok ? '✓ 连通正常' : '✗ 探测异常'}
                                    </span>
                                    <span>{warpCheckResult.message}</span>
                                </div>
                                {warpCheckResult.ok && warpCheckResult.delay_ms !== undefined && (
                                    <span className="badge badge-success font-monospace" style={{ fontSize: '0.85rem' }}>
                                        {warpCheckResult.delay_ms} ms
                                    </span>
                                )}
                            </div>
                        )}

                        <div className="form-group mb-3">
                            <label className="custom-control custom-checkbox mb-1">
                                <input
                                    type="checkbox"
                                    className="custom-control-input"
                                    checked={warpEnabled}
                                    onChange={(e) => setWarpEnabled(e.target.checked)}
                                />
                                <span className="custom-control-label font-weight-bold">启用 WARP 出站代理</span>
                            </label>
                            <div className="text-muted small" style={{ paddingLeft: '1.5rem' }}>
                                关闭后流量全部走正常直连出站
                            </div>
                        </div>

                        <div className="form-group mb-3">
                            <label className="form-label font-weight-bold small">WARP Endpoint 对端</label>
                            <input
                                type="text"
                                className="form-control form-control-sm"
                                value={warpEndpoint}
                                onChange={(e) => setWarpEndpoint(e.target.value)}
                            />
                            <small className="form-text text-muted">默认 162.159.192.1:2408</small>
                        </div>

                        <div className="form-group mb-3">
                            <label className="form-label font-weight-bold small">客户端内网 IP (CIDR)</label>
                            <input
                                type="text"
                                className="form-control form-control-sm"
                                value={warpAddress}
                                onChange={(e) => setWarpAddress(e.target.value)}
                            />
                        </div>

                        <div className="form-group mb-3">
                            <div className="d-flex justify-content-between align-items-center mb-1">
                                <label className="form-label font-weight-bold small mb-0">私钥 (Private Key)</label>
                                <button
                                    type="button"
                                    className="btn btn-xs btn-outline-secondary"
                                    onClick={handleGenerateKey}>
                                    🔑 生成 X25519 密钥对
                                </button>
                            </div>
                            <input
                                type="text"
                                className="form-control form-control-sm font-monospace"
                                value={warpPrivateKey}
                                onChange={(e) => setWarpPrivateKey(e.target.value)}
                                placeholder="Base64 私钥"
                            />
                        </div>

                        <div className="form-group mb-0">
                            <label className="form-label font-weight-bold small">服务端公钥 (Peer Public Key)</label>
                            <input
                                type="text"
                                className="form-control form-control-sm font-monospace"
                                value={warpPublicKey}
                                onChange={(e) => setWarpPublicKey(e.target.value)}
                            />
                        </div>
                    </Card>

                    {/* 出站接管模式与远程穿透 (Sing-box 1.15) */}
                    <Card
                        title="出站接管模式与远程穿透 (Sing-box 1.15)"
                        subtitle="支持原生 TUN 路由接管（免任何 nftables 脚本）及 Cloudflare Zero Trust 远程隧道。">
                        <div className="form-group mb-3">
                            <label className="custom-control custom-checkbox mb-1">
                                <input
                                    type="checkbox"
                                    className="custom-control-input"
                                    checked={tunEnabled}
                                    onChange={(e) => setTunEnabled(e.target.checked)}
                                />
                                <span className="custom-control-label font-weight-bold">
                                    启用原生 TUN 出站接管 (auto_route & auto_redirect)
                                </span>
                            </label>
                            <div className="text-muted small" style={{ paddingLeft: '1.5rem' }}>
                                自动接管系统出站流量及 Incus/Docker 容器网络，无需任何外部 nftables 转发脚本。
                            </div>
                        </div>

                        <div className="form-group mb-3">
                            <label className="form-label font-weight-bold small">
                                Cloudflare Zero Trust Tunnel Token (远程穿透，选填)
                            </label>
                            <input
                                type="password"
                                className="form-control form-control-sm font-monospace"
                                value={cloudflareTunnelToken}
                                onChange={(e) => setCloudflareTunnelToken(e.target.value)}
                                placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6..."
                            />
                            <small className="form-text text-muted">
                                无公网 IP 时填入，sing-box 内置 cloudflared 入站将建立安全隧道直达 Web 控制台。
                            </small>
                        </div>

                        <div className="form-row">
                            <div className="col-6">
                                <label className="form-label font-weight-bold small">Clash API 端口</label>
                                <input
                                    type="number"
                                    className="form-control form-control-sm"
                                    value={clashApiPort}
                                    onChange={(e) => setClashApiPort(Number(e.target.value))}
                                />
                            </div>
                        </div>
                    </Card>

                    {/* 内核维护与自动更新 */}
                    <Card title="内核维护与自动更新">
                        <div className="d-flex justify-content-between align-items-center mb-3">
                            <div>
                                <div className="font-weight-bold small">sb · 出站内核</div>
                                <div className="text-muted small"><code>{status?.binary_path}</code></div>
                            </div>
                            <button
                                type="button"
                                className="btn btn-xs btn-outline-secondary"
                                disabled={processing}
                                onClick={handleCheckUpdate}>
                                🔍 检查 Release
                            </button>
                        </div>

                        <div className="form-group mb-0">
                            <label className="custom-control custom-checkbox mb-1">
                                <input
                                    type="checkbox"
                                    className="custom-control-input"
                                    checked={autoUpdate}
                                    onChange={(e) => setAutoUpdate(e.target.checked)}
                                />
                                <span className="custom-control-label font-weight-bold small">启用内核后台自动检测更新</span>
                            </label>
                            <div className="text-muted small" style={{ paddingLeft: '1.5rem' }}>
                                仅检测 1.15 系列内的最新稳定版（该系列尚无稳定版时采用最新预发布版）
                            </div>
                        </div>
                    </Card>
                </div>
            </div>

            {/* 3. 吸底保存栏 */}
            <div className="aegis-sticky-save-bar">
                <div>
                    <span className="font-weight-bold text-dark">配置已就绪？</span>
                    <span className="text-muted small ml-2 d-none d-sm-inline">
                        保存后后台将自动热重载内核与分流路由，无需重启机器。
                    </span>
                </div>
                <button
                    type="button"
                    className="btn btn-success btn-capsule px-5 py-2 font-weight-bold"
                    disabled={processing}
                    onClick={() => handleSave()}>
                    {processing ? '正在保存并热重载...' : '保存并应用所有配置'}
                </button>
            </div>
        </div>
    );
};

export default Singbox;
