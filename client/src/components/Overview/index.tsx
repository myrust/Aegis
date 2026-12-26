import React, { useEffect, useMemo, useState } from 'react';

import { connect } from 'react-redux';

import { getStats, getStatsConfig } from '../../actions/stats';
import apiClient from '../../api/Api';
import { RootState, StatsData } from '../../initialState';
import './Overview.css';

const R = 46;
const RING_CIRC = 2 * Math.PI * R;
const MINI_R = 21;
const MINI_CIRC = 2 * Math.PI * MINI_R;
const ARC_LEN = 55; // visual fill scale for the arc gauge path

const fmtInt = (n: number) => n.toLocaleString('en-US');

const fmtCompact = (n: number) =>
    n >= 1000 ? `${(n / 1000).toFixed(1)}k` : `${Math.round(n)}`;

const pct = (num: number, den: number) =>
    den > 0 ? (num / den) * 100 : 0;

interface SingboxStatus {
    running: boolean;
    version?: string;
    tun_enabled?: boolean;
    tun_interface?: string;
    clash_api_port?: number;
}

const Overview = ({ stats, getStats: fetchStats, getStatsConfig: fetchStatsConfig }: {
    stats: StatsData;
    getStats: (...args: unknown[]) => unknown;
    getStatsConfig: (...args: unknown[]) => unknown;
}) => {
    const [sbStatus, setSbStatus] = useState<SingboxStatus | null>(null);

    useEffect(() => {
        fetchStats();
        fetchStatsConfig();
        apiClient.getSingboxStatus()
            .then((res: any) => setSbStatus(res))
            .catch(() => setSbStatus(null));

        const poll = setInterval(() => {
            fetchStats();
            apiClient.getSingboxStatus()
                .then((res: any) => setSbStatus(res))
                .catch(() => setSbStatus(null));
        }, 10_000);

        return () => {
            clearInterval(poll);
        };
    }, []);

    const {
        numDnsQueries, numBlockedFiltering, dnsQueries, blockedFiltering,
        timeUnits, topBlockedDomains, topClients,
        numSingboxReject = 0, numSingboxWARP = 0, numSingboxDirect = 0,
    } = stats;

    const blockRate = pct(numBlockedFiltering, numDnsQueries);
    const allowed = numDnsQueries - numBlockedFiltering;
    const warpShare = pct(numSingboxWARP, numSingboxDirect + numSingboxWARP + numSingboxReject);

    /* ---- derived series ---- */
    const areaCharts = useMemo(() => {
        const build = (series: number[], h: number) => {
            if (!series.length) return { line: '', area: '' };
            const max = Math.max(...series, 1);
            const step = 560 / Math.max(series.length - 1, 1);
            const pts = series.map((v, i) => [i * step, h - (v / max) * (h - 8) - 4]);
            const line = pts.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
            return { line, area: `${line} L560,${h} L0,${h} Z` };
        };
        return {
            queries: build(dnsQueries, 132),
            blocked: build(blockedFiltering, 132),
        };
    }, [dnsQueries, blockedFiltering]);

    /* WARP flow split for the flow map */
    const totalOut = numSingboxDirect + numSingboxWARP;
    const directShare = pct(numSingboxDirect, totalOut);
    const warpFlowShare = pct(numSingboxWARP, totalOut);

    /* tenant heat rows: top clients by volume */
    const heatRows = useMemo(() => {
        const rows = [...topClients]
            .sort((a, b) => b.count - a.count)
            .slice(0, 4)
            .map((c) => {
                const cells = 24;
                const fill = Math.min(
                    cells,
                    Math.max(1, Math.round((c.count / Math.max(topClients[0]?.count || 1, 1)) * cells)),
                );
                return { name: c.name, count: c.count, fill };
            });
        return rows;
    }, [topClients]);


    return (
        <div className="ovd">
                        {/* ============ ROW 1 ============ */}
            <div className="ovd-sec">
                <div className="ovd-grid-hero">

                    <div className="ovd-tile">
                        <div className="ovd-tile-label">DNS 拦截大盘 · {timeUnits || '24H'}</div>
                        {numDnsQueries > 0 ? (
                            <div className="ovd-ring-row">
                                <div className="ovd-ring">
                                    <svg width="110" height="110" viewBox="0 0 110 110">
                                        <defs>
                                            <linearGradient id="ovd-grad" x1="0" y1="0" x2="1" y2="1">
                                                <stop offset="0" className="ovd-grad-ring-0" />
                                                <stop offset="1" className="ovd-grad-ring-1" />
                                            </linearGradient>
                                        </defs>
                                        <circle cx="55" cy="55" r={R} fill="none" className="ovd-track-ring" strokeWidth="11" />
                                        <circle
                                            cx="55" cy="55" r={R} fill="none"
                                            stroke="url(#ovd-grad)" strokeWidth="11" strokeLinecap="round"
                                            strokeDasharray={`${(Math.min(blockRate, 100) / 100 * RING_CIRC).toFixed(1)} ${RING_CIRC.toFixed(1)}`}
                                        />
                                    </svg>
                                    <div className="ovd-ring-num">
                                        <b className="ovd-mono">{blockRate.toFixed(1)}%</b>
                                        <i>拦截率</i>
                                    </div>
                                </div>
                                <div className="ovd-ring-caps">
                                    <div>总查询<b className="ovd-mono">{fmtInt(numDnsQueries)}</b></div>
                                    <div>已拦截<b className="ovd-mono">{fmtInt(numBlockedFiltering)}</b></div>
                                    <div>安全放行<b className="ovd-mono">{fmtInt(allowed)}</b></div>
                                </div>
                            </div>
                        ) : (
                            <div className="ovd-ring-row">
                                <div className="ovd-sk" style={{ width: 110, height: 110, borderRadius: '50%' }} />
                                <div className="ovd-ring-caps">
                                    <div>总查询<div className="ovd-sk" style={{ width: 90, height: 14, marginTop: 3 }} /></div>
                                    <div>已拦截<div className="ovd-sk" style={{ width: 90, height: 14, marginTop: 3 }} /></div>
                                </div>
                            </div>
                        )}
                        <div className="ovd-pills">
                            <span className="ovd-pill">WARP 隧道 {warpShare.toFixed(1)}%</span>
                            <span className="ovd-pill ovd-pill--mint">出站拒绝 {fmtInt(numSingboxReject)}</span>
                        </div>
                    </div>

                    <div className="ovd-tile">
                        <div className="ovd-tile-label">WARP 出口状态</div>
                        <div className="ovd-ring-row" style={{ justifyContent: 'center' }}>
                            <div className="ovd-ring">
                                <svg width="110" height="110" viewBox="0 0 110 110">
                                    <circle cx="55" cy="55" r={R} fill="none" className="ovd-track-ring" strokeWidth="11" />
                                    <circle
                                        cx="55" cy="55" r={R} fill="none"
                                        stroke="url(#ovd-grad)" strokeWidth="11" strokeLinecap="round"
                                        strokeDasharray={`${sbStatus?.running ? RING_CIRC : 0} ${RING_CIRC}`}
                                    />
                                </svg>
                                <div className="ovd-ring-num">
                                    <b>{sbStatus?.running ? '在线' : '离线'}</b>
                                    <i>{sbStatus?.tun_enabled ? sbStatus.tun_interface || 'aegis-tun' : 'TUN 已关闭'}</i>
                                </div>
                            </div>
                        </div>
                        <div className="ovd-pills" style={{ justifyContent: 'center' }}>
                            <span className={`ovd-pill ${sbStatus?.running ? 'ovd-pill--mint' : ''}`}>
                                {sbStatus?.version ? 'sb' : 'sing-box 未运行'}
                            </span>
                        </div>
                    </div>

                    <div className="ovd-tile">
                        <div className="ovd-tile-label">查询 vs 拦截 · 趋势</div>
                        <div className="ovd-legend">
                            <span><i className="ovd-dot-cyan" />总查询</span>
                            <span><i className="ovd-dot-mint" />拦截量</span>
                        </div>
                        <svg width="100%" height="132" viewBox="0 0 560 132" preserveAspectRatio="none">
                            <defs>
                                <linearGradient id="ovd-ac" x1="0" y1="0" x2="0" y2="1">
                                    <stop offset="0" className="ovd-grad-ac-0" />
                                    <stop offset="1" className="ovd-grad-ac-1" />
                                </linearGradient>
                                <linearGradient id="ovd-am" x1="0" y1="0" x2="0" y2="1">
                                    <stop offset="0" className="ovd-grad-am-0" />
                                    <stop offset="1" className="ovd-grad-am-1" />
                                </linearGradient>
                            </defs>
                            {areaCharts.blocked.area && <path d={areaCharts.blocked.area} fill="url(#ovd-am)" />}
                            {areaCharts.blocked.line && <path d={areaCharts.blocked.line} fill="none" className="ovd-line-mint" strokeWidth="2.2" />}
                            {areaCharts.queries.area && <path d={areaCharts.queries.area} fill="url(#ovd-ac)" />}
                            {areaCharts.queries.line && <path d={areaCharts.queries.line} fill="none" className="ovd-line-cyan" strokeWidth="2.2" />}
                            {!areaCharts.queries.line && (
                                <text x="280" y="70" textAnchor="middle" className="ovd-empty-text" fontSize="11">暂无序列数据</text>
                            )}
                        </svg>
                    </div>
                </div>
            </div>

            {/* ============ ROW 2 ============ */}
            <div className="ovd-sec">
                <div className="ovd-sec-head">
                    <span className="ovd-sec-bar" />
                    <h3>流量与拦截明细</h3>
                    <span className="ovd-sec-sub">TOP 拦截来源 · 出站流转 · sing-box 出口</span>
                </div>
                <div className="ovd-grid-9">

                    <div className="ovd-tile ovd-g3">
                        <div className="ovd-tile-label">TOP 拦截来源 · 域名</div>
                        {topBlockedDomains.length > 0 ? (
                            <div className="ovd-toplist">
                                {topBlockedDomains.slice(0, 4).map((d, i) => (
                                    <div className={`ovd-trow ${i % 2 ? 'ovd-trow--mint' : ''}`} key={d.name}>
                                        <span className="ovd-trow-rank ovd-mono">{i + 1}</span>
                                        <span className="ovd-trow-host">{d.name}</span>
                                        <svg className="ovd-spark" width="70" height="16" viewBox="0 0 70 16">
                                            <polyline
                                                points={Array.from({ length: 8 }, (_, k) => {
                                                    const idx = Math.floor((dnsQueries.length - 1) * k / 7);
                                                    const v = dnsQueries[idx] || 0;
                                                    const max = Math.max(...dnsQueries, 1);
                                                    return `${(k * 10).toFixed(1)},${(16 - (v / max) * 12 - 2).toFixed(1)}`;
                                                }).join(' ')}
                                                className={i % 2 ? 'ovd-line-mint' : 'ovd-line-cyan'}
                                            />
                                        </svg>
                                        <span className="ovd-trow-cnt ovd-mono">{fmtInt(d.count)}</span>
                                    </div>
                                ))}
                            </div>
                        ) : (
                            <div className="ovd-toplist">
                                {[0, 1, 2, 3].map((i) => (
                                    <div className="ovd-sk" key={i} style={{ height: 16 }} />
                                ))}
                            </div>
                        )}
                    </div>

                    <div className="ovd-tile ovd-g4">
                        <div className="ovd-tile-label">出站流转 · 当前窗口</div>
                        <div className="ovd-flow">
                            <div className="ovd-fnode">
                                <div className="ovd-fnode-glyph">53</div>
                                <b>AGH DNS</b>
                                <small>10.10.0.1</small>
                                <span className="ovd-fnode-cap">过滤裁决</span>
                            </div>
                            <div className="ovd-farrow">
                                <span className="ovd-farrow-tag">放行 {(100 - blockRate).toFixed(1)}%</span>
                                <span className="ovd-farrow-line" />
                                <span className="ovd-farrow-dot" />
                            </div>
                            <div className="ovd-fnode">
                                <div className="ovd-fnode-glyph ovd-fnode-glyph--sb">SB</div>
                                <b>sing-box</b>
                                <small>{sbStatus?.tun_enabled ? sbStatus.tun_interface || 'TUN' : 'TUN 已关闭'}</small>
                                <span className="ovd-fnode-cap">7895 · {sbStatus?.clash_api_port || 9090}</span>
                            </div>
                            <div className="ovd-farrow">
                                <span className="ovd-farrow-tag">WARP {warpFlowShare.toFixed(1)}%</span>
                                <span className="ovd-farrow-line ovd-farrow-line--mint" />
                                <span className="ovd-farrow-dot" />
                            </div>
                            <div className="ovd-fnode">
                                <div className="ovd-fnode-glyph ovd-fnode-glyph--net">☁</div>
                                <b>出口网络</b>
                                <small>WARP / Direct</small>
                                <span className="ovd-fnode-cap">Direct {directShare.toFixed(1)}%</span>
                            </div>
                        </div>
                        <div className="ovd-legend" style={{ marginTop: 12, justifyContent: 'center' }}>
                            <span><i className="ovd-dot-cyan" />拒绝 {fmtInt(numSingboxReject)}</span>
                            <span><i className="ovd-dot-mint" />WARP {fmtInt(numSingboxWARP)}</span>
                            <span><i className="ovd-dot-violet" />直连 {fmtInt(numSingboxDirect)}</span>
                        </div>
                    </div>

                    <div className="ovd-tile ovd-g2">
                        <div className="ovd-tile-label">sing-box 出口 · 环比窗口</div>
                        <div className="ovd-dual">
                            <div className="ovd-dual-item">
                                <div className="ovd-mini-ring">
                                    <svg width="54" height="54" viewBox="0 0 54 54">
                                        <circle cx="27" cy="27" r={MINI_R} fill="none" className="ovd-track-ring" strokeWidth="6" />
                                        <circle
                                            cx="27" cy="27" r={MINI_R} fill="none"
                                            className="ovd-line-cyan" strokeWidth="6" strokeLinecap="round"
                                            strokeDasharray={`${(pct(numSingboxReject, numDnsQueries) / 100 * MINI_CIRC).toFixed(1)} ${MINI_CIRC}`}
                                        />
                                    </svg>
                                    <span className="ovd-mini-ring-num ovd-mono">
                                        {pct(numSingboxReject, numDnsQueries).toFixed(0)}%
                                    </span>
                                </div>
                                <div className="ovd-dual-info">
                                    <b>出站拒绝</b>
                                    <small>{fmtInt(numSingboxReject)} 次</small>
                                </div>
                            </div>
                            <div className="ovd-dual-item">
                                <div className="ovd-mini-ring">
                                    <svg width="54" height="54" viewBox="0 0 54 54">
                                        <circle cx="27" cy="27" r={MINI_R} fill="none" className="ovd-track-ring" strokeWidth="6" />
                                        <circle
                                            cx="27" cy="27" r={MINI_R} fill="none"
                                            className="ovd-line-mint" strokeWidth="6" strokeLinecap="round"
                                            strokeDasharray={`${(pct(numSingboxWARP, Math.max(totalOut, 1)) / 100 * MINI_CIRC).toFixed(1)} ${MINI_CIRC}`}
                                        />
                                    </svg>
                                    <span className="ovd-mini-ring-num ovd-mono">
                                        {pct(numSingboxWARP, Math.max(totalOut, 1)).toFixed(0)}%
                                    </span>
                                </div>
                                <div className="ovd-dual-info">
                                    <b>WARP 隧道</b>
                                    <small>{fmtInt(numSingboxWARP)} 次</small>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>
            </div>

            {/* ============ ROW 3 ============ */}
            <div className="ovd-sec">
                <div className="ovd-sec-head">
                    <span className="ovd-sec-bar" />
                    <h3>租户与规则集</h3>
                    <span className="ovd-sec-sub">Incus 容器查询热力 · 过滤规则订阅状态</span>
                </div>
                <div className="ovd-grid-9">

                    <div className="ovd-tile ovd-g4">
                        <div className="ovd-tile-label">租户容器 · 查询热力</div>
                        {heatRows.length > 0 ? (
                            <div className="ovd-dots">
                                {heatRows.map((row, ri) => {
                                    const onCls = ri % 2 ? 'ovd-cell ovd-cell--m' : 'ovd-cell ovd-cell--c';
                                    return (
                                        <div className="ovd-drow" key={row.name}>
                                            <span className="ovd-drow-lab">{row.name}</span>
                                            <span className="ovd-drow-cells">
                                                {Array.from({ length: 24 }, (_, ci) => (
                                                    <span key={ci} className={ci < row.fill ? onCls : 'ovd-cell'} />
                                                ))}
                                            </span>
                                            <span className="ovd-drow-num ovd-mono">{fmtCompact(row.count)}</span>
                                        </div>
                                    );
                                })}
                            </div>
                        ) : (
                            <div className="ovd-dots">
                                {[0, 1, 2, 3].map((i) => (
                                    <div className="ovd-sk" key={i} style={{ height: 12 }} />
                                ))}
                            </div>
                        )}
                    </div>

                    <div className="ovd-tile ovd-g3">
                        <div className="ovd-tile-label">WARP 延迟 · 出口质量</div>
                        <div className="ovd-arcs">
                            <div className="ovd-arc">
                                <svg width="86" height="52" viewBox="0 0 86 52">
                                    <path d="M8,48 A35,35 0 0 1 78,48" fill="none" className="ovd-track-ring" strokeWidth="7" strokeLinecap="round" />
                                    <path
                                        d="M8,48 A35,35 0 0 1 78,48" fill="none"
                                        stroke="url(#ovd-grad)" strokeWidth="7" strokeLinecap="round"
                                        strokeDasharray={`${(ARC_LEN * (sbStatus?.running ? 0.7 : 0)).toFixed(1)} 110`}
                                    />
                                </svg>
                                <b className="ovd-mono">{sbStatus?.running ? '—' : '—'}<small style={{ fontSize: 10.5, color: 'var(--ovd-faint)' }}> ms</small></b>
                                <small>出口延迟</small>
                                <div className="ovd-arc-delta">{sbStatus?.running ? '运行中 · Clash API' : '等待出口数据'}</div>
                            </div>
                            <div className="ovd-arc">
                                <svg width="86" height="52" viewBox="0 0 86 52">
                                    <path d="M8,48 A35,35 0 0 1 78,48" fill="none" className="ovd-track-ring" strokeWidth="7" strokeLinecap="round" />
                                    <path
                                        d="M8,48 A35,35 0 0 1 78,48" fill="none"
                                        stroke="url(#ovd-grad)" strokeWidth="7" strokeLinecap="round"
                                        strokeDasharray={`${(pct(numSingboxWARP, Math.max(totalOut, 1)) / 100 * 110 * 0.55).toFixed(1)} 110`}
                                    />
                                </svg>
                                <b className="ovd-mono">
                                    {fmtCompact(numSingboxWARP)}
                                </b>
                                <small>WARP 吞吐</small>
                                <div className="ovd-arc-delta">{numSingboxDirect > 0 ? `直连 ${fmtCompact(numSingboxDirect)}` : '无直连'}</div>
                            </div>
                        </div>
                    </div>

                    <div className="ovd-tile ovd-g2">
                        <div className="ovd-tile-label">规则集同步 · 拦截构成</div>
                        <div className="ovd-dual">
                            {topBlockedDomains.slice(0, 3).map((d, i) => {
                                const colors = ['ovd-line-cyan', 'ovd-line-mint', 'ovd-line-violet'];
                                const share = pct(d.count, numBlockedFiltering);
                                return (
                                    <div className="ovd-dual-item" key={d.name}>
                                        <div className="ovd-mini-ring">
                                            <svg width="54" height="54" viewBox="0 0 54 54">
                                                <circle cx="27" cy="27" r={MINI_R} fill="none" className="ovd-track-ring" strokeWidth="6" />
                                                <circle
                                                    cx="27" cy="27" r={MINI_R} fill="none"
                                                    className={colors[i]} strokeWidth="6" strokeLinecap="round"
                                                    strokeDasharray={`${(share / 100 * MINI_CIRC).toFixed(1)} ${MINI_CIRC}`}
                                                />
                                            </svg>
                                            <span className="ovd-mini-ring-num ovd-mono">{share.toFixed(0)}%</span>
                                        </div>
                                        <div className="ovd-dual-info">
                                            <b>{d.name}</b>
                                            <small>{fmtInt(d.count)} 次 · {share.toFixed(1)}% 拦截构成</small>
                                        </div>
                                    </div>
                                );
                            })}
                            {topBlockedDomains.length === 0 && (
                                <div className="ovd-dual">
                                    {[0, 1, 2].map((i) => (
                                        <div className="ovd-sk" key={i} style={{ height: 40 }} />
                                    ))}
                                </div>
                            )}
                        </div>
                    </div>
                </div>
            </div>
        </div>
    );
};

const mapStateToProps = (state: RootState) => {
    const { stats } = state;
    return { stats };
};

export default connect(mapStateToProps, {
    getStats,
    getStatsConfig,
})(Overview as React.ComponentType<any>);
