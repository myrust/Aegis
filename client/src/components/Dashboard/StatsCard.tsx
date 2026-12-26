import React, { useEffect, useState } from 'react';
import cn from 'clsx';

import { formatNumber } from '../../helpers/helpers';
import Line from '../ui/Line';

import './StatsCard.css';

export const STATS_CARD_VARIANTS = {
    QUERIES: 'queries',
    REJECT: 'queries',
    ADS: 'ads',
    THREATS: 'threats',
    ADULT: 'adult',
    WARP: 'adult',
} as const;

type StatsCardVariant = typeof STATS_CARD_VARIANTS[keyof typeof STATS_CARD_VARIANTS];

const CHART_COLORS: Record<StatsCardVariant, string> = {
    queries: '#00e5c8',
    ads: '#00e5c8',
    threats: '#0066ff',
    adult: '#0066ff',
};

const CHART_COLORS_LIGHT: Record<StatsCardVariant, string> = {
    queries: '#007a6c',
    ads: '#007a6c',
    threats: '#0052cc',
    adult: '#0052cc',
};

const VARIANT_LABELS: Record<StatsCardVariant, string> = {
    queries: '出站阻断总数 (Reject)',
    ads: 'DNS 规则拦截总数',
    threats: '威胁/欺诈网站拦截',
    adult: 'WARP 隔离分流总数',
};

type Props = {
    total: number;
    lineData: number[];
    title: React.ReactNode;
    variant: StatsCardVariant;
    percent?: number;
};

export const StatsCard = ({ total, lineData, percent, title, variant }: Props) => {
    const showPercent = typeof percent === 'number';
    const [isDark, setIsDark] = useState(document.body.dataset.theme === 'dark');

    useEffect(() => {
        const observer = new MutationObserver(() => {
            setIsDark(document.body.dataset.theme === 'dark');
        });
        observer.observe(document.body, { attributes: true, attributeFilter: ['data-theme'] });
        return () => observer.disconnect();
    }, []);

    const accentColor = isDark ? CHART_COLORS[variant] : CHART_COLORS_LIGHT[variant];
    const defaultLabel = VARIANT_LABELS[variant];

    return (
        <div className={cn('adm-tile', 'aegis-kpi-card', `aegis-kpi-card--${variant}`)}>
            <div className="t">
                <span>{defaultLabel}</span>
                {showPercent && <span className="adm-mono">{Math.round(percent)}%</span>}
            </div>

            <div className="aegis-kpi-number adm-mono">{formatNumber(total)}</div>

            <div className="aegis-kpi-chart">
                <Line data={lineData} color={accentColor} />
            </div>

            <div className="aegis-kpi-title">{title}</div>
        </div>
    );
};

export default StatsCard;
