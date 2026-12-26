import React, { useEffect } from 'react';

import { HashLink as Link } from 'react-router-hash-link';
import { Trans, useTranslation } from 'react-i18next';
import classNames from 'classnames';

import Statistics from './Statistics';
import Counters from './Counters';
import Clients from './Clients';
import ProtectionEngine from './ProtectionEngine';
import QueriedDomains from './QueriedDomains';
import BlockedDomains from './BlockedDomains';
import { DISABLE_PROTECTION_TIMINGS, ONE_SECOND_IN_MS, SETTINGS_URLS, TIME_UNITS } from '../../helpers/constants';
import { msToSeconds, msToMinutes, msToHours, msToDays } from '../../helpers/helpers';

import Loading from '../ui/Loading';
import './Dashboard.css';

import Dropdown from '../ui/Dropdown';
import UpstreamResponses from './UpstreamResponses';

import UpstreamAvgTime from './UpstreamAvgTime';
import { AccessData, DashboardData, StatsData } from '../../initialState';

interface DashboardProps {
    dashboard: DashboardData;
    stats: StatsData;
    access: AccessData;
    getStats: (...args: unknown[]) => unknown;
    getStatsConfig: (...args: unknown[]) => unknown;
    toggleProtection: (...args: unknown[]) => unknown;
    getClients: (...args: unknown[]) => unknown;
    getAccessList: () => (dispatch: any) => void;
}

const Dashboard = ({
    getAccessList,
    getStats,
    getStatsConfig,
    dashboard: { protectionEnabled, processingProtection, protectionDisabledDuration },
    toggleProtection,
    stats,
    access,
}: DashboardProps) => {
    const { t } = useTranslation();
    const [refreshingKey, setRefreshingKey] = React.useState<string | null>(null);

    const getAllStats = async () => {
        setRefreshingKey('all');
        try {
            await Promise.all([
                getAccessList(),
                getStats(),
                getStatsConfig(),
            ]);
        } finally {
            setRefreshingKey(null);
        }
    };

    const handleCardRefresh = async (cardKey: string) => {
        setRefreshingKey(cardKey);
        try {
            await getStats();
        } finally {
            setRefreshingKey(null);
        }
    };

    const renderCardRefreshButton = (cardKey: string) => (
        <button
            type="button"
            className="btn btn-icon btn-outline-primary btn-sm"
            title={t('refresh_btn')}
            disabled={refreshingKey === cardKey || refreshingKey === 'all'}
            onClick={() => handleCardRefresh(cardKey)}>
            <svg className={classNames('icons icon12', { 'aegis-spin': refreshingKey === cardKey || refreshingKey === 'all' })}>
                <use xlinkHref="#refresh" />
            </svg>
        </button>
    );

    useEffect(() => {
        getAllStats();
    }, []);
    const getSubtitle = () => {
        if (!stats.enabled) {
            return t('stats_disabled_short');
        }

        const msIn7Days = 604800000;

        if (stats.timeUnits === TIME_UNITS.HOURS && stats.interval === msIn7Days) {
            return t('for_last_days', { count: msToDays(stats.interval) });
        }

        return stats.timeUnits === TIME_UNITS.HOURS
            ? t('for_last_hours', { count: msToHours(stats.interval) })
            : t('for_last_days', { count: msToDays(stats.interval) });
    };

    const statsProcessing = stats.processingStats || stats.processingGetConfig || access.processing;
    const isInitialLoading = !stats.dnsQueries && statsProcessing;

    const subtitle = getSubtitle();

    const DISABLE_PROTECTION_ITEMS = [
        {
            text: t('disable_for_seconds', { count: msToSeconds(DISABLE_PROTECTION_TIMINGS.HALF_MINUTE) }),
            disableTime: DISABLE_PROTECTION_TIMINGS.HALF_MINUTE,
        },
        {
            text: t('disable_for_minutes', { count: msToMinutes(DISABLE_PROTECTION_TIMINGS.MINUTE) }),
            disableTime: DISABLE_PROTECTION_TIMINGS.MINUTE,
        },
        {
            text: t('disable_for_minutes', { count: msToMinutes(DISABLE_PROTECTION_TIMINGS.TEN_MINUTES) }),
            disableTime: DISABLE_PROTECTION_TIMINGS.TEN_MINUTES,
        },
        {
            text: t('disable_for_hours', { count: msToHours(DISABLE_PROTECTION_TIMINGS.HOUR) }),
            disableTime: DISABLE_PROTECTION_TIMINGS.HOUR,
        },
        {
            text: t('disable_until_tomorrow'),
            disableTime: DISABLE_PROTECTION_TIMINGS.TOMORROW,
        },
    ];

    const getDisableProtectionItems = () =>
        Object.values(DISABLE_PROTECTION_ITEMS).map((item: any, index: any) => (
            <div
                key={`disable_timings_${index}`}
                className="dropdown-item"
                onClick={() => {
                    toggleProtection(protectionEnabled, item.disableTime - ONE_SECOND_IN_MS);
                }}>
                {item.text}
            </div>
        ));

    const getRemaningTimeText = (milliseconds: any) => {
        if (!milliseconds) {
            return '';
        }

        const date = new Date(milliseconds);
        const hh = date.getUTCHours();
        const mm = `0${date.getUTCMinutes()}`.slice(-2);
        const ss = `0${date.getUTCSeconds()}`.slice(-2);
        const formattedHH = `0${hh}`.slice(-2);

        return hh ? `${formattedHH}:${mm}:${ss}` : `${mm}:${ss}`;
    };

    const getProtectionBtnText = (status: any) => (status ? t('disable_protection') : t('enable_protection'));

    return (
        <div className="adm">
            <div className="adm-actions">
                <div className="aegis-protection-split">
                    <button
                        type="button"
                        className={classNames('btn btn-sm aegis-protection-btn', {
                            'aegis-protection-btn--enabled': protectionEnabled,
                            'aegis-protection-btn--disabled': !protectionEnabled,
                        })}
                        onClick={() => {
                            toggleProtection(protectionEnabled);
                        }}
                        disabled={processingProtection}>
                        <span className="aegis-protection-indicator" />
                        <span>
                            {protectionDisabledDuration
                                ? `${t('enable_protection_timer', { time: getRemaningTimeText(protectionDisabledDuration) })}`
                                : getProtectionBtnText(protectionEnabled)}
                        </span>
                    </button>

                    {protectionEnabled && (
                        <Dropdown
                            label=""
                            baseClassName="aegis-protection-dropdown"
                            icon="arrow-down"
                            controlClassName="aegis-protection-dropdown-toggle"
                            menuClassName="dropdown-menu dropdown-menu-right dropdown-menu-arrow">
                            {getDisableProtectionItems()}
                        </Dropdown>
                    )}
                </div>

                <button
                    type="button"
                    className="btn btn-outline-primary btn-sm aegis-btn-refresh"
                    onClick={getAllStats}
                    disabled={refreshingKey !== null}
                    title={t('refresh_btn')}>
                    <svg className={classNames('icons icon12 mr-1', { 'aegis-spin': refreshingKey === 'all' })}>
                        <use xlinkHref="#refresh" />
                    </svg>
                    <span>
                        <Trans>refresh_statics</Trans>
                    </span>
                </button>
            </div>

            {isInitialLoading && <Loading />}

            {!isInitialLoading && (
                <div>
                    {stats.interval === 0 && (
                        <div className="alert alert-warning" role="alert">
                            <Trans
                                components={[
                                    <Link to={`${SETTINGS_URLS.settings}#stats-config`} key="0">
                                        link
                                    </Link>,
                                ]}>
                                stats_disabled
                            </Trans>
                        </div>
                    )}

                    <div className="adm-sec">
                        <div className="adm-sec-head">
                            <span className="bar" />
                            <h3>防护总览</h3>
                            <span className="sub">DNS 层 · 窗口内聚合</span>
                        </div>

                        <Statistics
                            blockedFiltering={stats.blockedFiltering}
                            replacedSafebrowsing={stats.replacedSafebrowsing}
                            replacedParental={stats.replacedParental}
                            numDnsQueries={stats.numDnsQueries}
                            numBlockedFiltering={stats.numBlockedFiltering}
                            numReplacedSafebrowsing={stats.numReplacedSafebrowsing}
                            numReplacedParental={stats.numReplacedParental}
                            numSingboxReject={stats.numSingboxReject}
                            numSingboxWARP={stats.numSingboxWARP}
                            singboxReject={stats.singboxReject}
                            singboxWARP={stats.singboxWARP}
                        />
                    </div>

                    <div className="adm-sec">
                        <div className="adm-sec-head">
                            <span className="bar" />
                            <h3>流量与拦截明细</h3>
                            <span className="sub">{subtitle}</span>
                        </div>

                        <div className="adm-grid">
                            <div className="adm-g6">
                                <Counters subtitle={subtitle} refreshButton={renderCardRefreshButton('counters')} />
                            </div>

                            <div className="adm-g6">
                                <ProtectionEngine
                                    subtitle={subtitle}
                                    refreshButton={renderCardRefreshButton('protectionEngine')}
                                />
                            </div>

                            <div className="adm-g6">
                                <Clients subtitle={subtitle} refreshButton={renderCardRefreshButton('clients')} />
                            </div>

                            <div className="adm-g6">
                                <QueriedDomains
                                    subtitle={subtitle}
                                    dnsQueries={stats.numDnsQueries}
                                    topQueriedDomains={stats.topQueriedDomains}
                                    refreshButton={renderCardRefreshButton('queriedDomains')}
                                />
                            </div>

                            <div className="adm-g6">
                                <BlockedDomains
                                    subtitle={subtitle}
                                    topBlockedDomains={stats.topBlockedDomains}
                                    blockedFiltering={stats.numBlockedFiltering}
                                    replacedSafebrowsing={stats.numReplacedSafebrowsing}
                                    replacedSafesearch={stats.numReplacedSafesearch}
                                    replacedParental={stats.numReplacedParental}
                                    refreshButton={renderCardRefreshButton('blockedDomains')}
                                />
                            </div>

                            <div className="adm-g6">
                                <UpstreamResponses
                                    subtitle={subtitle}
                                    topUpstreamsResponses={stats.topUpstreamsResponses}
                                    refreshButton={renderCardRefreshButton('upstreamResponses')}
                                />
                            </div>

                            <div className="adm-g6">
                                <UpstreamAvgTime
                                    subtitle={subtitle}
                                    topUpstreamsAvgTime={stats.topUpstreamsAvgTime}
                                    refreshButton={renderCardRefreshButton('upstreamAvgTime')}
                                />
                            </div>
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
};

export default Dashboard;
