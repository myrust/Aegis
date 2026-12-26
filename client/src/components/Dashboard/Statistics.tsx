import React from 'react';

import { Link } from 'react-router-dom';
import { withTranslation, Trans } from 'react-i18next';

import { StatsCard, STATS_CARD_VARIANTS } from './StatsCard';

import { getPercent } from '../../helpers/helpers';
import { RESPONSE_FILTER } from '../../helpers/constants';

interface StatisticsProps {
    blockedFiltering: number[];
    replacedSafebrowsing: number[];
    replacedParental: number[];
    numDnsQueries: number;
    numBlockedFiltering: number;
    numReplacedSafebrowsing: number;
    numReplacedParental: number;
    numSingboxReject?: number;
    numSingboxWARP?: number;
    singboxReject?: number[];
    singboxWARP?: number[];
}

const Statistics = ({
    blockedFiltering,
    replacedSafebrowsing,
    numDnsQueries,
    numBlockedFiltering,
    numReplacedSafebrowsing,
    numSingboxReject = 0,
    numSingboxWARP = 0,
    singboxReject = [],
    singboxWARP = [],
}: StatisticsProps) => (
    <div className="adm-kpis">
        {/* 1. Sing-box 出站阻断 (Reject) */}
        <div>
            <StatsCard
                total={numSingboxReject}
                lineData={singboxReject.length > 0 ? singboxReject : new Array(24).fill(0)}
                title={
                    <Link to="settings#singbox">
                        出站阻断 (Reject)
                    </Link>
                }
                variant={STATS_CARD_VARIANTS.REJECT}
            />
        </div>

        {/* 2. DNS 规则拦截总数 */}
        <div>
            <StatsCard
                total={numBlockedFiltering}
                lineData={blockedFiltering}
                percent={getPercent(numDnsQueries, numBlockedFiltering)}
                title={
                    <Trans
                        components={[
                            <Link to={`logs?response_status=${RESPONSE_FILTER.BLOCKED.QUERY}`} key="0">
                                link
                            </Link>,
                        ]}>
                        blocked_by
                    </Trans>
                }
                variant={STATS_CARD_VARIANTS.ADS}
            />
        </div>

        {/* 3. 威胁/钓鱼拦截 */}
        <div>
            <StatsCard
                total={numReplacedSafebrowsing}
                lineData={replacedSafebrowsing}
                percent={getPercent(numDnsQueries, numReplacedSafebrowsing)}
                title={
                    <Link to={`logs?response_status=${RESPONSE_FILTER.BLOCKED_THREATS.QUERY}`}>
                        <Trans>stats_malware_phishing</Trans>
                    </Link>
                }
                variant={STATS_CARD_VARIANTS.THREATS}
            />
        </div>

        {/* 4. WARP 隔离分流总数 */}
        <div>
            <StatsCard
                total={numSingboxWARP}
                lineData={singboxWARP.length > 0 ? singboxWARP : new Array(24).fill(0)}
                title={
                    <Link to="settings#singbox">
                        WARP 隔离分流
                    </Link>
                }
                variant={STATS_CARD_VARIANTS.WARP}
            />
        </div>
    </div>
);

export default withTranslation()(Statistics);
