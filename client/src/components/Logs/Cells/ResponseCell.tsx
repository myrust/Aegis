import { useTranslation } from 'react-i18next';
import { shallowEqual, useSelector } from 'react-redux';
import classNames from 'classnames';
import React from 'react';
import { getRulesToFilterList, formatElapsedMs, getFilterNames, getServiceName } from '../../../helpers/helpers';
import { FILTERED_STATUS, FILTERED_STATUS_TO_META_MAP } from '../../../helpers/constants';
import { checkDomainRouting } from '../../../helpers/routingHelper';

import IconTooltip from './IconTooltip';
import { RootState } from '../../../initialState';

interface ResponseCellProps {
    domain?: string;
    elapsedMs: string;
    originalResponse?: unknown[];
    reason: string;
    response: unknown[];
    status: string;
    upstream: string;
    cached: boolean;
    rules?: {
        text: string;
        filter_list_id: number;
    }[];
    service_name?: string;
}

const ResponseCell = ({
    domain,
    elapsedMs,
    originalResponse = [],
    reason,
    response,
    status,
    upstream,
    rules = [],
    service_name,
    cached,
}: ResponseCellProps) => {
    const { t } = useTranslation();

    const filters = useSelector((state: RootState) => state.filtering.filters, shallowEqual);

    const whitelistFilters = useSelector((state: RootState) => state.filtering.whitelistFilters, shallowEqual);

    const isDetailed = useSelector((state: RootState) => state.queryLogs.isDetailed);

    const services = useSelector((store: RootState) => store?.services);

    const formattedElapsedMs = formatElapsedMs(elapsedMs, t);

    const isBlocked =
        reason === FILTERED_STATUS.FILTERED_BLACK_LIST || reason === FILTERED_STATUS.FILTERED_BLOCKED_SERVICE;

    const isBlockedByResponse = originalResponse.length > 0 && isBlocked;

    const statusLabel = t(
        isBlockedByResponse ? 'blocked_by_cname_or_ip' : FILTERED_STATUS_TO_META_MAP[reason]?.LABEL || reason,
    );

    const boldStatusLabel = <span className="font-weight-bold">{statusLabel}</span>;

    const route = isBlocked ? 'REJECT' : checkDomainRouting(domain || '');

    const routingBadge = isBlocked ? (
        <span
            className="badge badge-danger mr-1"
            style={{ fontSize: '0.68rem', padding: '1px 5px', borderRadius: '3px', fontWeight: 600 }}
            title="出站阻断 (REJECT)">
            REJECT
        </span>
    ) : route === 'WARP' ? (
        <span
            className="badge mr-1 text-white"
            style={{
                backgroundColor: '#f6821f',
                fontSize: '0.68rem',
                padding: '1px 5px',
                borderRadius: '3px',
                fontWeight: 600,
            }}
            title="WARP 出口分流代理">
            WARP
        </span>
    ) : (
        <span
            className="badge badge-secondary mr-1"
            style={{
                fontSize: '0.68rem',
                padding: '1px 5px',
                borderRadius: '3px',
                fontWeight: 600,
                opacity: 0.85,
            }}
            title="常规流量直连出站 (DIRECT)">
            DIRECT
        </span>
    );

    const renderResponses = (responseArr: any) => {
        if (!responseArr || responseArr.length === 0) {
            return '';
        }

        return (
            <div>
                {responseArr.map((resp: any) => {
                    const className = classNames('white-space--nowrap', {
                        'overflow-break': resp.length > 100,
                    });

                    return <div key={resp} className={className}>{`${resp}\n`}</div>;
                })}
            </div>
        );
    };

    const COMMON_CONTENT = {
        outbound_routing: isBlocked ? '阻断 (REJECT)' : route === 'WARP' ? 'Cloudflare WARP 代理出口' : '正常直连出站 (DIRECT)',
        encryption_status: boldStatusLabel,
        install_settings_dns: upstream,
        ...(cached && {
            served_from_cache_label: (
                <svg className="icons icon--20 icon--green mb-1">
                    <use xlinkHref="#check" />
                </svg>
            ),
        }),
        elapsed: formattedElapsedMs,
        response_code: status,
        ...(service_name &&
            services.allServices && { service_name: getServiceName(services.allServices, service_name) }),
        ...(rules.length > 0 && { rule_label: getRulesToFilterList(rules, filters, whitelistFilters) }),
        response_table_header: renderResponses(response),
        original_response: renderResponses(originalResponse),
    };

    const content =
        rules.length > 0
            ? Object.entries(COMMON_CONTENT)
            : Object.entries({
                  ...COMMON_CONTENT,
                  filter: '',
              });

    const getDetailedInfo = (reasonVal: any) => {
        switch (reasonVal) {
            case FILTERED_STATUS.FILTERED_BLOCKED_SERVICE:
                if (!service_name || !services.allServices) {
                    return formattedElapsedMs;
                }
                return getServiceName(services.allServices, service_name);
            case FILTERED_STATUS.FILTERED_BLACK_LIST:
            case FILTERED_STATUS.NOT_FILTERED_WHITE_LIST:
                return getFilterNames(rules, filters, whitelistFilters).join(', ');
            default:
                return formattedElapsedMs;
        }
    };

    const detailedInfo = getDetailedInfo(reason);

    return (
        <div className="logs__cell logs__cell--response" role="gridcell">
            <IconTooltip
                className={classNames('icons mr-4 icon--24 icon--lightgray logs__question', { 'my-3': isDetailed })}
                columnClass="grid grid--limited"
                tooltipClass="px-5 pb-5 pt-4 mw-75 custom-tooltip__response-details"
                contentItemClass="text-truncate key-colon o-hidden"
                xlinkHref="question"
                title="response_details"
                content={content}
                placement="bottom"
            />

            <div className="text-truncate">
                <div className="text-truncate d-flex align-items-center" title={statusLabel}>
                    {routingBadge}
                    <span className="text-truncate">{statusLabel}</span>
                </div>

                {isDetailed && (
                    <div className="detailed-info d-none d-sm-block pt-1 text-truncate" title={detailedInfo}>
                        {detailedInfo}
                    </div>
                )}
            </div>
        </div>
    );
};

export default ResponseCell;
