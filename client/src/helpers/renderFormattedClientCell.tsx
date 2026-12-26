import React from 'react';

import { Link } from 'react-router-dom';

import { normalizeWhois } from './helpers';
import { WHOIS_ICONS } from './constants';

const getFormattedWhois = (whois: any) => {
    const whoisInfo = normalizeWhois(whois);
    return Object.keys(whoisInfo).map((key) => {
        const icon = WHOIS_ICONS[key];
        return (
            <span className="logs__whois text-muted" key={key} title={whoisInfo[key]}>
                {icon && (
                    <>
                        <svg className="logs__whois-icon icons icon--18">
                            <use xlinkHref={`#${icon}`} />
                        </svg>
                        &nbsp;
                    </>
                )}
                {whoisInfo[key]}
            </span>
        );
    });
};

/**
 * Checks if an IP is within common local container subnets (Incus / LXD, Docker, Podman).
 */
export const isContainerIp = (ip: string): boolean => {
    if (!ip || typeof ip !== 'string') {
        return false;
    }
    // Incus/LXD standard bridges: 10.88.x.x, 10.10.x.x, 10.0.x.x
    // Docker default bridges: 172.17.x.x - 172.31.x.x
    return /^10\.(88|10|0|1)\./.test(ip) || /^172\.(1[7-9]|2[0-9]|3[0-1])\./.test(ip);
};

/**
 * @param {string} value
 * @param {object} info
 * @param {string} info.name
 * @param {object} info.whois_info
 * @param {boolean} [isDetailed]
 * @param {boolean} [isLogs]
 * @returns {JSXElement}
 */
export const renderFormattedClientCell = (value: any, info: any, isDetailed = false, isLogs = false) => {
    let whoisContainer = null;
    let nameContainer = value;

    if (info) {
        const { name, whois_info } = info;
        const whoisAvailable = whois_info && Object.keys(whois_info).length > 0;

        if (name) {
            const nameValue = (
                <div
                    className="logs__text logs__text--link logs__text--nowrap logs__text--client"
                    title={`${name} (${value})`}>
                    {name}&nbsp;<small>{`(${value})`}</small>
                </div>
            );

            if (!isLogs) {
                nameContainer = nameValue;
            } else {
                nameContainer = !whoisAvailable && isDetailed ? <small title={value}>{value}</small> : nameValue;
            }
        }

        if (whoisAvailable && isDetailed) {
            whoisContainer = (
                <div className="logs__text logs__text--wrap logs__text--whois">{getFormattedWhois(whois_info)}</div>
            );
        }
    }

    const isContainer = isContainerIp(value);

    return (
        <div className="logs__text logs__text--client mw-100 d-inline-flex align-items-center flex-wrap" title={value}>
            {isContainer && (
                <span
                    className="badge badge-info mr-1"
                    style={{
                        backgroundColor: '#206bc4',
                        color: '#fff',
                        fontSize: '0.62rem',
                        padding: '1px 4px',
                        borderRadius: '3px',
                        fontWeight: 600,
                        lineHeight: '1.2',
                    }}
                    title="本地容器环境 (Incus / Docker)">
                    容器
                </span>
            )}
            <Link to={`logs?search="${encodeURIComponent(value)}"`}>{nameContainer}</Link>
            {whoisContainer}
        </div>
    );
};
