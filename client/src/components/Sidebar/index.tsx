import React from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import { shallowEqual, useDispatch, useSelector } from 'react-redux';
import { useTranslation } from 'react-i18next';
import classnames from 'classnames';

import { RootState } from '../../initialState';
import { toggleProtection } from '../../actions';
import { FILTERS_URLS, MENU_URLS, OVERVIEW_URLS, SETTINGS_URLS } from '../../helpers/constants';

import './Sidebar.css';

interface SidebarProps {
    isOpen: boolean;
    onClose: () => void;
    isCollapsed: boolean;
    onToggleCollapse: (forceState?: boolean) => void;
    width: number;
    onWidthChange: (width: number) => void;
}

type NavItem = {
    to: string;
    label: string;
    icon: string;
    exact?: boolean;
    bold?: boolean;
};

type NavGroup = {
    id: string;
    label: string;
    icon: string;
    items: NavItem[];
};

const NAV_GROUPS: NavGroup[] = [
    {
        id: 'monitor',
        label: '核心监控',
        icon: 'dashboard',
        items: [
            { to: OVERVIEW_URLS.overview, label: '概览', icon: 'dashboard', bold: true },
            { to: MENU_URLS.root, label: 'dashboard', icon: 'dashboard', exact: true },
            { to: MENU_URLS.logs, label: 'query_log', icon: 'log' },
        ],
    },
    {
        id: 'abuse',
        label: 'Abuse 防护与分流',
        icon: 'network',
        items: [
            { to: SETTINGS_URLS.singbox, label: 'outbound_settings', icon: 'network', bold: true },
            { to: SETTINGS_URLS.firewall, label: '主机内核防护', icon: 'lock', bold: true },
            { to: FILTERS_URLS.dns_blocklists, label: 'dns_blocklists', icon: 'filters' },
            { to: FILTERS_URLS.blocked_services, label: 'blocked_services', icon: 'lock' },
            { to: FILTERS_URLS.dns_rewrites, label: 'dns_rewrites', icon: 'router' },
            { to: FILTERS_URLS.custom_rules, label: 'custom_filtering_rules', icon: 'list' },
        ],
    },
    {
        id: 'system',
        label: '系统与网络',
        icon: 'settings',
        items: [
            { to: SETTINGS_URLS.settings, label: 'general_settings', icon: 'settings', exact: true },
            { to: SETTINGS_URLS.dns, label: 'dns_settings', icon: 'dns_privacy' },
            { to: SETTINGS_URLS.encryption, label: 'encryption_settings', icon: 'lock' },
            { to: SETTINGS_URLS.clients, label: 'client_settings', icon: 'router' },
            { to: SETTINGS_URLS.dhcp, label: 'dhcp_settings', icon: 'network' },
            { to: MENU_URLS.guide, label: 'setup_guide', icon: 'setup' },
        ],
    },
];

const GROUP_STORAGE_KEY = 'aegis_sidebar_groups';

const readStoredGroups = (): Record<string, boolean> => {
    try {
        const raw = localStorage.getItem(GROUP_STORAGE_KEY);
        if (!raw) return {};
        const parsed = JSON.parse(raw);
        return typeof parsed === 'object' && parsed !== null ? parsed : {};
    } catch {
        return {};
    }
};

const Sidebar: React.FC<SidebarProps> = ({
    isOpen,
    onClose,
    isCollapsed,
    onToggleCollapse,
    width,
    onWidthChange,
}) => {
    const { t } = useTranslation();
    const dispatch = useDispatch();
    const location = useLocation();
    const [isDragging, setIsDragging] = React.useState(false);

    const { protectionEnabled, processingProtection, isCoreRunning, name } = useSelector(
        (state: RootState) => state.dashboard,
        shallowEqual,
    );

    const [collapsedGroups, setCollapsedGroups] = React.useState<Record<string, boolean>>(readStoredGroups);

    const persistGroups = (next: Record<string, boolean>) => {
        try {
            localStorage.setItem(GROUP_STORAGE_KEY, JSON.stringify(next));
        } catch {}
    };

    // 路由切换进入某分组时,把该组在存储里标记为展开(手动折叠仍可覆盖)
    React.useEffect(() => {
        const hit = NAV_GROUPS.find((group) =>
            group.items.some(
                (item) =>
                    location.pathname === item.to ||
                    (!item.exact && item.to !== '/' && location.pathname.startsWith(item.to + '/')),
            ),
        );
        if (hit !== undefined && collapsedGroups[hit.id]) {
            const next = { ...collapsedGroups, [hit.id]: false };
            setCollapsedGroups(next);
            persistGroups(next);
        }
    }, [location.pathname]);

    const isGroupOpen = (groupId: string) => !collapsedGroups[groupId];

    const toggleGroup = (groupId: string) => {
        setCollapsedGroups((prev) => {
            const next = { ...prev, [groupId]: !prev[groupId] };
            persistGroups(next);
            return next;
        });
    };

    const handleToggleProtection = (e: React.MouseEvent) => {
        e.preventDefault();
        if (processingProtection) return;
        dispatch(toggleProtection(!protectionEnabled) as any);
    };

    const handleMouseDown = (e: React.MouseEvent) => {
        e.preventDefault();
        e.stopPropagation();
        setIsDragging(true);
        document.body.style.cursor = 'col-resize';
        document.body.style.userSelect = 'none';

        const handleMouseMove = (moveEvent: MouseEvent) => {
            const clientX = moveEvent.clientX;
            if (clientX < 110) {
                if (!isCollapsed) {
                    onToggleCollapse(true);
                }
            } else {
                if (isCollapsed) {
                    onToggleCollapse(false);
                }
                const clamped = Math.min(Math.max(clientX, 180), 480);
                onWidthChange(clamped);
            }
        };

        const handleMouseUp = (upEvent: MouseEvent) => {
            setIsDragging(false);
            document.body.style.cursor = '';
            document.body.style.userSelect = '';
            const clientX = upEvent.clientX;
            if (clientX < 110) {
                onToggleCollapse(true);
            } else {
                const finalWidth = Math.min(Math.max(clientX, 180), 480);
                onWidthChange(finalWidth);
                try {
                    localStorage.setItem('aegis_sidebar_width', String(finalWidth));
                } catch {}
            }
            window.removeEventListener('mousemove', handleMouseMove);
            window.removeEventListener('mouseup', handleMouseUp);
        };

        window.addEventListener('mousemove', handleMouseMove);
        window.addEventListener('mouseup', handleMouseUp);
    };

    const sidebarClass = classnames('aegis-sidebar', {
        'aegis-sidebar--open': isOpen,
        'aegis-sidebar--collapsed': isCollapsed,
        'aegis-sidebar--resizing': isDragging,
    });

    const sidebarStyle = isCollapsed
        ? undefined
        : { width: `${width}px`, minWidth: `${width}px` };

    return (
        <>
            {isOpen && <div className="aegis-sidebar-backdrop" onClick={onClose} />}

            <aside className={sidebarClass} style={sidebarStyle}>
                {/* 拖拽缩放手柄 */}
                <div
                    className={classnames('aegis-sidebar-resizer', {
                        'aegis-sidebar-resizer--active': isDragging,
                        'aegis-sidebar-resizer--collapsed': isCollapsed,
                    })}
                    onMouseDown={handleMouseDown}
                    title="鼠标停在线上可左右拖拽缩放侧边栏"
                />

                {/* 1. 品牌区 + 折叠开关 */}
                <div className="aegis-sidebar-header">
                    <div className="aegis-brand-wrap">
                        <NavLink to="/" className="aegis-brand-link" onClick={onClose} title="Aegis">
                            <div className="aegis-brand-logo-combo">
                                <svg className="aegis-shield-mini-logo" viewBox="0 0 41 41">
                                    <path
                                        fill="#00e5c8"
                                        d="M20.5 0C26.908 0 34.637 1.47 41 4.706c0 6.988.087 24.398-20.5 36.294C-.088 29.104 0 11.694 0 4.706 6.363 1.47 14.092 0 20.5 0z"
                                    />
                                    <path fill="#fff" d="M20.234 27L33 11.344c-.935-.682-1.756-.2-2.208.172l-.016.001-10.644 10.076-4.01-4.392c-1.913-2.011-4.514-.477-5.122-.072L20.234 27" />
                                </svg>
                                {!isCollapsed && <span className="aegis-brand-name">Aegis</span>}
                            </div>
                        </NavLink>

                        <button
                            type="button"
                            className="aegis-sidebar-toggle-btn"
                            onClick={() => onToggleCollapse()}
                            title={isCollapsed ? '展开侧边栏' : '收起侧边栏'}>
                            <svg className="aegis-sidebar-toggle-icon" viewBox="0 0 24 24">
                                {isCollapsed ? (
                                    <path fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" d="M13 5l7 7-7 7M5 5l7 7-7 7" />
                                ) : (
                                    <path fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" d="M11 19l-7-7 7-7m8 14l-7-7 7-7" />
                                )}
                            </svg>
                        </button>
                    </div>

                    {/* 防护状态开关 */}
                    {isCoreRunning && (
                        <div
                            className={classnames('aegis-status-pill', {
                                'aegis-status-pill--active': protectionEnabled,
                                'aegis-status-pill--inactive': !protectionEnabled,
                                'aegis-status-pill--busy': processingProtection,
                            })}
                            onClick={handleToggleProtection}
                            title={protectionEnabled ? '点击暂停全网防护' : '点击开启全网防护'}>
                            <span className="aegis-status-dot" />
                            {!isCollapsed && (
                                <span className="aegis-status-text">
                                    {processingProtection ? '处理中...' : t(protectionEnabled ? 'on' : 'off')}
                                </span>
                            )}
                        </div>
                    )}
                </div>

                {/* 2. 分组导航:可折叠 + 缩进 */}
                <div className="aegis-sidebar-nav">
                    {NAV_GROUPS.map((group) => {
                        const groupOpen = isCollapsed ? true : isGroupOpen(group.id);
                        return (
                            <div key={group.id} className="aegis-nav-group">
                                {!isCollapsed ? (
                                    <button
                                        type="button"
                                        className={classnames('aegis-nav-group-header', { 'aegis-nav-group-header--open': groupOpen })}
                                        onClick={() => toggleGroup(group.id)}
                                        title={group.label}>
                                        <svg className="aegis-nav-group-icon"><use xlinkHref={`#${group.icon}`} /></svg>
                                        <span className="aegis-nav-group-label">{group.label}</span>
                                        <svg className="aegis-nav-group-chevron"><use xlinkHref="#chevron-down" /></svg>
                                    </button>
                                ) : (
                                    <div className="aegis-nav-divider" />
                                )}

                                {groupOpen && (
                                    <ul className="aegis-nav-list">
                                        {group.items.map((item) => (
                                            <li key={item.to}>
                                                <NavLink
                                                    to={item.to}
                                                    exact={item.exact}
                                                    className={classnames('aegis-nav-item', { 'aegis-nav-item--bold': item.bold })}
                                                    activeClassName="active"
                                                    onClick={onClose}
                                                    title={t(item.label)}>
                                                    <svg className="aegis-nav-icon"><use xlinkHref={`#${item.icon}`} /></svg>
                                                    {!isCollapsed && (
                                                        <span className={classnames('aegis-nav-text', { 'font-weight-bold': item.bold })}>
                                                            {t(item.label)}
                                                        </span>
                                                    )}
                                                </NavLink>
                                            </li>
                                        ))}
                                    </ul>
                                )}
                            </div>
                        );
                    })}
                </div>

                {/* 3. 底部状态:服务运行指示 */}
                <div className="aegis-sidebar-footer">
                    <div
                        className="aegis-sidebar-status-wrap"
                        title={isCoreRunning ? '系统服务运行中' : '系统服务未运行'}>
                        <span
                            className={classnames('aegis-status-dot--pulse', {
                                'aegis-status-dot--offline': !isCoreRunning,
                            })}
                        />
                        {!isCollapsed && (
                            <span className="aegis-sidebar-footer-text">
                                {isCoreRunning ? `${name || 'Aegis'} 服务运行中` : '服务未运行'}
                            </span>
                        )}
                    </div>
                </div>
            </aside>
        </>
    );
};

export default Sidebar;
