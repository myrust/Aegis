import React, { useState, useEffect } from 'react';

import { HashRouter, Route } from 'react-router-dom';
import LoadingBar from 'react-redux-loading-bar';
import { hot } from 'react-hot-loader/root';

import 'react-table/react-table.css';
import '../ui/Tabler.css';
import '../ui/ReactTable.css';
import './index.css';

import { shallowEqual, useDispatch, useSelector } from 'react-redux';
import Toasts from '../Toasts';
import Footer from '../ui/Footer';
import Status from '../ui/Status';
import EncryptionTopline from '../ui/EncryptionTopline';
import Icons from '../ui/Icons';
import i18n from '../../i18n';

import Loading from '../ui/Loading';
import { FILTERS_URLS, MENU_URLS, OVERVIEW_URLS, SETTINGS_URLS, THEMES } from '../../helpers/constants';

import { getLogsUrlParams, setHtmlLangAttr, setUITheme } from '../../helpers/helpers';

import Sidebar from '../Sidebar';
import TopNav from '../TopNav';

import { getDnsStatus, getTimerStatus } from '../../actions';

import Dashboard from '../../containers/Dashboard';
import SetupGuide from '../../containers/SetupGuide';
import Settings from '../../containers/Settings';
import Dns from '../../containers/Dns';
import Encryption from '../../containers/Encryption';

import Dhcp from '../Settings/Dhcp';
import Clients from '../../containers/Clients';
import DnsBlocklist from '../../containers/DnsBlocklist';
import DnsAllowlist from '../../containers/DnsAllowlist';
import DnsRewrites from '../../containers/DnsRewrites';
import CustomRules from '../../containers/CustomRules';

import Services from '../Filters/Services';
import Singbox from '../Settings/Singbox';
import Firewall from '../Settings/Firewall';
import Overview from '../Overview';

import Logs from '../Logs';
import ProtectionTimer from '../ProtectionTimer';
import { RootState } from '../../initialState';

const ROUTES = [
    {
        path: MENU_URLS.root,
        component: Dashboard,
        exact: true,
    },
    {
        path: OVERVIEW_URLS.overview,
        component: Overview,
    },
    {
        path: [`${MENU_URLS.logs}${getLogsUrlParams(':search?', ':response_status?')}`, MENU_URLS.logs],
        component: Logs,
    },
    {
        path: MENU_URLS.guide,
        component: SetupGuide,
    },
    {
        path: SETTINGS_URLS.settings,
        component: Settings,
    },
    {
        path: SETTINGS_URLS.dns,
        component: Dns,
    },
    {
        path: SETTINGS_URLS.encryption,
        component: Encryption,
    },
    {
        path: SETTINGS_URLS.dhcp,
        component: Dhcp,
    },
    {
        path: SETTINGS_URLS.clients,
        component: Clients,
    },
    {
        path: SETTINGS_URLS.singbox,
        component: Singbox,
    },
    {
        path: SETTINGS_URLS.firewall,
        component: Firewall,
    },
    {
        path: FILTERS_URLS.dns_blocklists,
        component: DnsBlocklist,
    },
    {
        path: FILTERS_URLS.dns_allowlists,
        component: DnsAllowlist,
    },
    {
        path: FILTERS_URLS.dns_rewrites,
        component: DnsRewrites,
    },
    {
        path: FILTERS_URLS.custom_rules,
        component: CustomRules,
    },
    {
        path: FILTERS_URLS.blocked_services,
        component: Services,
    },
];

const App = () => {
    const dispatch = useDispatch();
    const [isSidebarOpen, setIsSidebarOpen] = useState(false);
    const [isSidebarCollapsed, setIsSidebarCollapsed] = useState(() => {
        try {
            return localStorage.getItem('aegis_sidebar_collapsed') === 'true';
        } catch {
            return false;
        }
    });

    const [sidebarWidth, setSidebarWidth] = useState<number>(() => {
        try {
            const saved = localStorage.getItem('aegis_sidebar_width');
            const num = saved ? parseInt(saved, 10) : 260;
            return Number.isNaN(num) ? 260 : Math.min(Math.max(num, 180), 450);
        } catch {
            return 260;
        }
    });

    const handleToggleCollapse = (forceState?: boolean) => {
        setIsSidebarCollapsed((prev) => {
            const next = typeof forceState === 'boolean' ? forceState : !prev;
            try {
                localStorage.setItem('aegis_sidebar_collapsed', String(next));
            } catch { /* localStorage unavailable — ignore */ }
            return next;
        });
    };

    const { language, isCoreRunning, processing, theme } = useSelector<
        RootState,
        RootState['dashboard']
    >((state) => state.dashboard, shallowEqual);

    const { processing: processingEncryption } = useSelector<RootState, RootState['encryption']>(
        (state) => state.encryption,
        shallowEqual,
    );

    useEffect(() => {
        dispatch(getDnsStatus());

        const handleVisibilityChange = () => {
            if (document.visibilityState === 'visible') {
                dispatch(getTimerStatus());
            }
        };

        document.addEventListener('visibilitychange', handleVisibilityChange);

        return () => {
            document.removeEventListener('visibilitychange', handleVisibilityChange);
        };
    }, []);

    const setLanguage = () => {
        if (processing || !language) {
            return;
        }

        i18n.changeLanguage(language);
        setHtmlLangAttr(language);
    };

    useEffect(() => {
        setLanguage();
    }, [language]);

    const handleAutoTheme = (e: any, accountTheme: any) => {
        if (accountTheme !== THEMES.auto) {
            return;
        }

        if (e.matches) {
            setUITheme(THEMES.dark);
        } else {
            setUITheme(THEMES.light);
        }
    };

    useEffect(() => {
        if (theme !== THEMES.auto) {
            setUITheme(theme);

            return;
        }

        const colorSchemeMedia = window.matchMedia('(prefers-color-scheme: dark)');
        setUITheme(theme);

        if (colorSchemeMedia.addEventListener !== undefined) {
            colorSchemeMedia.addEventListener('change', (e) => {
                handleAutoTheme(e, theme);
            });
        } else {
            // Deprecated addListener for older versions of Safari.
            colorSchemeMedia.addListener((e) => {
                handleAutoTheme(e, theme);
            });
        }
    }, [theme]);

    const reloadPage = () => {
        window.location.reload();
    };

    return (
        <HashRouter hashType="noslash">
            {!processingEncryption && <EncryptionTopline />}

            <LoadingBar className="loading-bar" updateTime={1000} />

            <div className={`aegis-app-shell ${isSidebarCollapsed ? 'aegis-app-shell--collapsed' : ''}`}>
                <Sidebar
                    isOpen={isSidebarOpen}
                    onClose={() => setIsSidebarOpen(false)}
                    isCollapsed={isSidebarCollapsed}
                    onToggleCollapse={handleToggleCollapse}
                    width={sidebarWidth}
                    onWidthChange={setSidebarWidth}
                />

                <div className="aegis-main-shell">
                    <TopNav onToggleSidebar={() => setIsSidebarOpen(!isSidebarOpen)} />

                    <ProtectionTimer />

                    <div className="aegis-main-content">
                        {processing && <Loading />}

                        {!isCoreRunning && (
                            <div className="row row-cards">
                                <div className="col-lg-12">
                                    <Status reloadPage={reloadPage} message="dns_start" />

                                    <Loading />
                                </div>
                            </div>
                        )}
                        {!processing &&
                            isCoreRunning &&
                            ROUTES.map((route, index) => (
                                <Route key={index} exact={route.exact} path={route.path} component={route.component} />
                            ))}
                    </div>

                    <Footer />
                </div>
            </div>

            <Toasts />

            <Icons />
        </HashRouter>
    );
};

export default hot(App);
