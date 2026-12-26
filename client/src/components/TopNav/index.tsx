import React from 'react';
import { useTranslation } from 'react-i18next';
import { useSelector, useDispatch, shallowEqual } from 'react-redux';
import cn from 'classnames';

import { THEMES } from '../../helpers/constants';
import { LANGUAGES } from '../../helpers/twosky';
import i18n from '../../i18n';
import { setHtmlLangAttr, setUITheme } from '../../helpers/helpers';
import { changeLanguage, changeTheme } from '../../actions';
import { RootState } from '../../initialState';

import './TopNav.css';

interface TopNavProps {
    onToggleSidebar: () => void;
}

const TopNav: React.FC<TopNavProps> = ({ onToggleSidebar }) => {
    const { t } = useTranslation();
    const dispatch = useDispatch();

    const { protectionEnabled, isCoreRunning, name, theme } = useSelector(
        (state: RootState) => state.dashboard,
        shallowEqual,
    );

    const isLoggedIn = Boolean(name);
    const currentTheme = theme || THEMES.auto;

    const handleThemeChange = (newTheme: string) => {
        if (isLoggedIn) {
            dispatch(changeTheme(newTheme));
        } else {
            setUITheme(newTheme);
        }
    };

    const handleLanguageChange = (lang: string) => {
        i18n.changeLanguage(lang);
        setHtmlLangAttr(lang);
        if (isLoggedIn) {
            dispatch(changeLanguage(lang));
        }
    };

    return (
        <header className="aegis-topnav">
            <div className="aegis-topnav-left">
                {/* Mobile Drawer Button (< 992px) */}
                <button
                    type="button"
                    className="aegis-hamburger-btn d-lg-none"
                    onClick={onToggleSidebar}
                    aria-label="Toggle Navigation">
                    <span className="aegis-hamburger-bar" />
                    <span className="aegis-hamburger-bar" />
                    <span className="aegis-hamburger-bar" />
                </button>
            </div>

            <div className="aegis-topnav-right">
                {/* Protection Status */}
                {isCoreRunning && (
                    <div className="aegis-topnav-status d-none d-md-flex">
                        <span className={`aegis-mini-dot ${protectionEnabled ? 'aegis-mini-dot--green' : 'aegis-mini-dot--red'}`} />
                        <span className="small text-muted font-weight-bold">
                            {protectionEnabled ? '全网防守中' : '防护已暂停'}
                        </span>
                    </div>
                )}

                {/* Theme Selector (Auto / Dark / Light) */}
                <div className="aegis-theme-group">
                    <button
                        type="button"
                        className={cn('aegis-theme-btn', { active: currentTheme === THEMES.auto })}
                        onClick={() => handleThemeChange(THEMES.auto)}
                        title={t('theme_auto_desc')}>
                        <svg className="aegis-theme-icon"><use xlinkHref="#auto" /></svg>
                    </button>
                    <button
                        type="button"
                        className={cn('aegis-theme-btn', { active: currentTheme === THEMES.dark })}
                        onClick={() => handleThemeChange(THEMES.dark)}
                        title={t('theme_dark_desc')}>
                        <svg className="aegis-theme-icon"><use xlinkHref="#dark" /></svg>
                    </button>
                    <button
                        type="button"
                        className={cn('aegis-theme-btn', { active: currentTheme === THEMES.light })}
                        onClick={() => handleThemeChange(THEMES.light)}
                        title={t('theme_light_desc')}>
                        <svg className="aegis-theme-icon"><use xlinkHref="#light" /></svg>
                    </button>
                </div>

                {/* Language Dropdown */}
                <select
                    className="form-control form-control-sm aegis-language-select"
                    value={i18n.language}
                    onChange={(e) => handleLanguageChange(e.target.value)}>
                    {Object.keys(LANGUAGES).map((lang) => (
                        <option key={lang} value={lang}>
                            {LANGUAGES[lang]}
                        </option>
                    ))}
                </select>

                {/* Sign Out */}
                {name && (
                    <a
                        href="control/logout"
                        className="btn btn-sm btn-outline-secondary aegis-btn-logout ml-1"
                        data-testid="sign_out"
                        title={t('sign_out')}>
                        <svg className="aegis-logout-icon" viewBox="0 0 24 24">
                            <path fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9" />
                        </svg>
                        <span>{t('sign_out')}</span>
                    </a>
                )}
            </div>
        </header>
    );
};

export default TopNav;
