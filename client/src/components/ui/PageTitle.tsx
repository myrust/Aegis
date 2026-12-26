import React from 'react';
import classNames from 'classnames';

import './PageTitle.css';

interface PageTitleProps {
    title: string;
    subtitle?: string;
    children?: React.ReactNode;
    containerClass?: string;
}

const PageTitle = ({ title, subtitle, children, containerClass }: PageTitleProps) => (
    <div className={classNames('page-header', containerClass)}>
        <div className="page-header__left">
            <h1 className="page-title">{title}</h1>
            {subtitle && <div className="page-subtitle text-muted">{subtitle}</div>}
        </div>

        {children && <div className="page-header__actions">{children}</div>}
    </div>
);

export default PageTitle;
