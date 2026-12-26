import { chromium } from '@playwright/test';
import http from 'http';
import fs from 'fs';
import path from 'path';

const ROOT = path.resolve(process.cwd(), '../build/static');
const PORT = 3399;

const serveFile = (req, res) => {
    let p = req.url.split('?')[0];
    if (p === '/' || !fs.existsSync(path.join(ROOT, p))) {
        p = '/index.html';
    }
    const file = path.join(ROOT, p);
    const ext = path.extname(file);
    const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.svg': 'image/svg+xml', '.woff': 'font/woff', '.woff2': 'font/woff2' };
    res.writeHead(200, { 'Content-Type': types[ext] || 'application/octet-stream' });
    fs.createReadStream(file).pipe(res);
};

const server = http.createServer(serveFile);
await new Promise((r) => server.listen(PORT, r));

let WARP_PATTERN = [[20, 12]];

const mkSeries = (spikes) => {
    const a = new Array(24).fill(0);
    spikes.forEach(([i, v]) => { a[i] = v; });
    return a;
};

const DNS_STATUS = {
    running: true,
    protection_enabled: true,
    protection_disabled_duration: null,
    dns_addresses: ['10.10.0.1'],
};

const STATS = () => ({
    num_dns_queries: 182304,
    num_blocked_filtering: 25884,
    num_replaced_safebrowsing: 4200,
    num_replaced_parental: 120,
    num_replaced_safesearch: 0,
    num_singbox_reject: 1332,
    num_singbox_warp: 124,
    num_singbox_direct: 980,
    dns_queries: new Array(24).fill(0).map((_, i) => 400 + (i % 7) * 120),
    blocked_filtering: new Array(24).fill(0).map((_, i) => 100 + (i % 5) * 80),
    replaced_safebrowsing: new Array(24).fill(0).map((_, i) => 40 + (i % 3) * 50),
    replaced_parental: new Array(24).fill(0),
    singbox_reject: mkSeries([[20, 12]]),
    singbox_warp: mkSeries(WARP_PATTERN),
    singbox_direct: new Array(24).fill(0).map((_, i) => 30 + (i % 4) * 20),
    avg_processing_time: 0.017,
    top_upstreams_responses: [{ '1.1.1.1': 120000 }, { '8.8.8.8': 60000 }],
    top_upstreams_avg_time: [{ '1.1.1.1': 0.012 }, { '8.8.8.8': 0.02 }],
    top_blocked_domains: [{ 'ads.example.com': 3000 }, { 'tracker.example.net': 1200 }],
    top_queried_domains: [{ 'example.com': 9000 }, { 'cdn.example.net': 4000 }],
    top_clients: [{ "10.10.0.5": 52000 }, { "10.10.0.6": 31000 }],
});

const SINGBOX_STATUS = {
    enabled: true,
    running: true,
    version: '1.15.0-alpha.13',
    start_time: new Date(Date.now() - 86420 * 1000).toISOString(),
    tun_enabled: true,
    warp_enabled: true,
    warp_connected: true,
    warp_latency_ms: 38,
    pid: 1234,
    last_error: '',
};

const SINGBOX_RULESYNC = {
    rule_count: 128432,
    last_sync: '2026-11-22T06:00:00Z',
};

const CONFIG = {
    interval: 86400000,
    ignored: [],
};

const setupRoutes = async (page) => {
    await page.route('**/control/**', async (route) => {
        const url = route.request().url();
        const body = url.includes('/control/dns_info') ? DNS_STATUS
            : url.includes('/control/stats/config') ? CONFIG
            : url.includes('/control/stats') ? STATS()
            : url.includes('/control/singbox/status') ? { status: SINGBOX_STATUS, rulesync: SINGBOX_RULESYNC }
            : url.includes('/control/status') ? { ...DNS_STATUS, version: 'v0.0.0' }
            : url.includes('/control/version.json') ? { new_version: '' }
            : url.includes('/control/clients/search') ? [{ '10.10.0.5': 'web-01' }, { '10.10.0.6': 'db-01' }]
            : url.includes('/control/clients') ? { clients: [], auto_clients: [] }
            : url.includes('/control/access/list') ? { allowed_clients: [], disallowed_clients: [], blocked_hosts: [] }
            : { enabled: true };
        await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
    });
};

const run2 = async (name) => {
    const theme = 'dark';
    const browser = await chromium.launch();
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    await setupRoutes(page);
    await page.addInitScript((t) => {
        try { localStorage.setItem('account_theme', JSON.stringify(t)); } catch (e) {}
    }, theme);
    await page.goto(`http://127.0.0.1:${PORT}/index.html`);
    await page.waitForTimeout(2800);
    const box = { x: 1125, y: 269, width: 250, height: 195 };
    await page.screenshot({ path: `warp-${name}.png`, clip: box });
    await browser.close();
};

const run = async (theme) => {
    const browser = await chromium.launch();
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    page.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') console.log('PAGE', m.type(), m.text().slice(0, 300)); });

    await setupRoutes(page);
    await page.route('**/control/**', async (route) => {
        const url = route.request().url();
        const body = url.includes('/control/dns_info') ? DNS_STATUS
            : url.includes('/control/stats/config') ? CONFIG
            : url.includes('/control/stats') ? STATS()
            : url.includes('/control/singbox/status') ? SINGBOX_STATUS
            : url.includes('/control/status') ? { ...DNS_STATUS, version: 'v0.0.0' }
            : url.includes('/control/version.json') ? { new_version: '' }
            : url.includes('/control/clients/search') ? [{ '10.10.0.5': 'web-01' }, { '10.10.0.6': 'db-01' }]
            : url.includes('/control/clients') ? { clients: [], auto_clients: [] }
            : url.includes('/control/access/list') ? { allowed_clients: [], disallowed_clients: [], blocked_hosts: [] }
            : { enabled: true };
        await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
    });

    await page.addInitScript((t) => {
        try {
            localStorage.setItem('account_theme', JSON.stringify(t));
        } catch (e) { /* ignore */ }
    }, theme);
    await page.goto(`http://127.0.0.1:${PORT}/index.html`);
    await page.waitForTimeout(3000);
    const boxes = await page.evaluate(() => {
        const cards = document.querySelectorAll('.adm-kpis > div');
        return Array.from(cards).map((c, i) => {
            const r = c.getBoundingClientRect();
            const label = c.textContent.slice(0, 30);
            return { i, x: r.x, y: r.y + window.scrollY, w: r.width, h: r.height, label };
        });
    });
    console.log('KPI_BOXES', theme, JSON.stringify(boxes));
    if (process.env.FIND_STRAYS === '1') {
        const strays = await page.evaluate(() => {
            const out = [];
            for (const el of document.querySelectorAll('*')) {
                const bg = getComputedStyle(el).backgroundColor;
                const m = bg.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
                if (!m) continue;
                const [r, g, b] = [+m[1], +m[2], +m[3]];
                // old global dark palette surfaces
                if ((r === 10 && g === 14 && b === 23) || (r === 20 && g === 27 && b === 42)
                    || (r === 15 && g === 21 && b === 35) || (r === 17 && g === 23 && b === 36)) {
                    const rct = el.getBoundingClientRect();
                    out.push({
                        tag: el.tagName, cls: el.className.toString().slice(0, 80), id: el.id,
                        bg, x: Math.round(rct.x), y: Math.round(rct.y + scrollY),
                        w: Math.round(rct.width), h: Math.round(rct.height),
                    });
                }
            }
            return out;
        });
        console.log('STRAYS', theme, JSON.stringify(strays, null, 1));
    }
    if (process.env.DUMP_GEOM === '1') {
        const geom = await page.evaluate(() => {
            const out = {};
            for (const sel of ['.aegis-protection-split', '.aegis-protection-btn', '.aegis-protection-dropdown',
                '.aegis-protection-dropdown-toggle', '.aegis-protection-dropdown-toggle svg',
                '.aegis-protection-indicator', '.adm-actions', '.aegis-btn-refresh']) {
                const el = document.querySelector(sel);
                if (!el) { out[sel] = null; continue; }
                const r = el.getBoundingClientRect();
                out[sel] = { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) };
            }
            return out;
        });
        console.log('GEOM', theme, JSON.stringify(geom, null, 1));
    }
    await page.screenshot({ path: `dashboard-${theme}.png`, fullPage: true });
    await browser.close();
};

if (process.env.SHOT_OVERVIEW === '1') {
    WARP_PATTERN = [[2, 4], [9, 2], [15, 9], [22, 3]];
    for (const theme of ['dark', 'light']) {
        const browser = await chromium.launch();
        const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
        await setupRoutes(page);
        await page.addInitScript((t) => {
            try { localStorage.setItem('account_theme', JSON.stringify(t)); } catch (e) {}
        }, theme);
        await page.goto(`http://127.0.0.1:${PORT}/index.html#/overview`);
        await page.waitForTimeout(3000);
        await page.screenshot({ path: `overview-${theme}.png`, fullPage: true });
        await browser.close();
    }
    console.log('OVERVIEW_DONE');
    server.close();
    process.exit(0);
}

if (process.env.SHOT_SINGBOX === '1') {
    WARP_PATTERN = [[2, 4], [9, 2], [15, 9], [22, 3]];
    for (const theme of ['dark', 'light']) {
        const browser = await chromium.launch();
        const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
        await setupRoutes(page);
        await page.route('**/control/**', async (route) => {
            const url = route.request().url();
            const body = url.includes('/control/singbox/status')
                ? { status: SINGBOX_STATUS, rulesync: SINGBOX_RULESYNC }
                : url.includes('/control/singbox/config')
                    ? {
                        enabled: true,
                        auto_update: true,
                        tun_enabled: true,
                        tun_interface: 'aegis-tun',
                        clash_api_port: 9090,
                        cloudflare_tunnel_token: '',
                        warp: {
                            enabled: true,
                            endpoint: '162.159.192.1:2408',
                            private_key: 'aGVsbG8td29ybGQ=',
                            peer_public_key: 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=',
                            address: ['172.16.0.2/32'],
                        },
                        routing: {
                            warp_domains: ['paypal.com', 'stripe.com'],
                            rule_set_subscriptions: [],
                            block_bittorrent: true,
                            block_smtp: true,
                            smtp_ports: [25, 465, 587, 2525],
                            force_dns: true,
                            dns_server: '',
                            block_doh: true,
                        },
                    }
                    : url.includes('/control/filtering/status')
                        ? { filters: [], user_rules: [] }
                        : url.includes('/control/status')
                            ? { ...DNS_STATUS, version: 'v0.0.0' }
                            : url.includes('/control/version.json')
                                ? { new_version: '' }
                                : url.includes('/control/tls/status')
                                    ? { enabled: false, certificate_chain: '', private_key: '', server_name: '', port_https: 0, port_dns_over_tls: 0, port_dns_over_quic: 0, valid_chain: false, valid_key: false, valid_pair: false }
                                    : url.includes('/control/profile')
                                        ? { name: 'admin', language: 'zh-CN', theme: '' }
                                        : { enabled: true };
            await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
        });
        await page.addInitScript((t) => {
            try { localStorage.setItem('account_theme', JSON.stringify(t)); } catch (e) {}
        }, theme);
        await page.goto(`http://127.0.0.1:${PORT}/index.html#/outbounds`);
        await page.waitForTimeout(3000);
        // The App shell keeps cards in normal flow (no inner scroll container),
        // so grow the viewport to the full page height before capturing.
        const pageHeight = await page.evaluate(() => document.documentElement.scrollHeight);
        await page.setViewportSize({ width: 1440, height: pageHeight });
        await page.waitForTimeout(300);
        await page.screenshot({ path: `singbox-${theme}.png` });
        await browser.close();
    }
    console.log('SINGBOX_DONE');
    server.close();
    process.exit(0);
}

await run('dark');
await run('light');

if (process.env.SHOT_SINGBOX !== '1') {
    const patterns = [
        ['p1-allzero', '[]'],
        ['p2-midspike', '[[12,12]]'],
        ['p3-endspike', '[[23,12]]'],
        ['p4-adjacent', '[[19,5],[20,12]]'],
        ['p5-decay', '[[5,12],[6,7],[7,3]]'],
        ['p6-real', '[[2,4],[9,2],[15,9],[22,3]]'],
    ];
    for (const [name, pat] of patterns) {
        if (process.env.SKIP_PATTERNS === '1') break;
        WARP_PATTERN = JSON.parse(pat);
        await run2(name);
    }
}
server.close();
console.log('DONE');
