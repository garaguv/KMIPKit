// KMIPKit Modern Docs Enhancements:
// - Brand SVG logo in header
// - Home page layout detection
// - Automatic right-hand "On this page" TOC with scroll-spy
// - Interactive Hero Quick-Install switcher + multi-language code tabs (synced via localStorage)
// - Code block language badges
// - Modern Prev / Next footer navigation cards
(() => {
    const LANG_STORAGE_KEY = 'kmipkit-preferred-code-lang';
    const root = typeof path_to_root === 'string' ? path_to_root : '';

    // 1. Detect home page (index.html at site or language root)
    const isHome = Boolean(document.querySelector('.kmip-hero'));
    if (isHome) {
        document.body.classList.add('is-home');
    }

    // 2. Enhance header title with crisp SVG logo mark linking to Home
    const titleEl = document.querySelector('.menu-title');
    if (titleEl && !titleEl.querySelector('.kmip-brand-link')) {
        const text = titleEl.textContent.trim() || 'KMIPKit';
        const link = document.createElement('a');
        link.className = 'kmip-brand-link';
        link.href = `${root}index.html`;
        link.innerHTML =
            '<svg class="kmip-brand-logo" viewBox="0 0 64 64" fill="none" aria-hidden="true">' +
            '<defs><linearGradient id="kmip-nav-grad" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">' +
            '<stop offset="0%" stop-color="#6366f1"/><stop offset="100%" stop-color="#06b6d4"/>' +
            '</linearGradient></defs>' +
            '<rect x="4" y="4" width="56" height="56" rx="14" fill="url(#kmip-nav-grad)"/>' +
            '<circle cx="25" cy="30" r="9.5" stroke="#ffffff" stroke-width="4.5"/>' +
            '<circle cx="25" cy="30" r="2.8" fill="#ffffff"/>' +
            '<path d="M34.5 30H50M44 30V37M49 30V35" stroke="#ffffff" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/>' +
            '</svg>' +
            `<span>${text}</span>`;
        titleEl.textContent = '';
        titleEl.appendChild(link);
    }

    // 3. Language preference helpers
    const readPreferredLang = () => {
        try {
            return localStorage.getItem(LANG_STORAGE_KEY);
        } catch {
            return null;
        }
    };
    const savePreferredLang = (lang) => {
        try {
            localStorage.setItem(LANG_STORAGE_KEY, lang);
        } catch {
            // ignore storage errors
        }
    };

    const normalizeLang = (cls) => {
        const raw = cls.toLowerCase();
        if (raw === 'ts' || raw === 'typescript' || raw === 'js' || raw === 'javascript') return 'node';
        if (raw === 'cs' || raw === 'csharp') return 'csharp';
        if (raw === 'py' || raw === 'python') return 'python';
        if (raw === 'rs' || raw === 'rust') return 'rust';
        return raw;
    };

    const displayLang = (raw) => {
        const map = {
            rust: 'Rust',
            python: 'Python',
            go: 'Go',
            java: 'Java',
            csharp: 'C#',
            cs: 'C#',
            ts: 'Node.js',
            typescript: 'Node.js',
            js: 'JavaScript',
            node: 'Node.js',
            cpp: 'C++',
            c: 'C',
            bash: 'Bash',
            sh: 'Shell',
            yaml: 'YAML',
            toml: 'TOML',
            json: 'JSON',
            xml: 'XML',
            hcl: 'HCL',
            ini: 'INI',
            cmake: 'CMake',
            console: 'Terminal',
        };
        return map[raw.toLowerCase()] || raw.toUpperCase();
    };

    // 4. Hero Quick-Install Switcher
    const quickbox = document.querySelector('[data-quickbox]');
    const syncQuickbox = (lang) => {
        if (!quickbox) return;
        const tab = quickbox.querySelector(`.kmip-qtab[data-lang="${lang}"]`);
        const panel = quickbox.querySelector(`.kmip-qpanel[data-lang="${lang}"]`);
        if (!tab || !panel) return;
        for (const t of quickbox.querySelectorAll('.kmip-qtab')) {
            const active = t === tab;
            t.classList.toggle('active', active);
            t.setAttribute('aria-selected', active ? 'true' : 'false');
        }
        for (const p of quickbox.querySelectorAll('.kmip-qpanel')) {
            p.classList.toggle('active', p === panel);
        }
        const cmdEl = quickbox.querySelector('[data-qcmd]');
        if (cmdEl && panel.dataset.cmd) {
            cmdEl.textContent = panel.dataset.cmd;
        }
        const linkEl = quickbox.querySelector('[data-qlink]');
        if (linkEl && panel.dataset.href) {
            linkEl.setAttribute('href', panel.dataset.href);
            linkEl.innerHTML = `${panel.dataset.label || 'Quickstart'} &rarr;`;
        }
    };

    if (quickbox) {
        quickbox.addEventListener('click', (event) => {
            const tab = event.target.closest('.kmip-qtab');
            if (tab) {
                const lang = tab.dataset.lang;
                savePreferredLang(lang);
                syncQuickbox(lang);
                syncAllCodeTabs(lang);
                return;
            }
            const copyBtn = event.target.closest('[data-qcopy]');
            if (copyBtn) {
                const cmd = quickbox.querySelector('[data-qcmd]')?.textContent?.trim() || '';
                if (cmd && navigator.clipboard) {
                    navigator.clipboard.writeText(cmd).then(() => {
                        const orig = copyBtn.textContent;
                        copyBtn.textContent = 'Copied!';
                        setTimeout(() => { copyBtn.textContent = orig; }, 1600);
                    }).catch(() => {});
                }
            }
        });
    }

    // 5. Interactive Multi-Language Code Tabs (.code-tabs[data-tabs])
    const tabGroups = [...document.querySelectorAll('.code-tabs[data-tabs]')];
    const syncAllCodeTabs = (lang) => {
        for (const group of tabGroups) {
            const btn = group.querySelector(`.code-tabs-btn[data-lang="${lang}"]`);
            if (btn) btn.click();
        }
    };

    for (const group of tabGroups) {
        const pres = [...group.querySelectorAll(':scope > pre')];
        if (pres.length < 2) continue;
        const bar = document.createElement('div');
        bar.className = 'code-tabs-bar';
        bar.setAttribute('role', 'tablist');

        const buttons = pres.map((pre, index) => {
            const code = pre.querySelector('code');
            const match = (code?.className || '').match(/language-([a-z0-9_+-]+)/i);
            const rawLang = match ? match[1] : `tab-${index + 1}`;
            const normLang = normalizeLang(rawLang);
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'code-tabs-btn' + (index === 0 ? ' active' : '');
            btn.dataset.lang = normLang;
            btn.setAttribute('role', 'tab');
            btn.setAttribute('aria-selected', index === 0 ? 'true' : 'false');
            btn.textContent = displayLang(rawLang);
            if (index !== 0) pre.classList.add('tab-hidden');
            btn.addEventListener('click', (ev) => {
                for (let i = 0; i < pres.length; i++) {
                    const active = i === index;
                    buttons[i].classList.toggle('active', active);
                    buttons[i].setAttribute('aria-selected', active ? 'true' : 'false');
                    pres[i].classList.toggle('tab-hidden', !active);
                }
                if (ev.isTrusted) {
                    savePreferredLang(normLang);
                    syncQuickbox(normLang);
                    for (const other of tabGroups) {
                        if (other === group) continue;
                        const matchBtn = other.querySelector(`.code-tabs-btn[data-lang="${normLang}"]`);
                        if (matchBtn) matchBtn.click();
                    }
                }
            });
            bar.appendChild(btn);
            return btn;
        });
        group.prepend(bar);
    }

    const savedLang = readPreferredLang();
    if (savedLang) {
        syncQuickbox(savedLang);
        syncAllCodeTabs(savedLang);
    }

    // 6. Add subtle language pill badges to standalone code blocks
    for (const pre of document.querySelectorAll('.content main pre')) {
        if (pre.classList.contains('mermaid')) continue;
        if (pre.closest('.code-tabs') || pre.closest('.kmip-quickbox')) continue;
        const code = pre.querySelector('code');
        const match = (code?.className || '').match(/language-([a-z0-9_+-]+)/i);
        if (!match) continue;
        const lang = match[1].toLowerCase();
        if (lang === 'text' || lang === 'plaintext') continue;
        const badge = document.createElement('span');
        badge.className = 'kmip-code-lang';
        badge.textContent = displayLang(lang);
        pre.appendChild(badge);
    }

    // 7. Right-hand "On this page" Table of Contents with Scroll-Spy
    const contentEl = document.querySelector('#content.content') || document.querySelector('.content');
    const mainEl = contentEl?.querySelector('main');
    if (!isHome && contentEl && mainEl) {
        const headings = [...mainEl.querySelectorAll('h2[id], h3[id]')];
        if (headings.length >= 2) {
            const aside = document.createElement('aside');
            aside.className = 'kmip-toc';
            aside.setAttribute('aria-label', 'On this page');

            const title = document.createElement('div');
            title.className = 'kmip-toc-title';
            title.textContent = 'On this page';
            aside.appendChild(title);

            const ul = document.createElement('ul');
            const tocLinks = new Map();
            for (const h of headings) {
                const li = document.createElement('li');
                li.className = h.tagName === 'H3' ? 'toc-h3' : 'toc-h2';
                const a = document.createElement('a');
                a.href = `#${h.id}`;
                a.textContent = h.textContent.trim();
                li.appendChild(a);
                ul.appendChild(li);
                tocLinks.set(h.id, a);
            }
            aside.appendChild(ul);
            contentEl.appendChild(aside);

            let currentActive = null;
            const setActive = (id) => {
                if (currentActive === id) return;
                currentActive = id;
                for (const [key, link] of tocLinks) {
                    link.classList.toggle('active', key === id);
                }
            };

            const observer = new IntersectionObserver(
                (entries) => {
                    const visible = entries
                        .filter((e) => e.isIntersecting)
                        .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
                    if (visible.length > 0) {
                        setActive(visible[0].target.id);
                    }
                },
                { rootMargin: '-72px 0px -70% 0px', threshold: 0 },
            );
            for (const h of headings) observer.observe(h);
            if (headings[0]) setActive(headings[0].id);
        }
    }

    // 8. Build modern Prev / Next Footer Navigation Cards from mdBook's links
    if (!isHome && mainEl) {
        const prevLink = document.querySelector('a.nav-chapters.previous');
        const nextLink = document.querySelector('a.nav-chapters.next');
        if (prevLink || nextLink) {
            const titleForHref = (href) => {
                try {
                    const abs = new URL(href, location.href).pathname;
                    for (const a of document.querySelectorAll('#mdbook-sidebar a[href], nav.sidebar a[href]')) {
                        if (new URL(a.href, location.href).pathname === abs) {
                            return a.textContent.trim();
                        }
                    }
                } catch {
                    // ignore
                }
                return null;
            };

            const pager = document.createElement('nav');
            pager.className = 'kmip-pager';
            pager.setAttribute('aria-label', 'Chapter navigation');

            if (prevLink) {
                const a = document.createElement('a');
                a.className = 'kmip-pager-card kmip-pager-prev';
                a.href = prevLink.getAttribute('href');
                const label = titleForHref(a.href) || 'Previous';
                a.innerHTML = `<span class="kmip-pager-label">&larr; Previous</span><span class="kmip-pager-title"></span>`;
                a.querySelector('.kmip-pager-title').textContent = label;
                pager.appendChild(a);
            }
            if (nextLink) {
                const a = document.createElement('a');
                a.className = 'kmip-pager-card kmip-pager-next';
                a.href = nextLink.getAttribute('href');
                const label = titleForHref(a.href) || 'Next';
                a.innerHTML = `<span class="kmip-pager-label">Next &rarr;</span><span class="kmip-pager-title"></span>`;
                a.querySelector('.kmip-pager-title').textContent = label;
                pager.appendChild(a);
            }
            mainEl.appendChild(pager);
        }
    }
})();
