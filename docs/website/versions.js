// Version selector and notice banner for multi-version documentation
// (/KMIPKit/, /KMIPKit/vX.Y/, /KMIPKit/dev/, and /KMIPKit/versions.json).
(() => {
    const menu = document.getElementById('kmipkit-versions');
    if (!menu) {
        return;
    }

    const languages = document.getElementById('kmipkit-languages');
    menu.addEventListener('toggle', () => {
        if (menu.open && languages) {
            languages.open = false;
        }
    });
    if (languages) {
        languages.addEventListener('toggle', () => {
            if (languages.open) {
                menu.open = false;
            }
        });
    }
    menu.addEventListener('click', (event) => {
        const link = event.target.closest('a');
        if (link) {
            link.hash = location.hash;
        }
    });
    document.addEventListener('click', (event) => {
        if (!menu.contains(event.target)) {
            menu.open = false;
        }
    });
    menu.addEventListener('keydown', (event) => {
        if (event.key === 'Escape') {
            menu.open = false;
            menu.querySelector('summary').focus();
        }
    });

    if (!location.protocol.startsWith('http')) {
        return;
    }

    const currentId = menu.dataset.version || 'dev';
    const bookRoot = new URL(menu.dataset.root || './', location.href);
    const subSuffix = `/${currentId}/`;
    const atSubpath = bookRoot.pathname.endsWith(subSuffix);
    const siteRoot = atSubpath ? new URL('../', bookRoot) : bookRoot;
    const relativePage = location.pathname.startsWith(bookRoot.pathname)
        ? location.pathname.slice(bookRoot.pathname.length)
        : '';

    const hrefFor = (entry, hasStable) => {
        const base = (entry.latest || (!hasStable && entry.id === 'dev' && !atSubpath))
            ? siteRoot
            : new URL(`${entry.id}/`, siteRoot);
        const target = new URL(relativePage, base);
        target.hash = location.hash;
        return target.href;
    };

    const labelFor = (entry) => {
        if (entry.id === 'dev') {
            return 'dev (main)';
        }
        const suffix = [];
        if (entry.patch) {
            suffix.push(entry.patch);
        }
        if (entry.latest) {
            suffix.push('latest');
        }
        return suffix.length > 0 ? `${entry.label} (${suffix.join(', ')})` : entry.label;
    };

    fetch(new URL('versions.json', siteRoot))
        .then((response) => (response.ok ? response.json() : null))
        .then((manifest) => {
            if (!manifest || !Array.isArray(manifest.versions)) {
                return;
            }
            const hasStable = Boolean(manifest.latest);
            const list = menu.querySelector('ul');
            if (list) {
                list.textContent = '';
                for (const entry of manifest.versions) {
                    const li = document.createElement('li');
                    const a = document.createElement('a');
                    a.href = hrefFor(entry, hasStable);
                    a.textContent = labelFor(entry);
                    if (entry.id === currentId) {
                        a.setAttribute('aria-current', 'page');
                        const summary = menu.querySelector('summary');
                        if (summary) {
                            summary.textContent = entry.id === 'dev' ? 'dev' : entry.label;
                        }
                    }
                    li.appendChild(a);
                    list.appendChild(li);
                }
            }

            const main = document.querySelector('main');
            if (!main || document.querySelector('.version-notice')) {
                return;
            }
            const latestEntry = manifest.versions.find((entry) => entry.id === manifest.latest);
            if (currentId === 'dev' && latestEntry) {
                const notice = document.createElement('p');
                notice.className = 'version-notice';
                notice.append('This page describes the unreleased development branch (main). For the latest stable release, see ');
                const link = document.createElement('a');
                link.href = hrefFor(latestEntry, true);
                link.textContent = `KMIPKit ${latestEntry.label}`;
                notice.append(link, '.');
                main.prepend(notice);
            } else if (currentId !== 'dev' && latestEntry && currentId !== latestEntry.id) {
                const currentEntry = manifest.versions.find((entry) => entry.id === currentId);
                const shown = currentEntry ? currentEntry.label : currentId;
                const notice = document.createElement('p');
                notice.className = 'version-notice version-notice-outdated';
                notice.append(`You are reading the documentation for KMIPKit ${shown}. The latest stable release is `);
                const link = document.createElement('a');
                link.href = hrefFor(latestEntry, true);
                link.textContent = `KMIPKit ${latestEntry.label}`;
                notice.append(link, '.');
                main.prepend(notice);
            }
        })
        .catch(() => {
            // Works offline or before versions.json is published.
        });
})();
