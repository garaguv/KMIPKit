// The menu of the languages, which works without this: it is made of links to
// the same page in each language (docs/translating.md). This remembers the one
// that was chosen, keeps the place in the page, and closes the menu.
(() => {
    const menu = document.getElementById('kmipkit-languages');
    if (!menu) {
        return;
    }
    const KEY = 'kmipkit-language';
    const links = [...menu.querySelectorAll('a')];

    menu.addEventListener('click', (event) => {
        const link = event.target.closest('a');
        if (!link) {
            return;
        }
        try {
            localStorage.setItem(KEY, link.lang);
        } catch {
            // Without storage the choice lasts as long as the page.
        }
        // The anchors are the same in every language.
        if (link.rel === 'alternate') {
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

    // Who comes from outside to a page in English, having chosen another
    // language before, goes to the page in that language. Inside the site
    // every link leads where it says.
    const site = new URL(menu.dataset.root || './', location.href).href;
    if (!location.protocol.startsWith('http')
        || document.documentElement.lang !== 'en'
        || document.referrer.startsWith(site)) {
        return;
    }
    let chosen = null;
    try {
        chosen = localStorage.getItem(KEY);
    } catch {
        return;
    }
    const same = links.find((link) => link.lang === chosen && link.rel === 'alternate');
    if (same && chosen !== 'en') {
        location.replace(same.href + location.search + location.hash);
    }
})();
