// Chrome executes this function in the target tab's isolated world.
function collectSellerSignals(scanUrl) {
    const source = new URL(location.href);
    const target = new URL(scanUrl);
    source.hash = "";
    target.hash = "";
    const domainOnly = scanUrl === target.origin;
    if (source.origin !== target.origin || (!domainOnly && source.href !== target.href)) return {};

    source.search = "";
    const result = { sourceUrl: source.href, pageTitle: document.title.slice(0, 300),
        contactBlocks: [], policyBlocks: [], domLinks: [] };
    // Public merchant evidence only. Never collect entered values or account pages.
    if (/(?:^|\/)(?:account|checkout|orders|login|admin)(?:\/|$)/i.test(source.pathname)) return result;
    const visible = el => !el.closest("form, input, textarea, select, [contenteditable], [hidden], [aria-hidden='true']") && el.getClientRects().length > 0;
    const compact = el => (el.innerText || "").replace(/\s+/g, " ").trim();
    const anchors = [...document.querySelectorAll("a[href]")].filter(visible);
    result.domLinks = anchors.filter(a => /contact|privacy|terms|refund|return|exchange|shipping|delivery|cancellation|support|\bfaqs?\b/i.test(a.href + " " + compact(a)))
        .slice(0, 72).map(a => ({ href: a.href.slice(0, 1000), text: compact(a).slice(0, 150) }));
    const catalogLinks = new Map();
    for (const anchor of anchors) {
        const target = new URL(anchor.href);
        if (target.origin !== source.origin || !/\/(?:products?|collections?|cart|bag)(?:\/|$)/i.test(target.pathname)) continue;
        target.search = "";
        target.hash = "";
        catalogLinks.set(target.href, compact(anchor).slice(0, 150));
        if (catalogLinks.size === 8) break;
    }
    result.domLinks.push(...[...catalogLinks].map(([href, text]) => ({ href: href.slice(0, 1000), text })));
    const seen = new Set();
    for (const el of document.querySelectorAll("p, li, address, a, span")) {
        if (!visible(el) || el.closest("nav") || el.querySelector("p, li, address")) continue;
        const text = compact(el);
        const href = el.tagName === "A" ? el.href : undefined;
        if (!text || text.length > 700 || seen.has(text)) continue;
        if (!(/(?:phone|telephone|mobile|call|whats\s*app|support|exchange|contact|india|tamil nadu|maharashtra)/i.test(text) && /\d/.test(text))
            && !/@|\+\d/.test(text) && !/^(?:tel:|mailto:)|wa\.me\//i.test(href || "")) continue;
        seen.add(text);
        result.contactBlocks.push({ text, ...(href ? { href: href.slice(0, 1000) } : {}) });
        if (result.contactBlocks.length >= 60) { result.evidenceTruncated = true; break; }
    }
    if (/policy|policies|refund|return|exchange|shipping|delivery|cancellation|privacy|terms|faqs?/i.test(source.pathname + " " + document.title)) {
        const main = document.querySelector(".shopify-policy__body, main, [role='main'], article, #MainContent");
        let total = 0;
        if (main) for (const el of main.querySelectorAll("h1,h2,h3,h4,h5,h6,p,li,tr")) {
            if (!visible(el) || el.closest("nav, footer, header, aside") || (el.tagName === "P" && el.closest("li, tr"))) continue;
            const text = compact(el);
            if (!text) continue;
            if (text.length > 1500) { result.evidenceTruncated = true; continue; }
            total += text.length;
            if (total > 40000) { result.evidenceTruncated = true; break; }
            result.policyBlocks.push({ text, level: /^H[1-6]$/.test(el.tagName) ? Number(el.tagName[1]) : 0 });
            if (result.policyBlocks.length >= 120) { result.evidenceTruncated = true; break; }
        }
    }
    return result;
}
