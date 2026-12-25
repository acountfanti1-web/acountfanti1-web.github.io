/* Email domain check: SPF, DKIM, DMARC, MX + bounce message decoder.
   Pure logic, no DOM. Runs in the browser (window.EmailCheck) and in Node (tests, fixpack.mjs).
   Read-only: public DNS lookups over HTTPS, nothing else. */
(function (root) {
  "use strict";
  const SELECTORS = ["google", "selector1", "selector2", "default", "k1", "k2", "k3", "s1", "s2", "mail", "dkim",
    "smtp", "zoho", "zmail", "protonmail", "fm1", "mandrill", "pm", "resend", "mxvault", "hostingermail-a", "sig1"];
  // MX host pattern -> provider, the SPF part it needs, and where its DKIM key is made
  const PROVIDERS = [
    [/(^|\.)google(mail)?\.com$/, "Google Workspace", "include:_spf.google.com", "Google Admin console > Apps > Google Workspace > Gmail > Authenticate email"],
    [/\.mail\.protection\.outlook\.com$|\.mx\.microsoft$/, "Microsoft 365", "include:spf.protection.outlook.com", "Microsoft Defender portal > Email authentication settings > DKIM"],
    [/(^|\.)zoho(mail)?\.(com|eu|in|com\.au)$/, "Zoho Mail", "include:zoho.com", "Zoho Mail Admin Console > Domains > Email configuration > DKIM"],
  ];

  function normalizeDomain(input) {
    let s = String(input || "").trim().toLowerCase();
    if (!s) return null;
    if (!/^[a-z][a-z0-9+.-]*:\/\//.test(s)) s = s.slice(s.lastIndexOf("@") + 1).replace(/[>\s]+$/, "");
    try { s = new URL(/:\/\//.test(s) ? s : "http://" + s).hostname; } catch (e) { return null; }
    s = s.replace(/\.$/, "").replace(/^www\./, "");
    if (s.length > 253 || !/^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]+)$/.test(s)) return null;
    return s;
  }

  function parseTxt(data) {
    const parts = String(data).match(/"((?:[^"\\]|\\.)*)"/g);
    return parts ? parts.map(p => p.slice(1, -1).replace(/\\(["\\])/g, "$1")).join("") : String(data);
  }

  const TYPES = { MX: 15, TXT: 16 };
  const DOH = ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"];
  /* Returns {status, records}. Throws only if no resolver gave a usable answer,
     so a network problem is never reported as "record missing". */
  function makeResolver(fetchFn) {
    const cache = new Map();
    async function ask(name, type) {
      let last;
      for (const base of DOH) {
        try {
          const r = await fetchFn(base + "?name=" + encodeURIComponent(name) + "&type=" + type, { headers: { accept: "application/dns-json" } });
          if (!r.ok) throw new Error("HTTP " + r.status);
          const j = await r.json();
          if (j.Status !== 0 && j.Status !== 3) throw new Error("DNS status " + j.Status);
          const recs = (j.Answer || []).filter(a => a.type === TYPES[type]).map(a => type === "TXT" ? parseTxt(a.data) : String(a.data));
          return { status: j.Status, records: recs };
        } catch (e) { last = e; }
      }
      throw new Error("DNS lookup failed for " + name + " (" + (last && last.message) + ")");
    }
    return (name, type) => {
      const k = type + " " + name;
      if (!cache.has(k)) cache.set(k, ask(name, type));
      return cache.get(k);
    };
  }

  const isSpf = t => /^v=spf1(\s|$)/i.test(t.trim());

  /* RFC 7208: include, a, mx, ptr, exists and redirect each cost one lookup, nested ones too. Limit 10. */
  async function countSpfLookups(record, resolve, state) {
    state = state || { count: 0, broken: [], seen: new Set() };
    for (const term of record.trim().split(/\s+/).slice(1)) {
      const m = /^[+\-~?]?(include:|exists:|redirect=|ptr(?=$|:)|a(?=$|[:/])|mx(?=$|[:/]))(\S*)/i.exec(term);
      if (!m) continue;
      state.count++;
      const kind = m[1].toLowerCase(), target = m[2].toLowerCase().replace(/\.$/, "");
      if ((kind !== "include:" && kind !== "redirect=") || target.includes("%")) continue;
      if (state.seen.has(target) || state.seen.size > 40) continue;
      state.seen.add(target);
      const recs = (await resolve(target, "TXT")).records.filter(isSpf);
      if (recs.length !== 1) state.broken.push(target);
      else await countSpfLookups(recs[0], resolve, state);
    }
    return state;
  }

  function mergeSpf(records) {
    const terms = [], rank = { "-all": 3, "~all": 2, "?all": 1 };
    let all = "~all", best = 0;
    for (const r of records) for (const t of r.trim().split(/\s+/).slice(1)) {
      const low = t.toLowerCase();
      if (/^[+\-~?]?all$/.test(low)) { if ((rank[low] || 0) > best) { best = rank[low]; all = low; } }
      else if (!terms.some(x => x.toLowerCase() === low)) terms.push(t);
    }
    if (all === "?all") all = "~all";
    return ["v=spf1", ...terms, all].join(" ");
  }

  async function checkSpf(domain, provider, resolve) {
    const recs = (await resolve(domain, "TXT")).records.filter(isSpf);
    const inc = provider ? provider.spf : "include:YOUR-MAIL-PROVIDER";
    if (!recs.length) return { id: "SPF", status: "fail", title: "No SPF record",
      why: "Receiving servers cannot tell which servers may send email for your domain.",
      fix: { host: domain, type: "TXT", value: "v=spf1 " + inc + " ~all" },
      note: "Add an include for every other service that sends as you (newsletter, invoices, website forms)." };
    if (recs.length > 1) return { id: "SPF", status: "fail", title: recs.length + " SPF records (only one is allowed)", record: recs.join("\n"),
      why: "With more than one SPF record, SPF returns an error for every message.",
      fix: { host: domain, type: "TXT", value: mergeSpf(recs) }, note: "Delete the old SPF records and keep only this merged one." };
    const rec = recs[0], problems = [], s = await countSpfLookups(rec, resolve);
    let status = "ok";
    const bad = (st, msg) => { problems.push(msg); if (status !== "fail") status = st; };
    if (s.count > 10) bad("fail", "It needs " + s.count + " DNS lookups; the limit is 10, so SPF returns an error. Remove services you no longer use.");
    if (s.broken.length) bad("fail", "It includes a name without a valid SPF record: " + s.broken.join(", ") + ". This makes SPF return an error.");
    if (/(^|\s)\+?all(\s|$)/i.test(rec)) bad("fail", "It ends with +all, which lets anyone on the internet send as you.");
    else if (!/[~\-?]all(\s|$)/i.test(rec) && !/redirect=/i.test(rec)) bad("warn", "It has no ~all or -all at the end, so it does not say what to do with other senders.");
    else if (/\?all(\s|$)/i.test(rec)) bad("warn", "It ends with ?all (neutral), which gives almost no protection.");
    const brand = provider && /(google|outlook|zoho)/.exec(provider.spf)[1];
    if (provider && ![...s.seen].some(x => x.includes(brand)))
      bad("warn", "Your mail is received by " + provider.name + ", but its usual SPF entry (" + provider.spf + ") is not in the record. If you also send from there, add it.");
    if (s.count >= 9 && s.count <= 10) bad("warn", "It already uses " + s.count + " of the 10 allowed DNS lookups. Adding one more service may break it.");
    return { id: "SPF", status, title: status === "ok" ? "SPF record looks fine (" + s.count + " of 10 lookups)" : "SPF record has a problem", record: rec, lookups: s.count, why: problems.join(" ") };
  }

  const tags = rec => Object.fromEntries(rec.split(";").map(p => p.split("=")).filter(p => p.length > 1).map(([k, ...v]) => [k.trim().toLowerCase(), v.join("=").trim()]));

  async function checkDmarc(domain, resolve) {
    const labels = domain.split(".");
    for (let i = 0; i <= labels.length - 2; i++) { // a subdomain inherits the parent policy
      const at = labels.slice(i).join(".");
      const recs = (await resolve("_dmarc." + at, "TXT")).records.filter(t => /^v=dmarc1\s*(;|$)/i.test(t.trim()));
      if (!recs.length) continue;
      if (recs.length > 1) return { id: "DMARC", status: "fail", title: "More than one DMARC record", record: recs.join("\n"), why: "Receivers ignore DMARC when there are several records. Keep only one." };
      const t = tags(recs[0]), p = ((i && t.sp) || t.p || "").toLowerCase(), from = i ? " (inherited from " + at + ")" : "";
      if (!["none", "quarantine", "reject"].includes(p)) return { id: "DMARC", status: "fail", title: "DMARC record has no valid policy", record: recs[0],
        why: "The p= tag must be none, quarantine or reject.", fix: { host: "_dmarc." + at, type: "TXT", value: "v=DMARC1; p=none; rua=mailto:dmarc@" + at } };
      if (p === "none") return { id: "DMARC", status: "warn", title: "DMARC only monitors (p=none)" + from, record: recs[0],
        why: "This satisfies the basic Gmail and Outlook rules, but anyone can still fake your address." + (t.rua ? "" : " There is also no rua= address, so you receive no reports."),
        note: "Move to p=quarantine only after every real sender passes SPF or DKIM, otherwise you will lose good mail." };
      return { id: "DMARC", status: "ok", title: "DMARC protects the domain (p=" + p + ")" + from, record: recs[0], why: t.rua ? "" : "Optional: add rua=mailto:... to receive reports." };
    }
    return { id: "DMARC", status: "fail", title: "No DMARC record", why: "Gmail and Outlook.com require one from bulk senders, and without it anyone can fake your address.",
      fix: { host: "_dmarc." + domain, type: "TXT", value: "v=DMARC1; p=none; rua=mailto:dmarc@" + domain }, note: "Create the dmarc@ mailbox (or use an existing address) so the reports have somewhere to go." };
  }

  async function checkDkim(domain, provider, resolve, extra) {
    const list = [...new Set([...(extra || []), ...SELECTORS])];
    const found = [], revoked = [];
    let failed = 0;
    await Promise.all(list.map(async s => {
      let r;
      try { r = await resolve(s + "._domainkey." + domain, "TXT"); } catch (e) { failed++; return; }
      for (const t of r.records) {
        const p = /(^|;)\s*p=([^;]*)/i.exec(t);
        if (p) { (p[2].trim() ? found : revoked).push(s); break; }
      }
    }));
    found.sort(); revoked.sort();
    if (found.length) return { id: "DKIM", status: "ok", title: "DKIM key found (selector: " + found.join(", ") + ")", selectors: found,
      why: "A key is published. Whether your messages are really signed with it only shows in a received message." };
    const where = provider ? " For " + provider.name + ": " + provider.dkim + "." : "";
    if (revoked.length) return { id: "DKIM", status: "fail", title: "DKIM key is empty (selector: " + revoked.join(", ") + ")", why: "An empty key means it was revoked, so signatures made with it fail." + where };
    return { id: "DKIM", status: "warn", title: failed ? "DKIM check was incomplete" : "No DKIM key found under the common names",
      why: "The key name (selector) cannot be listed from outside, so this is not proof that DKIM is missing. Open a message you sent, choose Show original, and look for s= in the DKIM-Signature line, then enter it above." + where };
  }

  async function check(input, opts) {
    opts = opts || {};
    const domain = normalizeDomain(input);
    if (!domain) throw new Error("Please enter a domain like example.com");
    const resolve = opts.resolve || makeResolver(opts.fetch || root.fetch.bind(root));
    const mx = await resolve(domain, "MX");
    if (mx.status === 3) throw new Error("The domain " + domain + " does not exist in public DNS. Check the spelling.");
    const hosts = mx.records.map(r => r.trim().split(/\s+/)).sort((a, b) => a[0] - b[0]).map(p => (p[1] || "").replace(/\.$/, "").toLowerCase());
    const nullMx = hosts.length === 1 && hosts[0] === "";
    let provider = null;
    for (const [re, name, spf, dkim] of PROVIDERS) if (hosts.some(h => re.test(h))) { provider = { name, spf, dkim }; break; }
    const sel = String(opts.selector || "").toLowerCase().split(/[\s,]+/).filter(s => /^[a-z0-9._-]{1,63}$/.test(s));
    const mxItem = nullMx || !hosts.length
      ? { id: "MX", status: "warn", title: "This domain does not receive email", why: "There is no mail server (MX) record, so replies and bounce reports cannot reach you." }
      : { id: "MX", status: "ok", title: "Mail is received by " + (provider ? provider.name : hosts[0]), record: hosts.join("\n"), why: "" };
    const items = [mxItem, ...(await Promise.all([checkSpf(domain, provider, resolve), checkDkim(domain, provider, resolve, sel), checkDmarc(domain, resolve)]))];
    const fails = items.filter(i => i.status === "fail").length, warns = items.filter(i => i.status === "warn").length;
    return { domain, provider: provider && provider.name, items, fails, warns };
  }

  // Wording based on Google's "Gmail SMTP errors and codes" page and Microsoft's 5.7.515 article.
  const BOUNCES = [
    [/5\.7\.515/, "Outlook.com / Hotmail: your domain fails authentication", "Microsoft requires SPF and DKIM to pass, plus a DMARC record that matches your From address.", "Fix SPF, DKIM and DMARC below, then send again."],
    [/[45]\.7\.26[\s\S]*DMARC policy|DMARC policy[\s\S]*[45]\.7\.26/i, "Gmail: blocked by your own DMARC policy", "The message passed neither SPF nor DKIM for your From domain, and your DMARC record tells Gmail to refuse it.", "Find which service sent the message and add it to SPF or turn on its DKIM. Do not just delete DMARC."],
    [/[45]\.7\.26[\s\S]*hard fail|hard fail[\s\S]*[45]\.7\.26/i, "Gmail: the sending server is not in your SPF record", "Your SPF record ends in -all and does not list the server that sent this message.", "Add that service to SPF. The server address is in the bounce, after \"with the ip\"."],
    [/[45]\.7\.26/, "Gmail: the sender is unauthenticated", "Gmail requires every sender to pass SPF or DKIM. This message passed neither.", "Fix SPF first (fastest), then turn on DKIM."],
    [/[45]\.7\.27/, "Gmail: SPF did not pass", "The server that sent the message is not allowed by your SPF record.", "Add the sending service to your SPF record."],
    [/[45]\.7\.30/, "Gmail: DKIM did not pass", "The message had no valid DKIM signature.", "Turn on DKIM in your mail service and publish the key it gives you."],
    [/[45]\.7\.32/, "Gmail: From address is not aligned", "SPF or DKIM passed for a different domain than the one in your From address.", "Set up a custom sending domain (DKIM) in the service that sends for you."],
    [/[45]\.7\.25/, "Gmail: the server has no reverse DNS (PTR)", "The sending server's IP address has no matching PTR record.", "Only the server's hosting company can set this. Ask them, or send through a proper mail service."],
    [/[45]\.7\.24/, "Gmail: suspicious SPF record", "Gmail found one or more suspicious entries in your SPF record.", "Check the SPF result below."],
    [/[45]\.7\.29/, "Gmail: no TLS encryption", "The message was not sent over an encrypted (TLS) connection.", "Turn on TLS/STARTTLS in the sending server or plugin."],
    [/[45]\.7\.28/, "Gmail: unusual rate of unwanted mail from your server", "This is about sending volume or a hacked account, not DNS records.", "Stop sending, look for a hacked mailbox or website form, then slow down."],
    [/very low reputation|likely unsolicited/i, "Gmail: low reputation", "Gmail treats the message, server or domain as likely spam. Correct records help but do not repair reputation by themselves.", "Fix the records, send only to people who asked, and give it time."],
    [/5\.1\.1/, "The address does not exist", "The recipient's mailbox was not found. This is not a problem with your domain.", "Check the spelling of the address."],
  ];
  function decodeBounce(text) {
    const s = String(text || "");
    if (!s.trim()) return null;
    for (const [re, title, why, fix] of BOUNCES) if (re.test(s)) return { known: true, title, why, fix };
    return { known: false, title: "This code is not in our list", why: "We only explain the common Gmail and Outlook.com codes.", fix: "Check the domain below. If the records are fine, the cause is probably content, reputation or the recipient's own rules." };
  }

  /* Telegram start parameter: only A-Z a-z 0-9 _ - and at most 64 characters */
  function telegramParam(domain) {
    const p = "emailfix_" + domain.replace(/\./g, "_");
    return p.length <= 64 && !/_/.test(domain) ? p : "emailfix";
  }

  const api = { normalizeDomain, parseTxt, makeResolver, countSpfLookups, mergeSpf, check, decodeBounce, telegramParam };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.EmailCheck = api;
})(typeof window !== "undefined" ? window : globalThis);
