# Simple static site builder: pages/*.html (body + front matter) -> *.html
import os, re, datetime
BASE = "https://acountfanti1-web.github.io"
CH = "https://t.me/menhhahbla"
EMAIL = "acountfanti1@gmail.com"
HERE = os.path.dirname(os.path.abspath(__file__))
NAV = f'<a href="/">Scholarships</a><a href="/alerts.html">Alerts bot</a><a href="/application-kit.html">Kit</a><a href="{CH}">Channel</a>'
NAV_DEV = '<a href="/email-spam-check.html">Email check</a><a href="/dev-services.html">Services</a><a href="/">Scholarships</a>'
CTA = '<div class="cta"><a class="btn" href="https://t.me/Menhahblabot">🔔 Get scholarship alerts on Telegram (7 days free)</a></div>'
def page(title, desc, body, dev=False):
    nav, cta = (NAV_DEV, "") if dev else (NAV, CTA)
    foot = "Small software jobs, fixed prices" if dev else "Official sources only · No agents, no fees"
    return f"""<!doctype html>
<html lang="en" dir="ltr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title><meta name="description" content="{desc}">
<meta property="og:title" content="{title}"><meta property="og:description" content="{desc}">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;800&display=swap">
<link rel="stylesheet" href="/style.css"></head><body>
<header><div class="wrap"><a class="logo" href="/">Scholar<span>Direct</span></a>
<nav>{nav}</nav></div></header>
<main class="wrap">{body}
{cta}</main>
<footer>ScholarDirect · {foot} · Contact: {EMAIL}</footer></body></html>"""
urls=[]
for fn in sorted(os.listdir(os.path.join(HERE,"pages"))):
    src=open(os.path.join(HERE,"pages",fn),encoding="utf-8").read()
    m=re.match(r"<!--\s*title:(.*?)\n\s*desc:(.*?)\n(?:\s*kind:(.*?)\n)?\s*-->\n",src,re.S)
    title,desc=m.group(1).strip(),m.group(2).strip()
    out="index.html" if fn=="index.html" else fn
    open(os.path.join(HERE,out),"w",encoding="utf-8").write(page(title,desc,src[m.end():],(m.group(3) or "").strip()=="dev"))
    urls.append(BASE+"/"+("" if out=="index.html" else out))
today=datetime.date.today().isoformat()
open(os.path.join(HERE,"sitemap.xml"),"w").write('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'+"".join(f"<url><loc>{u}</loc><lastmod>{today}</lastmod></url>\n" for u in urls)+"</urlset>\n")
open(os.path.join(HERE,"robots.txt"),"w").write(f"User-agent: *\nAllow: /\nSitemap: {BASE}/sitemap.xml\n")
print("built",len(urls),"pages")
