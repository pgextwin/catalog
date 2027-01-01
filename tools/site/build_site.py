#!/usr/bin/env python3
"""Generate the public pgextwin website from canonical catalog data.

Inputs (canonical, hand-maintained elsewhere):
  registry/current.json        packages / routes / releases / assets
  site/data/not-included.json  21 non-included items (EN/JA)
  site/data/official-watch.json official-build watch items (EN/JA)
  site/data/package-summaries-ja.json Japanese package summaries (all packages)
  site/data/package-categories.json use-case categories (all packages)
  site/data/package-meta.json   official URL / upstream & published dates / patches
  site/data/package-limitations.json feature-limitation notes (subset)
  site/{en,ja}/docs/*.md       documentation hub documents (68-doc set)
  site/en/docs/quickstart.md   CLI version / download URL / SHA-256 source

Outputs (generated, committed; CI runs --check for regeneration diff):
  site/{en,ja}/index.html, cli.html, not-included.html, docs/*.html
  site/assets/styles.css, site/assets/filter.js, site/sitemap.xml

Canonical base URL is https://pgextwin.github.io/catalog/ (unchanged).
"""
from __future__ import annotations
import argparse, html, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = "https://pgextwin.github.io/catalog/"
GA = "G-L47JPK7V99"

COPY = {
 "en": dict(
  title="pgextwin — PostgreSQL Extensions for Windows x64 in One CLI",
  desc="Discover, download, verify, and install PostgreSQL 15-19 extensions for Windows x64 with one CLI. Signed catalog of 80 extensions provided by pgextwin (352 slots) plus external and standalone packages.",
  headline="PostgreSQL Extensions for Windows x64 in One CLI",
  lead="pgextwin is a single Windows CLI to discover, download, verify, and install PostgreSQL extensions for Windows x64 on PostgreSQL 15–19. It uses a signed catalog of 80 extensions across 352 extension × PG-major slots, complete with provenance and license notices.",
  features=[("Signed Catalog","80 extensions across 352 extension × PG-major slots via a signed catalog feed with provenance and license notices."),
            ("Single Windows CLI","Manage extensions for Windows x64 and PostgreSQL 15–19 with four commands in pgextwin.exe: list, download, verify, and install."),
            ("Dry-Run by Default","The install command runs in dry-run mode by default and writes to disk only when --apply is specified.")],
  quick="Quickstart", dl="Download pgextwin.exe", sha="SHA-256",
  steps=["Download pgextwin.exe and verify its SHA-256 (below).","Discover available extensions with list.","Fetch and verify packages with download and verify.","Preview with install (dry-run by default), then write with install --apply."],
  central="Included extensions", central_intro="80 PostgreSQL extensions built and provided by pgextwin across 352 extension × PG-major slots for Windows x64 (PostgreSQL 15–19), published through a signed catalog feed with provenance and license notices. Expand a row for versions, per-PG downloads, and checksums.",
  external="External and standalone packages", external_intro="Packages provided by upstream or community builds and standalone tools, listed in the same signed catalog.",
  search="Search extensions…", all_categories="All use cases", filter_category="Filter by use case",
  upstream_updated="Upstream updated", package_published="Package published", last_reviewed="Last reviewed",
  reviewed_title="Catalog approval review date", dates_note="\"Upstream updated\" is the upstream commit date of the included version, \"Package published\" is the publication date of the included version in the pgextwin catalog (or the provider's release publication date for external packages), and \"Last reviewed\" is the catalog approval review date.",
  badge_upstream="Upstream source", badge_patches="Compatibility patches", badge_external="Upstream / community build", badge_limit="Feature limitations",
  cmd_central="CLI commands (install runs as a dry-run by default; add --apply to write)", cmd_external="CLI commands (download & verify; install manually)",
  all_origins="All origins", origin_central="Provided by pgextwin", origin_external="External / standalone", all_pg="All PostgreSQL majors",
  noninc="Non-included items", inprog="Extensions in progress", inprog_intro="PostgreSQL extensions currently under active investigation or Windows packaging work, sourced from the reviewed non-included catalog records.", noninc_intro="21 reviewed items not included in the catalog, with reasons, last-checked dates, and official links.",
  watch="Official builds under observation",
  watch_intro="Tracked separately from the 21 non-included items above: upstream official Windows builds currently under observation (not counted toward the 21 non-included total).",
  count_breakdown="{count} packages shown ({central} included by pgextwin · {external} external / standalone)",
  link_install="Install guide", link_build="build repo", link_arch="Architecture", link_feed="Catalog feed", link_recipes="Recipes", link_api="API / JSON", link_cliref="CLI reference",
  docs="Documentation Hub", cli="CLI", home="Catalog", other="日本語",
  version="Version", license="License", pg="PostgreSQL", downloads="Downloads", last="Last checked", official="Official site",
  users="For PostgreSQL users", users_d="Get the CLI, install extensions, browse the catalog, and find help.",
  devs="For extension developers", devs_d="Build recipes, signing and provenance, catalog feed format, compatibility notes, and how to contact us.",
  footer="Documentation Hub · GitHub catalog / build repositories · Support via GitHub Discussions · Security via Private Vulnerability Reporting",
 ),
 "ja": dict(
  title="pgextwin — Windows x64 向け PostgreSQL 拡張機能をひとつの CLI で",
  desc="Windows x64 向け PostgreSQL 15〜19 拡張機能を、ひとつの CLI で検索・ダウンロード・検証・インストール。署名付きカタログにpgextwinが提供する80拡張（352枠）と外部・スタンドアロンパッケージを掲載。",
  headline="Windows x64 向け PostgreSQL 拡張機能をひとつの CLI で",
  lead="pgextwin は、Windows x64 上の PostgreSQL 15–19 向け拡張機能を検索・ダウンロード・検証・インストールするための単一 Windows CLI です。署名付きカタログで 80 拡張機能・352 枠（拡張機能 × PG メジャーバージョン）を提供し、出所情報とライセンス表記を併記しています。",
  features=[("署名付きカタログ","80 拡張機能・352 枠（拡張機能 × PG メジャーバージョン）を、出所情報とライセンス表記付きの署名済みカタログフィードで提供します。"),
            ("単一の Windows CLI","pgextwin.exe の list・download・verify・install の 4 コマンドで、Windows x64・PostgreSQL 15–19 向け拡張機能を扱えます。"),
            ("既定でドライランのインストール","install は既定でドライラン動作となり、--apply を指定した場合のみ書き込みを行います。")],
  quick="クイックスタート", dl="pgextwin.exe をダウンロード", sha="SHA-256",
  steps=["pgextwin.exe をダウンロードし、SHA-256（下記）を確認します。","list で利用可能な拡張機能を検索します。","download と verify でパッケージを取得・検証します。","既定ドライランの install で内容を確認し、install --apply で書き込みを実行します。"],
  central="収録拡張（pgextwin提供）", central_intro="pgextwinがビルドして提供する、Windows x64（PostgreSQL 15–19）向けの80拡張機能・352枠（拡張機能 × PG メジャーバージョン）を収録し、署名付きカタログフィードと出所情報・ライセンス表記を公開しています。各行を開くと版・PG別ダウンロード・チェックサムを確認できます。",
  external="外部・スタンドアロンパッケージ", external_intro="上流・コミュニティビルドのパッケージとスタンドアロンツールも、同じ署名付きカタログに掲載しています。",
  search="拡張機能を検索…", all_categories="すべての用途", filter_category="用途で絞り込む",
  upstream_updated="上流更新日", package_published="パッケージ公開日", last_reviewed="最終確認日",
  reviewed_title="カタログ収録の承認審査日", dates_note="「上流更新日」は収録版の上流コミット日、「パッケージ公開日」はpgextwinカタログ収録版の公開日（外部パッケージは提供元のリリース公開日）、「最終確認日」はカタログ収録の承認審査日です。",
  badge_upstream="上流ソース準拠", badge_patches="互換パッチあり", badge_external="公式・コミュニティビルド", badge_limit="一部機能制限あり",
  cmd_central="CLI コマンド例（install は既定でドライラン・書き込みは --apply を追加）", cmd_external="CLI コマンド例（取得・検証まで／配置は手動）",
  all_origins="すべての提供元", origin_central="pgextwin提供", origin_external="外部・スタンドアロン", all_pg="すべての PostgreSQL メジャー",
  noninc="非収録項目", inprog="対応中の拡張機能", inprog_intro="審査済みの非収録項目データをもとに、Windows 向けパッケージ化や調査を進めている拡張機能をまとめた一覧です。", noninc_intro="カタログに収録していない検討済み 21 項目について、理由・最終確認日・公式リンクを公開しています。",
  watch="公式ビルド監視中",
  watch_intro="上記 21 件の非収録項目とは別枠で追跡している、上流公式 Windows ビルドの監視対象一覧です（非収録 21 件の内数ではありません）。",
  count_breakdown="{count} 件表示（収録 {central} 件・外部/スタンドアロン {external} 件）",
  link_install="インストール手順", link_build="ビルドレシピ（build）", link_arch="アーキテクチャ", link_feed="カタログフィード", link_recipes="運用レシピ", link_api="API / JSON", link_cliref="CLI リファレンス",
  docs="ドキュメントハブ", cli="CLI", home="カタログ", other="English",
  version="バージョン", license="ライセンス", pg="PostgreSQL", downloads="ダウンロード", last="最終確認日", official="公式サイト",
  users="PostgreSQL 利用者向け", users_d="CLI の入手、拡張機能のインストール、カタログ閲覧、困ったときの窓口はこちら。",
  devs="拡張機能開発者向け", devs_d="ビルドレシピ、署名・来歴、カタログフィード仕様、互換性メモ、連絡方法はこちら。",
  footer="ドキュメントハブ · GitHub（catalog / build リポジトリ） · サポート（GitHub Discussions） · セキュリティ報告（Private Vulnerability Reporting）",
 ),
}

CSS = """*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,'Segoe UI',sans-serif;color:#17202a;background:#f7f9fb;line-height:1.6}
a{color:#0b5cad}header{background:#102a43;color:#fff}header .shell,main .shell,footer .shell{max-width:1080px;margin:0 auto;padding:0 20px}
.topbar{display:flex;gap:20px;align-items:center;padding:14px 0;flex-wrap:wrap}.brand{color:#fff;font-weight:800;font-size:22px;text-decoration:none}
nav a{color:#cfe3f5;margin-right:16px;text-decoration:none}nav a:hover{text-decoration:underline}.spacer{flex:1}
.hero{padding:44px 0 30px}.hero h1{font-size:34px;line-height:1.25;margin:0 0 14px}.lead{font-size:18px;color:#dbe7f3;max-width:820px}
.btn{display:inline-block;background:#2f80ed;color:#fff;padding:10px 18px;border-radius:8px;text-decoration:none;font-weight:700;margin:8px 10px 0 0}
.btn.alt{background:transparent;border:1px solid #9fb3c8;color:#fff}main{padding:28px 0 48px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:16px;margin:8px 0 30px}
.card{background:#fff;border:1px solid #d9e2ec;border-radius:12px;padding:18px}.card h3{margin:0 0 8px}
section{margin:34px 0}h2{font-size:25px;border-bottom:2px solid #d9e2ec;padding-bottom:6px}
code,pre{font-family:ui-monospace,Consolas,monospace}pre{background:#102a43;color:#e6f0fa;padding:14px;border-radius:10px;overflow-x:auto}
.pkg{background:#fff;border:1px solid #d9e2ec;border-radius:10px;margin:8px 0;padding:10px 16px}
.pkg summary{cursor:pointer;font-weight:700}.pkg .meta{color:#52606d;font-weight:400}
.pkg table{border-collapse:collapse;margin:10px 0}.pkg td,.pkg th{border:1px solid #d9e2ec;padding:4px 10px;text-align:left;font-size:14px}
.sha{word-break:break-all;font-size:12px;color:#52606d}.filters{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0}
.filters input,.filters select{padding:8px 10px;border:1px solid #bcccdc;border-radius:8px;font-size:15px}
.pkg-meta{display:flex;flex-wrap:wrap;gap:6px 10px;align-items:center;margin:8px 0 6px;font-size:13px;color:#52606d}
.badge{padding:1px 8px;border-radius:999px;border:1px solid #d9e2ec;background:#f0f4f8;color:#334e68;font-weight:600;text-decoration:none}
.badge.warn{border-color:#f6d58e;background:#fffbeb;color:#92400e}
.cmd-label{margin:10px 0 4px;font-size:13px;color:#52606d;font-weight:600}
footer{background:#102a43;color:#cfe3f5;padding:22px 0}footer a{color:#fff}
.doc{background:#fff;border:1px solid #d9e2ec;border-radius:12px;padding:24px 30px;overflow-wrap:break-word}
.doc table{border-collapse:collapse;display:block;overflow-x:auto;max-width:100%}.doc td,.doc th{border:1px solid #d9e2ec;padding:4px 10px;text-align:left;vertical-align:top}
.doc h1{font-size:29px;line-height:1.3}.doc h3{margin-top:26px}.doc h4{margin-top:20px}
.doc code{background:#eef2f7;border-radius:4px;padding:1px 5px;font-size:.92em}.doc pre code{background:none;padding:0;color:inherit}
.doc blockquote{margin:16px 0;padding:10px 16px;border-left:4px solid #2f80ed;background:#f0f6fc;border-radius:0 8px 8px 0}
.doc li{margin:4px 0}.doc li>pre{margin:8px 0}.doc img{max-width:100%;height:auto}
main h1{font-size:29px;border-bottom:2px solid #d9e2ec;padding-bottom:6px}
.code-wrap{position:relative}.copy-btn{position:absolute;top:8px;right:8px;background:#243b53;color:#fff;border:1px solid #486581;border-radius:6px;padding:3px 10px;font-size:12px;cursor:pointer}
.copy-btn:hover{background:#334e68}
"""

JS = """document.addEventListener('DOMContentLoaded',function(){
 var q=document.getElementById('pkg-search'),o=document.getElementById('pkg-origin'),p=document.getElementById('pkg-pg'),cat=document.getElementById('pkg-category'),cnt=document.getElementById('pkg-count'),emp=document.getElementById('pkg-empty');
 if(!q)return;
 function apply(){var s=q.value.toLowerCase(),ov=o.value,pv=p.value,cv=cat?cat.value:'',shown=0,shownC=0,shownE=0;
  document.querySelectorAll('.pkg').forEach(function(el){
   var origins=el.dataset.origins||el.dataset.origin||'';
   var originOk=!ov||(' '+origins+' ').indexOf(' '+ov+' ')>=0;
   var pgPool=ov==='central'?(el.dataset.pgCentral||''):ov==='external'?(el.dataset.pgExternal||''):(el.dataset.pg||'');
   var pgOk=!pv||(' '+pgPool+' ').indexOf(' '+pv+' ')>=0;
   var ok=(!s||el.dataset.search.indexOf(s)>=0)&&originOk&&pgOk&&(!cv||(' '+el.dataset.categories+' ').indexOf(' '+cv+' ')>=0);
   el.style.display=ok?'':'none';if(ok){shown++;if(el.dataset.origin==='central')shownC++;else shownE++;}});
  if(cnt&&cnt.dataset.template){cnt.textContent=cnt.dataset.template.replace('{count}',String(shown)).replace('{central}',String(shownC)).replace('{external}',String(shownE));}
  if(emp){emp.style.display=shown===0?'':'none';}}
 [q,o,p,cat].filter(Boolean).forEach(function(el){el.addEventListener('input',apply);el.addEventListener('change',apply);});
 apply();
});
document.addEventListener('DOMContentLoaded',function(){
 var ja=document.documentElement.lang==='ja';
 document.querySelectorAll('pre').forEach(function(pre){
  var wrap=document.createElement('div');wrap.className='code-wrap';
  pre.parentNode.insertBefore(wrap,pre);wrap.appendChild(pre);
  var btn=document.createElement('button');btn.type='button';btn.className='copy-btn';
  btn.textContent=ja?'コピー':'Copy';
  btn.addEventListener('click',function(){
   var done=function(){btn.textContent=ja?'コピー済み':'Copied';setTimeout(function(){btn.textContent=ja?'コピー':'Copy';},1600);};
   if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(pre.innerText).then(done);}
   else{var ta=document.createElement('textarea');ta.value=pre.innerText;document.body.appendChild(ta);ta.select();document.execCommand('copy');ta.remove();done();}
  });
  wrap.appendChild(btn);
 });
});
"""

def esc(x): return html.escape(str(x), quote=True)

def cli_info():
    text=(ROOT/"site/en/docs/quickstart.md").read_text(encoding="utf-8")
    url=re.search(r"https://github\.com/pgextwin/catalog/releases/download/[^)\s`]+/pgextwin\.exe",text).group(0)
    sha=re.search(r"\b[0-9a-f]{64}\b",text).group(0)
    ver=re.search(r"releases/download/cli-v([0-9.]+)/",url).group(1)
    return ver,url,sha

def head(lang,title,desc,path,depth):
    other="ja" if lang=="en" else "en"
    alt=path.replace(f"{lang}/",f"{other}/",1)
    return f"""<!doctype html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<meta name="description" content="{esc(desc)}">
<link rel="canonical" href="{BASE}{path}">
<link rel="alternate" hreflang="en" href="{BASE}{path if lang=='en' else alt}">
<link rel="alternate" hreflang="ja" href="{BASE}{path if lang=='ja' else alt}">
<link rel="alternate" hreflang="x-default" href="{BASE}{path if lang=='en' else alt}">
<meta property="og:type" content="website"><meta property="og:site_name" content="pgextwin">
<meta property="og:title" content="{esc(title)}"><meta property="og:description" content="{esc(desc)}">
<meta property="og:url" content="{BASE}{path}">
<link rel="stylesheet" href="{'../'*depth}assets/styles.css">
<script async src="https://www.googletagmanager.com/gtag/js?id={GA}"></script>
<script>window.dataLayer=window.dataLayer||[];function gtag(){{dataLayer.push(arguments);}}gtag('js',new Date());gtag('config','{GA}');</script>
</head>
<body>
"""

def chrome(lang,depth,body,hero="",path=""):
    c=COPY[lang]; up="../"*depth; other="ja" if lang=="en" else "en"
    other_href=f"{up}{path.replace(f'{lang}/',f'{other}/',1)}" if path else f"{up}{other}/"
    return f"""<header><div class="shell"><div class="topbar">
<a class="brand" href="{up}{lang}/">pgextwin</a>
<nav><a href="{up}{lang}/">{c['home']}</a><a href="{up}{lang}/cli.html">{c['cli']}</a><a href="{up}{lang}/docs/index.html">{c['docs']}</a><a href="{up}{lang}/not-included.html">{c['noninc']}</a><a href="{up}{lang}/in-progress.html">{c['inprog']}</a></nav>
<span class="spacer"></span><nav><a href="{other_href}">{c['other']}</a></nav>
</div>{hero}</div></header>
<main><div class="shell">
{body}
</div></main>
<footer><div class="shell"><p>{esc(c['footer'])}</p>
<p><a href="{up}{lang}/docs/index.html">{c['docs']}</a> · <a href="https://github.com/pgextwin/catalog">pgextwin/catalog</a> · <a href="https://github.com/pgextwin/build">pgextwin/build</a> · <a href="https://github.com/pgextwin/catalog/discussions">Discussions</a></p>
</div></footer>
<script src="{up}assets/filter.js"></script>
</body>
</html>
"""

def pkg_block(lang,p,origin,ja_summaries=None,meta=None,categories=None,cat_labels=None,limitations=None,summaries_v2=None,providers=None):
    c=COPY[lang]
    majors=sorted({m for r in p["routes"] for m in (r["pgMajors"] or [])})
    versions=sorted({(r.get("release") or {}).get("version","") for r in p["routes"]})
    licenses=sorted({(r.get("release") or {}).get("license","") for r in p["routes"]})
    rows=[]
    shown=set()
    for r in sorted(p["routes"], key=lambda route: route["priority"]):
        rel=r.get("release") or {}
        for a in rel.get("assets",[]):
            slot=(a["pgMajor"],a["architecture"])
            if slot in shown: continue
            shown.add(slot)
            rows.append(f'<tr><td>{esc(a.get("pgMajor","-"))}</td><td><a href="{esc(a["downloadUrl"])}">{esc(a["assetName"])}</a></td><td class="sha">{esc(a.get("sha256",""))}</td></tr>')
    table=f"<table><tr><th>PG</th><th>{c['downloads']}</th><th>SHA-256</th></tr>{''.join(rows)}</table>" if rows else ""
    v2_entry=(summaries_v2 or {}).get(p["name"])
    if v2_entry and v2_entry.get(f"summary_{lang}"):
        summary=v2_entry[f"summary_{lang}"]
    else:
        summary=p.get("summary","")
        if isinstance(summary,dict): summary=summary.get(lang,"")
        if lang=="ja":
            summary=(ja_summaries or {})[p["name"]]
    cats=(categories or {})[p["name"]]
    cat_text=" ".join((cat_labels or {}).get(x,{}).get(lang,x) for x in cats)
    search=esc((p["name"]+" "+p.get("displayName","")+" "+str(summary)+" "+cat_text).lower())
    m=(meta or {})[p["name"]]
    reviewed=max((r["release"]["approval"]["reviewedAt"] for r in p["routes"]
                  if r["release"]["approval"]["reviewedAt"]), default="—")
    if origin=="central" and m.get("hasPatches"):
        badge=f'<a class="badge" href="https://github.com/pgextwin/build/tree/main/extensions/{esc(p["name"])}/patches">{c["badge_patches"]}</a>'
    elif origin=="central":
        badge=f'<span class="badge">{c["badge_upstream"]}</span>'
    else:
        badge=f'<span class="badge">{c["badge_external"]}</span>'
    limit=(limitations or {}).get(p["name"])
    if limit:
        badge+=f' <span class="badge warn" title="{esc(limit[lang])}">{c["badge_limit"]}</span>'
    cat_badges=" ".join(f'<span class="badge">{esc((cat_labels or {})[x][lang])}</span>' for x in cats)
    meta_line=f"""<div class="pkg-meta">{cat_badges} {badge}
<span>{c['upstream_updated']}: {esc(m.get('upstreamUpdatedOn') or '—')}</span>
<span>{c['package_published']}: {esc(m.get('packagePublishedOn') or '—')}</span>
<span title="{esc(c['reviewed_title'])}">{c['last_reviewed']}: {esc(reviewed)}</span>
<a href="{esc(m['officialUrl'])}">{c['official']}</a></div>"""
    limit_note=f'<p>{esc(limit[lang])}</p>' if limit else ""
    route_origins=set(); central_majors=set(); external_majors=set()
    for r in p["routes"]:
        ro=(providers or {}).get(r["providerId"],{}).get("origin",origin)
        bucket="central" if ro=="central" else "external"
        route_origins.add(bucket)
        for m_pg in (r["pgMajors"] or []):
            if bucket=="central": central_majors.add(m_pg)
            else: external_majors.add(m_pg)
    if not route_origins:
        route_origins.add(origin)
    origins_attr=" ".join(sorted(route_origins))
    central_majors_sorted=sorted(central_majors)
    external_majors_sorted=sorted(external_majors)
    matching_routes=[r for r in p["routes"] if ("central" if (providers or {}).get(r["providerId"],{}).get("origin",origin)=="central" else "external")==origin] or p["routes"]
    matching_majors=sorted({m_pg for r in matching_routes for m_pg in (r["pgMajors"] or [])})
    pg=matching_majors[-1] if matching_majors else (majors[-1] if majors else 17)
    pg_routes=[r for r in sorted(matching_routes, key=lambda r: r["priority"]) if pg in (r["pgMajors"] or [])]
    route=pg_routes[0] if pg_routes else sorted(matching_routes, key=lambda r: r["priority"])[0]
    ver=route["release"]["version"]; rev=route["release"].get("packagingRevision",1)
    if origin=="central":
        cmds=(f"pgextwin download {p['name']} --origin central --pg {pg} --arch x64 --output {p['name']}_pg{pg}\n"
              f"pgextwin verify {p['name']}_pg{pg}\n"
              f'pgextwin install {p["name"]} --version {ver} --revision {rev} --pg-config "C:\\Program Files\\PostgreSQL\\{pg}\\bin\\pg_config.exe"')
        cmd_label=c["cmd_central"]
    else:
        standalone=any(r["providerId"] in ("pgbouncer-pgbouncer","postgresql-interfaces-psqlodbc") for r in p["routes"])
        if standalone:
            cmds=(f"pgextwin download {p['name']} --origin standalone --arch x64 --output {p['name']}\n"
                  f"pgextwin verify {p['name']}")
        else:
            cmds=(f"pgextwin download {p['name']} --origin external --pg {pg} --arch x64 --output {p['name']}_pg{pg}\n"
                  f"pgextwin verify {p['name']}_pg{pg}")
        cmd_label=c["cmd_external"]
    return f"""<details class="pkg" id="pkg-{esc(p['name'])}" data-name="{esc(p['name'])}" data-origin="{origin}" data-origins="{origins_attr}" data-pg="{' '.join(map(str,majors))}" data-pg-central="{' '.join(map(str,central_majors_sorted))}" data-pg-external="{' '.join(map(str,external_majors_sorted))}" data-categories="{' '.join(cats)}" data-search="{search}">
<summary>{esc(p.get('displayName',p['name']))} <span class="meta">{esc(p['name'])} · {c['version']} {esc(', '.join(versions))} · {c['pg']} {', '.join(map(str,majors))} · {esc(', '.join(licenses))}</span></summary>
{meta_line}
<p>{esc(summary)}</p>{limit_note}
<p class="cmd-label">{esc(cmd_label)}</p>
<pre>{esc(cmds)}</pre>
{table}
</details>"""

def build():
    reg=json.loads((ROOT/"registry/current.json").read_text(encoding="utf-8"))
    non_data=json.loads((ROOT/"site/data/not-included.json").read_text(encoding="utf-8"))
    non=non_data["items"]; non_cats=non_data.get("categories") or []
    watch=json.loads((ROOT/"site/data/official-watch.json").read_text(encoding="utf-8"))["items"]
    ja_summaries=json.loads((ROOT/"site/data/package-summaries-ja.json").read_text(encoding="utf-8"))["summaries"]
    cat_data=json.loads((ROOT/"site/data/package-categories.json").read_text(encoding="utf-8"))
    legacy_categories=cat_data["packages"]; legacy_cat_labels={x["id"]:x["label"] for x in cat_data["categories"]}
    summaries_v2_path=ROOT/"site/data/catalog-summaries.json"
    cat_v2_path=ROOT/"site/data/catalog-categories-v2.json"
    ui_copy_path=ROOT/"site/data/catalog-ui-copy.json"
    summaries_v2={x["id"]:x for x in json.loads(summaries_v2_path.read_text(encoding="utf-8"))["items"]} if summaries_v2_path.is_file() else {}
    ui_copy=json.loads(ui_copy_path.read_text(encoding="utf-8")) if ui_copy_path.is_file() else None
    if cat_v2_path.is_file() and summaries_v2:
        cat_v2=json.loads(cat_v2_path.read_text(encoding="utf-8"))
        cat_options=[{"id":x["id"],"label":{"en":x["label_en"],"ja":x["label_ja"]},"description":{"en":x["description_en"],"ja":x["description_ja"]}} for x in cat_v2["canonical"]]
        cat_labels={**legacy_cat_labels,**{x["id"]:x["label"] for x in cat_options}}
        categories={p["name"]:([summaries_v2[p["name"]]["category"]] if p["name"] in summaries_v2 else legacy_categories[p["name"]]) for p in reg["packages"]}
    else:
        cat_options=cat_data["categories"]; cat_labels=legacy_cat_labels; categories=legacy_categories
    pkg_meta=json.loads((ROOT/"site/data/package-meta.json").read_text(encoding="utf-8"))["packages"]
    limitations=json.loads((ROOT/"site/data/package-limitations.json").read_text(encoding="utf-8"))["packages"]
    names={p["name"] for p in reg["packages"]}
    assert set(categories)==names, f'category coverage mismatch: missing={sorted(names-set(categories))} extra={sorted(set(categories)-names)}'
    assert all(categories[n] and all(x in cat_labels for x in categories[n]) for n in names), 'unknown/empty category'
    assert set(pkg_meta)==names, f'package meta coverage mismatch: missing={sorted(names-set(pkg_meta))} extra={sorted(set(pkg_meta)-names)}'
    assert all(pkg_meta[n].get("officialUrl") for n in names), 'missing official URL'
    assert set(limitations)<=names, f'limitations for unknown packages: {sorted(set(limitations)-names)}' 
    missing=[p["name"] for p in reg["packages"] if not ja_summaries.get(p["name"])]
    assert not missing, f'missing Japanese package summaries: {missing}'
    untranslated=[n for n,s in ja_summaries.items() if not re.search(r"[\u3040-\u30ff\u4e00-\u9fff]",s)]
    assert not untranslated, f'Japanese summaries without Japanese text: {untranslated}'
    providers={p["id"]:p for p in reg["providers"]}
    central=[]; external=[]
    for p in reg["packages"]:
        origins={providers[r["providerId"]]["origin"] for r in p["routes"]}
        (central if "central" in origins else external).append(p)
    central.sort(key=lambda p:p["name"]); external.sort(key=lambda p:p["name"])
    slots=sum(len(r["pgMajors"] or []) for p in central for r in p["routes"] if providers[r["providerId"]]["origin"]=="central")
    assert len(central)==80 and slots==352 and len(non)==21, (len(central),slots,len(non))
    assert non_cats and all(i.get('category') in {x['id'] for x in non_cats} for i in non), 'unknown/missing non-included category'
    assert sum(1 for i in non if i.get('category')=='in-progress')==1, 'in-progress count'
    ver,url,sha=cli_info()
    out={}
    out["site/assets/styles.css"]=CSS; out["site/assets/filter.js"]=JS
    out["site/index.html"]=f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(COPY["en"]["title"])}</title>
<meta name="description" content="{esc(COPY["en"]["desc"])}">
<link rel="canonical" href="{BASE}en/">
<link rel="alternate" hreflang="en" href="{BASE}en/">
<link rel="alternate" hreflang="ja" href="{BASE}ja/">
<link rel="alternate" hreflang="x-default" href="{BASE}en/">
<link rel="stylesheet" href="assets/styles.css">
<script async src="https://www.googletagmanager.com/gtag/js?id={GA}"></script>
<script>window.dataLayer=window.dataLayer||[];function gtag(){{dataLayer.push(arguments);}}gtag('js',new Date());gtag('config','{GA}');</script>
<meta http-equiv="refresh" content="0; url=en/">
</head>
<body>
<header><div class="shell"><div class="topbar"><a class="brand" href="en/">pgextwin</a></div>
<div class="hero"><h1>pgextwin</h1><p class="lead">PostgreSQL 15–19 Extensions for Windows x64 / Windows x64 向け PostgreSQL 15–19 拡張機能</p>
<a class="btn" href="en/">English</a><a class="btn alt" href="ja/">日本語</a></div></div></header>
<main><div class="shell"><section><p>Redirecting to <a href="en/">pgextwin (English)</a>. 日本語版は <a href="ja/">pgextwin (日本語)</a> をご覧ください。</p></section></div></main>
</body>
</html>
"""
    urls=["en/","ja/"]
    for lang in ("en","ja"):
        c=COPY[lang]
        flt=(ui_copy or {}).get("filter",{})
        f_search=flt.get(f"search_placeholder_{lang}",c["search"])
        f_cat_label=flt.get(f"label_{lang}",c["filter_category"])
        f_all_cat=flt.get(f"all_{lang}",c["all_categories"])
        f_count_tpl=c["count_breakdown"]
        f_empty=flt.get(f"empty_{lang}","No matching extensions found." if lang=="en" else "条件に一致する拡張機能が見つかりませんでした。")
        hero=f"""<div class="hero"><h1>{esc(c['headline'])}</h1><p class="lead">{esc(c['lead'])}</p>
<a class="btn" href="{url}">{c['dl']} (CLI {ver})</a><a class="btn alt" href="docs/quickstart.html">{c['quick']}</a><a class="btn alt" href="docs/index.html">{c['docs']}</a></div>"""
        cards="".join(f'<div class="card"><h3>{esc(t)}</h3><p>{esc(d)}</p></div>' for t,d in c["features"])
        steps="".join(f"<li>{esc(s)}</li>" for s in c["steps"])
        audience=f"""<div class="cards">
<div class="card"><h3>{c['users']}</h3><p>{esc(c['users_d'])}</p><p><a href="cli.html">CLI</a> · <a href="docs/quickstart.html">{c['quick']}</a> · <a href="docs/install.html">{c['link_install']}</a> · <a href="not-included.html">{c['noninc']}</a> · <a href="https://github.com/pgextwin/catalog/discussions">Discussions</a></p></div>
<div class="card"><h3>{c['devs']}</h3><p>{esc(c['devs_d'])}</p><p><a href="https://github.com/pgextwin/build">{c['link_build']}</a> · <a href="docs/architecture-overview.html">{c['link_arch']}</a> · <a href="docs/reference-catalog-feed.html">{c['link_feed']}</a> · <a href="docs/recipes.html">{c['link_recipes']}</a> · <a href="docs/api-json-automation.html">{c['link_api']}</a></p></div>
</div>"""
        body=f"""{audience}<div class="cards">{cards}</div>
<section><h2>{c['quick']} (CLI {ver})</h2><ol>{steps}</ol>
<pre>pgextwin --version
pgextwin list --origin central --pg 17 --arch x64
pgextwin download vector --origin central --pg 17 --arch x64 --output vector_pg17
pgextwin verify vector_pg17
pgextwin install vector --version 1.0.0 --revision 1 --pg-config "C:\\Program Files\\PostgreSQL\\17\\bin\\pg_config.exe"</pre>
<p>{c['sha']}: <code class="sha">{sha}</code></p></section>
<section><h2>{c['central']}</h2><p>{esc(c['central_intro'])}</p>
<p>{esc(c['dates_note'])}</p>
<div class="filters"><input id="pkg-search" type="search" placeholder="{esc(f_search)}" aria-label="{esc(f_search)}">
<select id="pkg-category" aria-label="{esc(f_cat_label)}"><option value="">{esc(f_all_cat)}</option>{''.join(f'<option value="{x["id"]}" title="{esc(x.get("description",{}).get(lang,""))}">{esc(x["label"][lang])}</option>' for x in cat_options)}</select>
<select id="pkg-origin" aria-label="{c['all_origins']}"><option value="">{c['all_origins']}</option><option value="central">{c['origin_central']}</option><option value="external">{c['origin_external']}</option></select>
<select id="pkg-pg" aria-label="{c['all_pg']}"><option value="">{c['all_pg']}</option>{''.join(f'<option value="{m}">PostgreSQL {m}</option>' for m in reg['supportedPgMajors'])}</select></div>
<p id="pkg-count" class="meta" data-template="{esc(f_count_tpl)}">{esc(f_count_tpl.replace('{count}',str(len(central)+len(external))).replace('{central}',str(len(central))).replace('{external}',str(len(external))))}</p>
<p id="pkg-empty" style="display:none">{esc(f_empty)}</p>
{''.join(pkg_block(lang,p,'central',ja_summaries,pkg_meta,categories,cat_labels,limitations,summaries_v2,providers) for p in central)}
</section>
<section><h2>{c['external']}</h2><p>{esc(c['external_intro'])}</p>
{''.join(pkg_block(lang,p,'external',ja_summaries,pkg_meta,categories,cat_labels,limitations,summaries_v2,providers) for p in external)}
</section>
<section><h2>{c['noninc']}</h2><p>{esc(c['noninc_intro'])} <a href="not-included.html">{c['noninc']} (21)</a></p></section>
"""
        out[f"site/{lang}/index.html"]=head(lang,c["title"],c["desc"],f"{lang}/",1)+chrome(lang,1,body,hero,f"{lang}/")
        # CLI page
        body=f"""<section><h1>pgextwin CLI {ver}</h1><p>{esc(c['lead'])}</p>
<p><a class="btn" href="{url}">{c['dl']} (CLI {ver})</a></p>
<p>{c['sha']}: <code class="sha">{sha}</code></p>
<h3>{c['quick']}</h3><ol>{steps}</ol>
<pre>pgextwin --version
pgextwin list --origin central --pg 17 --arch x64
pgextwin download vector --origin central --pg 17 --arch x64 --output vector_pg17
pgextwin verify vector_pg17
pgextwin install vector --version 1.0.0 --revision 1 --pg-config "C:\\Program Files\\PostgreSQL\\17\\bin\\pg_config.exe"
pgextwin install vector --version 1.0.0 --revision 1 --pg-config "C:\\Program Files\\PostgreSQL\\17\\bin\\pg_config.exe" --apply</pre>
<p><a href="docs/quickstart.html">{c['quick']}</a> · <a href="docs/install.html">{c['link_install']}</a> · <a href="docs/cli-reference.html">{c['link_cliref']}</a> · <a href="docs/index.html">{c['docs']}</a></p></section>"""
        out[f"site/{lang}/cli.html"]=head(lang,f"pgextwin CLI {ver}",c["desc"],f"{lang}/cli.html",1)+chrome(lang,1,body,path=f"{lang}/cli.html")
        urls.append(f"{lang}/cli.html")
        # non-included + watch
        def non_card(i):
            return f"""<details class="pkg" id="non-{esc(i['id'])}" data-id="{esc(i['id'])}" data-category="{esc(i.get('category',''))}">
<summary>{esc(i['displayName'][lang])} <span class="meta">{esc(i['id'])} · {c['last']}: {esc(i['lastReviewedOn'])}</span></summary>
<p>{esc(i['reason'][lang])}</p><p><a href="{esc(i['officialUrl'])}">{c['official']}</a></p></details>"""
        witems="".join(f"""<details class="pkg" id="watch-{esc(i['id'])}">
<summary>{esc(i['displayName'][lang])} <span class="meta">{esc(i['id'])}</span></summary>
<p>{esc(i['reason'][lang])}</p><p><a href="{esc(i['officialUrl'])}">{esc(i['officialLabel'][lang])}</a></p></details>""" for i in watch)
        groups=[]
        for nc in non_cats:
            grp=[i for i in non if i.get("category")==nc["id"]]
            groups.append(f"""<section id="cat-{esc(nc['id'])}" data-noninc-category="{esc(nc['id'])}"><h2>{esc(nc['label'][lang])} ({len(grp)})</h2><p>{esc(nc['description'][lang])}</p>{''.join(non_card(i) for i in grp)}</section>""")
        body=f"""<section><h1>{c['noninc']} ({len(non)})</h1><p>{esc(c['noninc_intro'])}</p></section>
{''.join(groups)}
<section><h2>{c['watch']} ({len(watch)})</h2><p>{esc(c['watch_intro'])}</p>{witems}</section>"""
        out[f"site/{lang}/not-included.html"]=head(lang,f"{c['noninc']} — pgextwin",c["noninc_intro"],f"{lang}/not-included.html",1)+chrome(lang,1,body,path=f"{lang}/not-included.html")
        urls.append(f"{lang}/not-included.html")
        inprog=[i for i in non if i.get("category")=="in-progress"]
        body=f"""<section><h1>{c['inprog']} ({len(inprog)})</h1><p>{esc(c['inprog_intro'])}</p>{''.join(non_card(i) for i in inprog)}</section>"""
        out[f"site/{lang}/in-progress.html"]=head(lang,f"{c['inprog']} — pgextwin",c["inprog_intro"],f"{lang}/in-progress.html",1)+chrome(lang,1,body,path=f"{lang}/in-progress.html")
        urls.append(f"{lang}/in-progress.html")
        # docs html
        for md in sorted((ROOT/f"site/{lang}/docs").glob("*.md")):
            title,content=md_to_html(md.read_text(encoding="utf-8"))
            body=f'<article class="doc">{content}</article>'
            out[f"site/{lang}/docs/{md.stem}.html"]=head(lang,f"{title} — pgextwin",c["desc"],f"{lang}/docs/{md.stem}.html",2)+chrome(lang,2,body,path=f"{lang}/docs/{md.stem}.html")
            urls.append(f"{lang}/docs/{md.stem}.html")
    sm=['<?xml version="1.0" encoding="UTF-8"?>','<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">']
    for u in sorted(set(urls)):
        other=u.replace("en/","ja/",1) if u.startswith("en/") else u.replace("ja/","en/",1)
        en=u if u.startswith("en/") else other; ja=u if u.startswith("ja/") else other
        sm.append(f'  <url><loc>{BASE}{u}</loc><xhtml:link rel="alternate" hreflang="en" href="{BASE}{en}"/><xhtml:link rel="alternate" hreflang="ja" href="{BASE}{ja}"/><xhtml:link rel="alternate" hreflang="x-default" href="{BASE}{en}"/></url>')
    sm.append("</urlset>")
    out["site/sitemap.xml"]="\n".join(sm)+"\n"
    return out

def inline(s):
    codes=[]
    def stash(m):
        codes.append(m.group(1)); return f"\x00{len(codes)-1}\x00"
    s=re.sub(r"`([^`]+)`",stash,s)
    s=esc(s)
    s=re.sub(r"!\[([^\]]*)\]\(([^)\s]+)\)",r'<img src="\2" alt="\1">',s)
    s=re.sub(r"\*\*([^*]+)\*\*",r"<strong>\1</strong>",s)
    s=re.sub(r"~~([^~]+)~~",r"<del>\1</del>",s)
    def link(m):
        text,href=m.group(1),m.group(2)
        if href.startswith("../../../"):
            # Repository-root documents live on GitHub, not on the site.
            href="https://github.com/pgextwin/catalog/blob/main/"+href[9:]
        elif href.endswith(".md"): href=href[:-3]+".html"
        elif ".md#" in href: href=href.replace(".md#",".html#")
        return f'<a href="{href}">{text}</a>'
    s=re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)",link,s)
    s=re.sub(r"(?<![\"=])(https?://[^\s<\)]+)",r'<a href="\1">\1</a>',s)
    s=re.sub(r"\x00(\d+)\x00",lambda m:f"<code>{esc(codes[int(m.group(1))])}</code>",s)
    return s

def slug(t):
    t=re.sub(r"[*`\[\]()]", "", t).strip().lower()
    t=re.sub(r"[^\w\- ]", "", t, flags=re.UNICODE)
    return re.sub(r"\s+", "-", t)

def md_to_html(text):
    lines=text.splitlines(); out=[]; title="pgextwin"; i=0
    stack=[]  # [indent, tag] open lists; each open list has an open <li>
    def close_lists(to_indent=-1):
        while stack and stack[-1][0]>to_indent:
            out.append("</li></"+stack.pop()[1]+">")
    def close_all_lists():
        close_lists(-1)
    while i<len(lines):
        line=lines[i]
        fence=re.match(r"^(\s*)```(\S*)\s*$",line)
        if fence:
            indent=len(fence.group(1)); lang=fence.group(2); code=[]; i+=1
            while i<len(lines) and not re.match(r"^\s*```\s*$",lines[i]):
                cl=lines[i]
                # Strip the fence indentation from code lines.
                code.append(cl[indent:] if cl.startswith(" "*indent) else cl.lstrip())
                i+=1
            i+=1  # closing fence
            cls=f' class="language-{esc(lang)}"' if lang else ""
            out.append(f"<pre><code{cls}>"+esc("\n".join(code))+"</code></pre>")
            continue
        if re.match(r"^\s*\|",line) and i+1<len(lines) and re.match(r"^\s*\|[\s:|-]+\|\s*$",lines[i+1]):
            close_all_lists()
            head=[c.strip() for c in line.strip().strip("|").split("|")]
            aligns=[]
            for c in lines[i+1].strip().strip("|").split("|"):
                c=c.strip()
                aligns.append("center" if c.startswith(":") and c.endswith(":") else "right" if c.endswith(":") else "left")
            def cell(tag,c,k):
                a=f' style="text-align:{aligns[k]}"' if k<len(aligns) and aligns[k]!="left" else ""
                return f"<{tag}{a}>{inline(c)}</{tag}>"
            out.append("<table><thead><tr>"+"".join(cell("th",c,k) for k,c in enumerate(head))+"</tr></thead><tbody>"); i+=2
            while i<len(lines) and re.match(r"^\s*\|",lines[i]):
                cells=[c.strip() for c in lines[i].strip().strip("|").split("|")]
                out.append("<tr>"+"".join(cell("td",c,k) for k,c in enumerate(cells))+"</tr>"); i+=1
            out.append("</tbody></table>"); continue
        m=re.match(r"^(#{1,6})\s+(.*)$",line)
        if m:
            close_all_lists(); lvl=len(m.group(1)); t=m.group(2).strip()
            if lvl==1 and title=="pgextwin": title=re.sub(r"[*`\[\]]","",t)
            out.append(f'<h{lvl} id="{esc(slug(t))}">{inline(t)}</h{lvl}>'); i+=1; continue
        if re.match(r"^\s*(-{3,}|\*{3,}|_{3,})\s*$",line):
            close_all_lists(); out.append("<hr>"); i+=1; continue
        m=re.match(r"^(\s*)([-*]|\d+\.)\s+(.*)$",line)
        if m:
            indent=len(m.group(1)); tag="ol" if m.group(2)[0].isdigit() else "ul"; body=m.group(3)
            # Close deeper lists, and same-indent list of a different type.
            while stack and (stack[-1][0]>indent or (stack[-1][0]==indent and stack[-1][1]!=tag)):
                out.append("</li></"+stack.pop()[1]+">")
            if stack and stack[-1][0]==indent:
                out.append("</li>")
            else:
                out.append(f"<{tag}>"); stack.append([indent,tag])
            cb=re.match(r"^\[([ xX])\]\s+(.*)$",body)
            if cb:
                checked=" checked" if cb.group(1).lower()=="x" else ""
                out.append(f'<li><input type="checkbox" disabled{checked}> {inline(cb.group(2))}')
            else:
                out.append(f"<li>{inline(body)}")
            i+=1; continue
        if line.startswith(">"):
            close_all_lists()
            quote=[]
            while i<len(lines) and lines[i].startswith(">"):
                quote.append(re.sub(r"^>\s?","",lines[i])); i+=1
            inner=" ".join(q.strip() for q in quote if q.strip())
            out.append(f"<blockquote><p>{inline(inner)}</p></blockquote>"); continue
        if not line.strip():
            # Blank line: keep list open only if next content is list/code/continuation.
            j=i+1
            while j<len(lines) and not lines[j].strip(): j+=1
            nxt=lines[j] if j<len(lines) else ""
            if not (re.match(r"^\s*([-*]|\d+\.)\s+",nxt) or re.match(r"^\s*```",nxt)):
                close_all_lists()
            i+=1; continue
        if stack and re.match(r"^\s{2,}\S",line):
            # Indented continuation paragraph inside the current list item.
            out.append(f"<p>{inline(line.strip())}</p>"); i+=1; continue
        close_all_lists()
        para=[line.strip()]; i+=1
        while i<len(lines) and lines[i].strip() and not re.match(r"^\s*(#{1,6}\s|[-*]\s|\d+\.\s|>|```|\|)",lines[i]):
            para.append(lines[i].strip()); i+=1
        out.append(f"<p>{inline(' '.join(para))}</p>")
    close_all_lists()
    return title,"\n".join(out)

def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--check",action="store_true"); a=ap.parse_args()
    out=build(); bad=[]
    for rel,content in sorted(out.items()):
        p=ROOT/rel
        if a.check:
            if not p.is_file() or p.read_text(encoding="utf-8")!=content: bad.append(rel)
        else:
            p.parent.mkdir(parents=True,exist_ok=True); p.write_text(content,encoding="utf-8")
    if bad:
        print("site regeneration diff:",*bad,sep="\n  "); return 1
    print(f"site={'check PASS' if a.check else 'generated'} files={len(out)}")
    return 0

if __name__=="__main__": sys.exit(main())
