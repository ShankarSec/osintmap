'use strict';
/* OSINTMAP — Attack Surface Intelligence Platform
   Single-page workspace. Every value is inserted as a text node; no markup
   strings are ever built from investigation data. */
(function () {
  var NS = 'http://www.w3.org/2000/svg';

  // ---- tiny DOM toolkit ----------------------------------------------------
  // Keyboard parity for clickable rows: Enter/Space activate the same action.
  function rowKeys(e) {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); if (this.onclick) this.onclick(e); }
  }

  function h(tag, attrs, kids) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      var v = attrs[k]; if (v == null || v === false) return;
      if (k === 'class') e.className = v;
      else if (k === 'text') e.textContent = String(v);
      else if (k.indexOf('on') === 0 && typeof v === 'function') e.addEventListener(k.slice(2), v);
      else if (v === true) e.setAttribute(k, '');
      else e.setAttribute(k, v);
    });
    (kids || []).forEach(function (c) {
      if (c == null || c === false) return;
      e.appendChild(typeof c === 'object' ? c : document.createTextNode(String(c)));
    });
    return e;
  }
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }
  function txt(s) { return document.createTextNode(s == null ? '' : String(s)); }
  function svg(tag, attrs, text) {
    var e = document.createElementNS(NS, tag);
    Object.keys(attrs || {}).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    if (text != null) e.textContent = String(text);
    return e;
  }
  function badge(level) {
    var s = String(level == null ? '' : level).toLowerCase().replace(/ /g, '-');
    return h('span', { class: 'badge ' + s }, [level]);
  }
  function note(s) { return h('p', { class: 'muted small' }, [s]); }
  function empty(s) { return h('div', { class: 'empty' }, [s || 'Not available in this investigation.']); }
  function truncate(s, n) { s = String(s == null ? '' : s); return s.length > n ? s.slice(0, n - 1) + '…' : s; }
  function fmtDate(s) { if (!s) return '—'; var d = new Date(s); return isNaN(d) ? String(s) : d.toISOString().replace('T', ' ').slice(0, 16) + ' UTC'; }

  // ---- state & API ---------------------------------------------------------
  var state = {
    view: 'command', domain: null, id: null, role: 'Admin', perms: [], theme: 'midnight',
    product: null, targets: [], lastReport: null, searchTerm: '', page: 1, constellation: null,
    miniConstellation: null, toastTimer: 0
  };
  // UI capability names map to the server-enforced permission codes. The list
  // itself comes from /api/me; nothing in the browser can grant a permission.
  var UI_PERM = {
    finding: 'finding:update', scan: 'scan:create', note: 'note:create',
    export: 'export:create', audit: 'audit:read', archive: 'report:delete',
    plugin: 'plugin:manage', case: 'case:write'
  };
  function can(p) { return state.perms.indexOf(UI_PERM[p] || p) >= 0; }

  function api(path, method, body) {
    var m = method || 'GET';
    var opts = { method: m, credentials: 'omit', headers: {} };
    if (m !== 'GET') {
      opts.headers['X-OSINTMAP-CSRF'] = '1';
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body || {});
    }
    return fetch(path, opts).then(function (r) {
      return r.json().then(function (j) {
        if (!r.ok) throw new Error(j && (j.error || j.message) || ('HTTP ' + r.status));
        return j;
      });
    });
  }
  function toast(msg) {
    var t = document.getElementById('toast');
    t.textContent = msg; t.hidden = false;
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(function () { t.hidden = true; }, 3200);
  }
  function q(extra) {
    var s = '?domain=' + encodeURIComponent(state.domain || '') + (state.id ? '&id=' + encodeURIComponent(state.id) : '');
    return s + (extra || '');
  }
  function need(el) {
    if (!state.domain) {
      clear(el);
      el.appendChild(h('div', { class: 'panel' }, [
        h('div', { class: 'eyebrow' }, ['NO TARGET SELECTED']),
        h('h2', {}, ['Select an investigation to begin']),
        note('Choose a target from the selector in the top bar, or open the Report Library.'),
        h('button', { class: 'btn accent', type: 'button', onclick: openTargetModal }, ['Browse targets'])
      ]));
      return false;
    }
    return true;
  }

  // ---- shell ---------------------------------------------------------------
  // Keep these in sync with the sidebar labels in index.html so the active
  // navigation item and the breadcrumb never disagree about the destination.
  var VIEW_NAMES = {
    command: 'Command Center', reports: 'Report Library', report: 'Investigation',
    constellation: 'Constellation', assets: 'Asset Inventory', findings: 'Findings',
    providers: 'Providers', evidence: 'Evidence', timeline: 'Timeline',
    search: 'Global Search', exports: 'Exports', audit: 'Audit Trail', plugins: 'Plugins', settings: 'Settings',
    v2dashboard: 'Dashboard', v2ips: 'IP Analysis', v2email: 'Email Analysis',
    v2investigations: 'Investigations', v2cases: 'Cases',
    v2emails: 'Email Analysis (legacy)', v2auth: 'Authentication', v2iocs: 'IOC Explorer',
    v2campaigns: 'Campaign Center', v2graph: 'Correlation Graph', v2mitre: 'MITRE Center',
    v2evidence: 'Evidence Vault', v2reports: 'Reports'
  };
  // v2 views are provided by the self-contained v2.js module. The shell only
  // delegates to it; legacy loaders below are unchanged.
  function loadV2(name) {
    return function (target) {
      if (window.V2) { window.V2.render(name, target); return; }
      var p = document.createElement('p');
      p.textContent = 'v2 workspace module is not available';
      target.appendChild(p);
    };
  }
  // Duplicate screens share one renderer; backing APIs remain unchanged.
  var loaders = {
    command: loadV2('v2dashboard'), reports: loadV2('v2reports'), report: loadReport,
    constellation: loadV2('v2graph'),
    assets: loadAssets, findings: loadFindings, providers: loadProviders, evidence: loadV2('v2evidence'),
    timeline: loadTimeline, search: loadSearch, exports: loadExports, audit: loadAudit,
    plugins: loadPlugins, settings: loadSettings,
    v2dashboard: loadV2('v2dashboard'), v2ips: loadV2('v2ips'), v2email: loadV2('v2email'),
    v2investigations: loadV2('v2investigations'),
    v2cases: loadV2('v2cases'), v2emails: loadV2('v2emails'), v2auth: loadV2('v2auth'),
    v2iocs: loadV2('v2iocs'), v2campaigns: loadV2('v2campaigns'), v2graph: loadV2('v2graph'),
    v2mitre: loadV2('v2mitre'), v2evidence: loadV2('v2evidence'), v2reports: loadV2('v2reports')
  };
  // The full analyst workspace is the default: the CLI writes scans and the
  // dashboard is where you explore them. Mode only filters navigation; every
  // loader remains registered, so an explicit Simple preference still works.
  var uiMode = 'advanced';
  try {
    var storedMode = localStorage.getItem('osintmap-mode');
    var modeSchema = localStorage.getItem('osintmap-mode-schema');
    // Profiles saved under the old "Simple is default" build would stay in the
    // near-empty shell forever. Migrate them once to the full workspace; every
    // later explicit toggle is still respected.
    if (modeSchema !== '2') {
      localStorage.setItem('osintmap-mode', 'advanced');
      localStorage.setItem('osintmap-mode-schema', '2');
    } else if (storedMode) {
      uiMode = storedMode;
    }
  } catch (e) {}
  function applyMode() {
    var advanced = uiMode === 'advanced';
    document.body.classList.toggle('mode-advanced', advanced);
    document.querySelectorAll('#nav .nav-item').forEach(function (b) {
      b.hidden = !advanced && b.getAttribute('data-tier') !== 'simple';
    });
    var btn = document.getElementById('mode-toggle');
    if (btn) btn.textContent = advanced ? 'Mode: Advanced' : 'Mode: Simple';
  }
  var seq = 0;

  function navigate(view, opts) {
    opts = opts || {};
    if (!VIEW_NAMES[view]) view = uiMode === 'advanced' ? 'command' : 'v2dashboard';
    state.view = view;
    if (state.constellation) { state.constellation.destroy(); state.constellation = null; }
    if (state.miniConstellation) { state.miniConstellation.destroy(); state.miniConstellation = null; }
    document.querySelectorAll('#nav .nav-item').forEach(function (b) {
      var on = b.dataset.view === view;
      b.classList.toggle('on', on);
      if (on) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
    });
    document.getElementById('crumb-view').textContent = VIEW_NAMES[view];
    document.getElementById('crumb-target').textContent = state.domain || 'All targets';
    document.getElementById('view-scroll').scrollTop = 0;
    var el = document.getElementById('view'); clear(el);
    var my = ++seq;
    // Remember a requested report section: loadReport is asynchronous, so it
    // performs the scroll once its content has actually been rendered.
    state.pendingSection = view === 'report' ? (opts.section || null) : null;
    try { loaders[view](el, my, opts); } catch (e) { el.appendChild(empty('Could not render this view: ' + e.message)); }
    if (history.replaceState) {
      var url = location.pathname + q() + '#' + view;
      if (state.domain && state.view === 'report') url += (opts.section ? '-' + opts.section : '');
      history.replaceState(null, '', url);
    }
  }

  function pageHead(eyebrow, title, desc, actions) {
    return h('div', { class: 'page-head' }, [
      h('div', {}, [h('div', { class: 'eyebrow' }, [eyebrow]), h('h1', {}, [title]), desc ? h('p', {}, [desc]) : null]),
      actions ? h('div', { class: 'head-actions' }, actions) : null
    ]);
  }
  function sectionLabel(title, count) {
    return h('div', { class: 'section-label' }, [h('h2', {}, [title]), count != null ? h('span', { class: 'count' }, [count]) : null]);
  }
  function kpiStrip(items) {
    return h('div', { class: 'kpi-strip' }, items.map(function (it) {
      return h('div', { class: 'kpi' }, [h('b', {}, [it.value]), h('span', {}, [it.label]), it.detail ? h('small', {}, [it.detail]) : null]);
    }));
  }
  function table(head, rows) {
    return h('div', { class: 'table-wrap' }, [h('table', {}, [
      h('thead', {}, [h('tr', {}, head.map(function (x) { return h('th', {}, [x]); }))]),
      h('tbody', {}, rows)
    ])]);
  }
  function pager(meta, onPage) {
    if (!meta || !meta.pages || meta.pages < 2) return h('div');
    var kids = [h('span', {}, ['Page ' + meta.page + ' of ' + meta.pages + ' · ' + meta.total + ' records'])];
    if (meta.page > 1) kids.push(h('button', { class: 'btn', type: 'button', onclick: function () { onPage(meta.page - 1); } }, ['← Prev']));
    if (meta.page < meta.pages) kids.push(h('button', { class: 'btn', type: 'button', onclick: function () { onPage(meta.page + 1); } }, ['Next →']));
    return h('div', { class: 'pager' }, kids);
  }
  function chartPanel(title, sub, render) {
    var box = h('div', { class: 'chart-box' }, [h('h3', {}, [title]), sub ? h('div', { class: 'sub' }, [sub]) : null]);
    var host = h('div'); box.appendChild(host);
    render(host); return box;
  }
  function assetCard(a, onClick) {
    return h('article', { class: 'asset-card risk-' + (a.level || 'low'), tabindex: '0', role: 'button',
      onclick: onClick, onkeydown: function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onClick(); } } }, [
      h('div', { class: 'ac-top' }, [h('div', { class: 'ac-host' }, [a.hostname]),
        h('div', { class: 'ac-risk' }, [a.risk + '/100'])]),
      h('div', { class: 'row' }, [badge(a.status), badge(a.level), a.provider ? h('span', { class: 'tag' }, [a.provider]) : null]),
      h('div', { class: 'ac-meta' }, (a.technologies || []).slice(0, 3).map(function (t) { return h('span', { class: 'tag' }, [t]); })),
      h('div', { class: 'ac-stats' }, [
        h('div', {}, [h('b', {}, [a.ips ? a.ips.length : 0]), 'IPs']),
        h('div', {}, [h('b', {}, [a.certificates || 0]), 'Certs']),
        h('div', {}, [h('b', {}, [a.evidence_count || 0]), 'Evidence']),
        h('div', {}, [h('b', {}, [a.findings || 0]), 'Findings'])
      ])
    ]);
  }

  // ---- side panel ----------------------------------------------------------
  function openPanel(kicker, title, body) {
    document.getElementById('panel-kicker').textContent = kicker;
    document.getElementById('panel-title').textContent = title;
    var b = document.getElementById('panel-body'); clear(b); b.appendChild(body);
    document.getElementById('sidepanel').hidden = false;
  }
  function closePanel() { document.getElementById('sidepanel').hidden = true; }
  function kv(pairs) {
    var dl = h('dl', { class: 'kv' });
    pairs.forEach(function (p) { if (p[1] == null || p[1] === '') return; dl.appendChild(h('dt', {}, [p[0]])); dl.appendChild(h('dd', {}, [String(p[1])])); });
    return dl;
  }
  function openAsset(a) {
    var body = h('div', {}, [
      h('div', { class: 'row' }, [badge(a.status), badge(a.level)]),
      h('div', { class: 'panel-section' }, [h('h4', {}, ['Identity']), kv([
        ['Hostname', a.hostname], ['Type', a.type], ['Provider', a.provider], ['CNAME', a.cname],
        ['First seen', fmtDate(a.first_seen)], ['Last seen', fmtDate(a.last_seen)], ['Scan', a.scan_id]
      ])]),
      h('div', { class: 'panel-section' }, [h('h4', {}, ['Network']),
        a.ips && a.ips.length ? h('ul', {}, a.ips.map(function (ip) { return h('li', { class: 'mono small' }, [ip]); })) : note('No addresses recorded.')]),
      h('div', { class: 'panel-section' }, [h('h4', {}, ['Technology']),
        (a.technologies || []).length ? h('div', { class: 'row' }, a.technologies.map(function (t) { return h('span', { class: 'tag' }, [t]); })) : note('Not observed.')]),
      h('div', { class: 'panel-section' }, [h('h4', {}, ['Tags']),
        h('div', { class: 'row' }, (a.tags || []).map(function (t) { return h('span', { class: 'tag' }, [t]); }))])
    ]);
    openPanel('ASSET INTELLIGENCE', a.hostname, body);
  }
  function openFinding(f) {
    var body = h('div', {}, [
      h('div', { class: 'row' }, [badge(f.severity), badge(f.confidence), badge(f.status)]),
      h('div', { class: 'panel-section' }, [h('h4', {}, ['Finding']), h('p', {}, [f.title]), note(f.detail)]),
      h('div', { class: 'panel-section' }, [h('h4', {}, ['Location']), kv([['Asset', f.asset], ['Category', f.category], ['ID', f.id]])]),
      h('div', { class: 'panel-section' }, [h('h4', {}, ['Evidence']),
        (f.evidence || []).length ? h('ul', {}, f.evidence.map(function (e) { return h('li', { class: 'mono small' }, [e]); })) : note('No linked evidence IDs.')]),
      can('finding') ? h('div', { class: 'panel-section' }, [h('h4', {}, ['Analyst decision']),
        h('div', { class: 'row' }, ['open', 'in-progress', 'accepted-risk', 'resolved'].map(function (s) {
          return h('button', { class: 'btn', type: 'button', onclick: function () {
            api('/api/finding', 'PUT', { id: f.id, status: s }).then(function () {
              f.status = s; toast('Finding marked ' + s); openFinding(f);
            }).catch(function (e) { toast(e.message); });
          } }, [s]);
        }))]) : note('Read-only profile: analyst decisions are disabled.')
    ]);
    openPanel('FINDING', f.id, body);
  }
  function openNode(n) {
    var body = h('div', {}, [
      h('div', { class: 'row' }, [badge(n.group), badge('risk ' + n.risk)]),
      kv([['Label', n.label], ['Type', n.type], ['Provider', n.provider], ['Risk', n.risk]])
    ]);
    openPanel('CONSTELLATION NODE', n.label, body);
  }

  // ---- modals --------------------------------------------------------------
  function openTargetModal() {
    var body = document.getElementById('target-list'); clear(body);
    api('/api/reports?per_page=200').then(function (r) {
      if (!r.items || !r.items.length) { body.appendChild(empty('No reports registered yet. Run a scan first.')); return; }
      r.items.forEach(function (rec) {
        body.appendChild(h('button', { class: 'list-row', type: 'button', onclick: function () {
          state.domain = rec.target; state.id = rec.scan_id || null;
          document.getElementById('target-modal').hidden = true;
          document.getElementById('crumb-target').textContent = state.domain;
          toast('Target: ' + state.domain); navigate(state.view);
        } }, [h('span', {}, [h('b', {}, [rec.target]), h('br'), h('small', { class: 'muted' }, [rec.report_type + ' · ' + rec.scan_id])]),
          h('span', {}, [badge(rec.level || 'info'), ' ' + rec.risk_score])]));
      });
    }).catch(function (e) { body.appendChild(empty(e.message)); });
    document.getElementById('target-modal').hidden = false;
  }
  function openAbout() {
    var p = state.product || {};
    var facts = document.getElementById('about-facts'); clear(facts);
    [['Version', p.version], ['Edition', p.edition], ['Signature', p.signature], ['Mode', p.offline ? 'Offline / local' : 'Connected']]
      .forEach(function (x) { facts.appendChild(h('div', {}, [h('small', {}, [x[0]]), h('span', {}, [x[1]])])); });
    document.getElementById('about-tagline').textContent = p.tagline || 'Attack Surface Intelligence Platform';
    document.getElementById('about-brand').textContent = (p.branding && p.branding.about) || 'Created and Maintained by Shankar M';
    document.getElementById('about-modal').hidden = false;
  }

  // ---- 01 command center ---------------------------------------------------
  function loadCommand(el, my) {
    el.appendChild(pageHead('COMMAND CENTER', 'Attack surface at a glance',
      'Live aggregation of every registered investigation, asset, finding and evidence record in this workspace.',
      [h('button', { class: 'btn accent', type: 'button', onclick: function () { navigate('report'); } }, ['Open investigation']),
       can('scan') ? h('button', { class: 'btn', type: 'button', onclick: openScanModal }, ['New scan']) : null]));
    var host = h('div', { class: 'stack' }, [h('div', { class: 'empty' }, ['Loading command data…'])]);
    el.appendChild(host);
    api('/api/dashboard').then(function (d) {
      if (my !== seq) return; clear(host);
      var k = d.kpis;
      host.appendChild(kpiStrip([
        { label: 'Targets', value: k.targets, detail: 'monitored domains' },
        { label: 'Assets', value: k.assets, detail: 'discovered hosts' },
        { label: 'Findings', value: k.findings, detail: k.high_risk + ' high severity' },
        { label: 'Evidence', value: k.evidence, detail: 'recorded observations' },
        { label: 'Reports', value: k.reports, detail: 'registered in history' },
        { label: 'Avg risk', value: k.average_risk, detail: 'explainable heuristic' }
      ]));

      // top row: ring + risk radar + trend
      var top = h('div', { class: 'grid g3' });
      var ringPanel = h('div', { class: 'panel' }, [h('h3', {}, ['Aggregate risk posture'])]);
      var ringHost = h('div', { class: 'ring-wrap' }); ringPanel.appendChild(ringHost);
      OSChart.ring(ringHost, k.average_risk, 'average');
      ringHost.appendChild(h('div', { class: 'ring-meta' }, [h('b', {}, [k.targets]), h('div', { class: 'muted small' }, ['targets assessed']),
        h('div', { class: 'muted tiny' }, ['Scores are heuristics.'])]));
      top.appendChild(ringPanel);
      top.appendChild(chartPanel('Risk radar', 'signal strength by finding class', function (box) {
        OSChart.radar(box, [
          { label: 'Exposure', value: Math.min(100, (d.active_findings || []).length * 5) },
          { label: 'Mail', value: Math.min(100, countCat(d.active_findings, 'mail') * 15) },
          { label: 'Certs', value: Math.min(100, countCat(d.active_findings, 'cert') * 15) },
          { label: 'Lookalikes', value: Math.min(100, countCat(d.active_findings, 'lookalike') * 15) },
          { label: 'Leaks', value: Math.min(100, countCat(d.active_findings, 'leak') * 15) },
          { label: 'Providers', value: Math.min(100, countCat(d.active_findings, 'provider') * 15) }
        ]);
      }));
      top.appendChild(chartPanel('Attack surface trend', 'assets observed per collection date', function (box) {
        OSChart.area(box, (d.attack_surface_trend || []).map(function (p) { return { label: p.label, value: p.assets }; }));
      }));
      host.appendChild(top);

      // risk heatmap + highest risk targets
      host.appendChild(sectionLabel('Risk heatmap', (d.risk_heatmap || []).length));
      var hm = h('div', { class: 'grid g2' });
      hm.appendChild(h('div', { class: 'panel' }, [
        h('h3', {}, ['Target exposure map']),
        h('div', { class: 'heat-grid' }, (d.risk_heatmap || []).map(function (p) {
          var marker = h('i'); marker.style.left = Math.min(96, p.score) + '%';
          return h('div', { class: 'heat-cell' }, [h('div', { class: 'domain' }, [truncate(p.domain, 22)]),
            h('div', { class: 'row' }, [badge(p.score >= 75 ? 'critical' : p.score >= 50 ? 'high' : p.score >= 25 ? 'medium' : p.score >= 1 ? 'low' : 'none'), h('b', {}, [p.score])]),
            h('div', { class: 'heat-bar' }, [marker]),
            h('div', { class: 'tiny muted' }, [p.high + ' high · ' + p.medium + ' medium'])]);
        }))
      ]));
      hm.appendChild(h('div', { class: 'panel' }, [h('h3', {}, ['Highest risk targets']),
        (d.highest_risk_targets || []).length ? table(['Target', 'Risk', 'Assets', 'Findings'], (d.highest_risk_targets || []).map(function (t) {
          return h('tr', { class: 'click', role: 'button', tabindex: '0', onkeydown: rowKeys, tabindex: '0', onclick: function () { state.domain = t.domain; state.id = t.scan_id; navigate('report'); } }, [
            h('td', { class: 'mono' }, [t.domain]), h('td', {}, [badge(t.level), ' ' + t.risk]), h('td', {}, [t.assets]), h('td', {}, [t.findings])]);
        })) : empty('No targets recorded.')]));
      host.appendChild(hm);

      // discovery + changes
      host.appendChild(sectionLabel('Latest discoveries'));
      host.appendChild(h('div', { class: 'panel' }, [
        (d.latest_discoveries || []).length ? table(['Host', 'Target', 'Provider', 'Status', 'Risk', 'First seen'], (d.latest_discoveries || []).map(function (x) {
          return h('tr', { class: 'click', role: 'button', tabindex: '0', onkeydown: rowKeys, onclick: function () { openAsset({ hostname: x.hostname, provider: x.provider, status: x.status, level: x.level, risk: x.risk,
            type: x.type, first_seen: x.first_seen, last_seen: x.last_seen, ips: [], technologies: [], tags: [], evidence_count: 0, findings: 0, scan_id: '' }); } }, [
            h('td', { class: 'mono' }, [x.hostname]), h('td', { class: 'mono muted' }, [x.domain]), h('td', {}, [x.provider]),
            h('td', {}, [badge(x.status)]), h('td', {}, [x.risk]), h('td', { class: 'tiny muted' }, [fmtDate(x.first_seen)])]);
        })) : empty('No discoveries recorded yet.')
      ]));

      host.appendChild(sectionLabel('Active findings'));
      host.appendChild(h('div', { class: 'panel' }, [
        (d.active_findings || []).length ? table(['Severity', 'Finding', 'Asset', 'Target', 'Confidence'], (d.active_findings || []).map(function (f) {
          return h('tr', { class: 'click', role: 'button', tabindex: '0', onkeydown: rowKeys, onclick: function () { openFinding(f); } }, [h('td', {}, [badge(f.severity)]),
            h('td', {}, [truncate(f.title, 60)]), h('td', { class: 'mono' }, [f.asset]), h('td', { class: 'mono muted' }, [f.domain]),
            h('td', {}, [f.confidence ? badge(f.confidence) : note('not reported')])]);
        })) : empty('No findings recorded.')
      ]));

      // bottom row: growth + changes + health
      var bot = h('div', { class: 'grid g3' });
      bot.appendChild(chartPanel('Asset growth', 'new assets per collection', function (box) {
        OSChart.area(box, (d.asset_growth || []).map(function (p) { return { label: p.label, value: p.total }; }));
      }));
      bot.appendChild(h('div', { class: 'panel' }, [h('h3', {}, ['Historical changes']),
        (d.historical_changes || []).length ? h('div', { class: 'stack' }, (d.historical_changes || []).map(function (c) {
          return h('div', { class: 'row small' }, [h('b', { class: 'mono' }, [c.domain]),
            badge('new ' + c.new), badge('removed ' + c.removed), badge(c.total + ' total')]);
        })) : note('Scan a target twice to reveal changes.')]));
      bot.appendChild(h('div', { class: 'panel' }, [h('h3', {}, ['System health']),
        h('div', { class: 'row' }, [h('span', { class: 'control-led pass' }), h('b', {}, [d.system_health.status])]),
        h('div', { class: 'stack small' }, (d.system_health.components || []).map(function (c) {
          var led = 'pass';
          var st = String(c.status || '').toLowerCase();
          if (st === 'failed' || st === 'error') led = 'fail';
          else if (st !== 'ok' && st !== 'pass' && st !== 'verified') led = 'warning';
          return h('div', { class: 'row' }, [h('span', { class: 'control-led ' + led }), h('span', {}, [c.name]), h('span', { class: 'muted' }, [c.detail])]);
        })), note('Loopback only · no external dependencies · passive by default.')]));
      host.appendChild(bot);
      host.appendChild(h('div', { class: 'panel tiny muted' }, [(state.product && state.product.branding.report) || 'OSINTMAP • Created by Shankar M']));
    }).catch(function (e) { clear(host); host.appendChild(empty(e.message)); });
  }
  function countCat(list, term) {
    if (!term) return 0;
    return (list || []).filter(function (f) { return String(f.category || '').toLowerCase().indexOf(term) >= 0; }).length;
  }
  function openScanModal() {
    if (!can('scan')) { toast('Your access profile cannot start scans'); return; }
    var input = document.getElementById('scan-domain');
    if (input) { input.value = state.domain || ''; }
    var modal = document.getElementById('scan-modal');
    if (modal) { modal.hidden = false; if (input) input.focus(); }
  }
  function startScanFromForm() {
    var input = document.getElementById('scan-domain');
    var target = input ? input.value.trim().toLowerCase() : '';
    if (!/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/.test(target)) {
      toast('Enter a valid domain, for example example.com');
      if (input) input.focus();
      return;
    }
    var modal = document.getElementById('scan-modal');
    if (modal) modal.hidden = true;
    api('/api/scan', 'POST', { domain: target }).then(function (r) {
      toast('Scan ' + r.id + ' registered · ' + r.assets + ' assets');
      // r.target is defanged for display; the report API needs the real domain.
      state.domain = target; state.id = r.id;
      navigate('report');
    }).catch(function (e) { toast(e.message); });
  }

  // ---- 02 report library ---------------------------------------------------
  function loadReports(el) {
    el.appendChild(pageHead('REPORT LIBRARY', 'Registered intelligence reports',
      'Every scan is automatically registered here with a UUID, SHA-256 fingerprint, timestamp, target, risk score and confidence.'));
    var host = h('div'); el.appendChild(host);
    // The server distinguishes `page` (page index) from `per_page` (page size).
    // Passing the page number as per_page used to keep every page at index 1.
    function url() {
      return '/api/reports?page=' + state.page + '&per_page=25' +
        (state.searchTerm ? '&q=' + encodeURIComponent(state.searchTerm) : '');
    }
    function draw(x) {
      clear(host);
      host.appendChild(h('div', { class: 'panel' }, [h('div', { class: 'row' }, [
        h('input', { type: 'text', id: 'rep-q', placeholder: 'Filter reports…', value: state.searchTerm, 'aria-label': 'Filter reports' }),
        h('span', { class: 'muted small' }, [x.total + ' registered reports'])
      ])]));
      document.getElementById('rep-q').addEventListener('input', function (e) {
        state.searchTerm = e.target.value;
        state.page = 1; // a new filter always starts at the first page
        api(url()).then(draw).catch(function (err) { host.appendChild(empty(err.message)); });
      });
      var body = h('div'); host.appendChild(body);
      if (!x.items || !x.items.length) { body.appendChild(empty('No reports match this filter.')); return; }
      body.appendChild(table(['UUID', 'Target', 'Type', 'Timestamp', 'Risk', 'Confidence', 'Open'], (x.items || []).map(function (rec) {
        return h('tr', { class: 'click', role: 'button', tabindex: '0', onkeydown: rowKeys, tabindex: '0', onclick: function () {
          state.domain = rec.target; state.id = rec.scan_id; navigate('report');
        } }, [h('td', { class: 'mono tiny' }, [truncate(rec.uuid, 13)]), h('td', { class: 'mono' }, [rec.target]),
          h('td', {}, [rec.report_type]), h('td', { class: 'tiny muted' }, [fmtDate(rec.timestamp)]),
          h('td', {}, [badge(rec.level || 'info'), ' ' + rec.risk_score]), h('td', {}, [rec.confidence]),
          h('td', {}, [h('button', { class: 'btn', type: 'button', onclick: function (e) { e.stopPropagation(); state.domain = rec.target; state.id = rec.scan_id; navigate('report'); } }, ['Open →'])])]);
      })));
      // Keep the active filter when moving between pages.
      body.appendChild(pager(x, function (p) { state.page = p; api(url()).then(draw).catch(function (err) { host.appendChild(empty(err.message)); }); }));
    }
    api(url()).then(draw).catch(function (e) { clear(host); host.appendChild(empty(e.message)); });
  }

  // ---- 03 investigation (17 sections) -------------------------------------
  var SECTIONS = [
    ['hero', 'Hero'], ['exec', 'Executive Summary'], ['kpis', 'KPIs'], ['topology', 'Topology'],
    ['constellation', 'Constellation'], ['paths', 'Exposure Paths'], ['risk', 'Risk Distribution'],
    ['controls', 'Security Controls'], ['providers', 'Providers'], ['third', 'Third Parties'],
    ['findings', 'Findings'], ['assets', 'Asset Inventory'], ['changes', 'Historical Changes'],
    ['timeline', 'Timeline'], ['evidence', 'Evidence'], ['notes', 'Analyst Notes'], ['conclusion', 'Executive Conclusion']
  ];
  function loadReport(el, my) {
    if (!need(el)) return;
    el.appendChild(pageHead('INVESTIGATION', 'Loading ' + state.domain, 'Report ' + (state.id || 'latest')));
    var host = h('div'); el.appendChild(host);
    api('/api/report' + q()).then(function (r) {
      if (my !== seq) return; state.lastReport = r;
      clear(el);
      el.appendChild(pageHead('INVESTIGATION · ' + r.meta.domain, r.hero.target,
        r.hero.subtitle + ' · scan ' + r.meta.id,
        [h('button', { class: 'btn accent', type: 'button', onclick: function () { navigate('constellation'); } }, ['Open constellation']),
         h('button', { class: 'btn', type: 'button', onclick: function () { navigate('exports'); } }, ['Export report'])]));
      var jump = h('div', { class: 'row tiny' }, SECTIONS.map(function (s, i) {
        return h('button', { class: 'btn', type: 'button', onclick: function () {
          var t = document.getElementById('sec-' + s[0]); if (t) t.scrollIntoView({ behavior: 'smooth', block: 'start' });
        } }, [(i + 1) + '. ' + s[1]]);
      }));
      el.appendChild(jump);

      // 1 hero
      var hero = h('div', { class: 'panel', id: 'sec-hero' }, [
        h('div', { class: 'eyebrow' }, ['ATTACK SURFACE ASSESSMENT']),
        h('h1', {}, [r.hero.target]),
        h('div', { class: 'row' }, [badge(r.hero.level), badge(r.hero.status),
          h('span', { class: 'muted small' }, ['Risk ' + r.hero.score + '/100'])]),
        h('div', { class: 'row' }, [h('span', { class: 'tag' }, ['Started ' + fmtDate(r.hero.started)]),
          h('span', { class: 'tag' }, ['Finished ' + fmtDate(r.hero.finished)]),
          h('span', { class: 'tag' }, ['UUID ' + truncate(r.meta.uuid, 18)]),
          h('span', { class: 'tag' }, ['Confidence ' + r.meta.confidence])]),
        note(r.hero.integrity)
      ]);
      el.appendChild(hero);

      // 2 executive summary
      var e = r.executive_summary || {};
      el.appendChild(sectionLabel('02 / Executive Summary'));
      el.appendChild(h('div', { class: 'panel', id: 'sec-exec' }, [
        h('h3', {}, [e.heading || 'Executive summary']), h('p', {}, [e.narrative || 'Not available in this investigation.']),
        h('div', { class: 'row small muted' }, [h('span', {}, ['Evidence: ' + e.evidence_total]),
          h('span', {}, ['Entities: ' + e.entities]), h('span', {}, ['Sources: ' + e.sources]), h('span', {}, ['Conflicts: ' + e.conflicts])]),
        note('Integrity: ' + (e.integrity || 'recorded'))
      ]));

      // 3 KPIs
      el.appendChild(sectionLabel('03 / Intelligence KPIs'));
      var kp = h('div', { id: 'sec-kpis' }); kp.appendChild(kpiStrip((r.kpis || []).map(function (x) {
        return { label: x.label, value: x.value, detail: x.detail };
      }))); el.appendChild(kp);

      // 4 topology
      el.appendChild(sectionLabel('04 / Attack Surface Topology'));
      el.appendChild(h('div', { class: 'panel', id: 'sec-topology' }, [
        h('div', { class: 'row' }, (r.topology.layers || []).map(function (l) { return h('span', { class: 'tag' }, [l.name]); })),
        note((r.topology.nodes || []).length + ' nodes · ' + (r.topology.links || []).length + ' relationships'),
        h('div', { class: 'row' }, (r.topology.nodes || []).filter(function (n) { return n.group === 'core' || n.group === 'threat'; }).slice(0, 14).map(function (n) {
          return h('button', { class: 'btn', type: 'button', onclick: function () { openNode(n); } }, [n.label]);
        }))
      ]));

      // 5 constellation mini
      el.appendChild(sectionLabel('05 / Attack Surface Constellation — signature view'));
      var constPanel = h('div', { class: 'panel', id: 'sec-constellation' }, [
        h('div', { class: 'row' }, [h('button', { class: 'btn accent', type: 'button', onclick: function () { navigate('constellation'); } }, ['Expand constellation'])]),
        h('div', { class: 'constellation-stage mini' },
          [h('canvas', { id: 'mini-canvas' }), h('div', { class: 'constellation-tip', id: 'mini-tip', hidden: true })])
      ]);
      el.appendChild(constPanel);
      // canvas needs layout before sizing
      setTimeout(function () {
        var cv = document.getElementById('mini-canvas');
        if (!cv || !window.Constellation) return;
        state.miniConstellation = new Constellation(cv, document.getElementById('mini-tip'), openNode);
        state.miniConstellation.set(r.constellation);
      }, 30);

      // 6 exposure paths
      el.appendChild(sectionLabel('06 / Exposure Path Analysis', (r.exposure_paths || []).length));
      el.appendChild(h('div', { class: 'panel', id: 'sec-paths' }, [
        (r.exposure_paths || []).length ? table(['From', 'Via', 'To', 'Risk', 'Severity'], (r.exposure_paths || []).map(function (p) {
          return h('tr', {}, [h('td', { class: 'mono' }, [p.from]), h('td', {}, [p.via]), h('td', { class: 'mono' }, [p.to]),
            h('td', {}, [p.risk]), h('td', {}, [badge(p.severity)])]);
        })) : note('No high or medium exposure paths recorded.')
      ]));

      // 7 risk distribution
      var rd = r.risk_distribution || {};
      el.appendChild(sectionLabel('07 / Risk Distribution'));
      var rg = h('div', { class: 'grid g2', id: 'sec-risk' });
      var ringBox = h('div', { class: 'panel' }, [h('h3', {}, ['Composite risk'])]); var rh = h('div', { class: 'ring-wrap' }); ringBox.appendChild(rh);
      OSChart.ring(rh, rd.score || 0, rd.level); rh.appendChild(h('div', {}, [h('b', {}, [rd.score || 0]), h('div', { class: 'muted small' }, ['/ 100'])])); rg.appendChild(ringBox);
      rg.appendChild(chartPanel('Assets by risk band', 'real counts', function (box) {
        OSChart.bars(box, (rd.buckets || []).map(function (b) { return { label: b.label, value: b.count, color: b.color }; }));
      }));
      el.appendChild(rg);

      // 8 security controls
      el.appendChild(sectionLabel('08 / Security Controls'));
      el.appendChild(h('div', { class: 'panel', id: 'sec-controls' }, (r.security_controls || []).map(function (c) {
        return h('div', { class: 'control-row' }, [h('span', { class: 'control-led ' + c.status }),
          h('span', { class: 'cname' }, [c.name]), h('span', { class: 'cdetail' }, [c.detail]),
          badge(c.status)]);
      })));

      // 9 providers + 10 third parties
      el.appendChild(sectionLabel('09 / Provider Intelligence'));
      el.appendChild(h('div', { class: 'grid g2', id: 'sec-providers' }, [
        h('div', { class: 'panel' }, [h('h3', {}, ['Provider footprint']),
          (r.provider_intelligence || []).length ? table(['Provider', 'Type', 'Assets', 'Share', 'Risk'], (r.provider_intelligence || []).map(function (p) {
            return h('tr', { class: 'click', role: 'button', tabindex: '0', onkeydown: rowKeys, onclick: function () { openPanel('PROVIDER', p.name, kv([['Type', p.type], ['Assets', p.assets], ['Share', p.share + '%'], ['Risk', p.risk], ['Signals', p.signals]])); } }, [
              h('td', {}, [p.name]), h('td', {}, [p.type]), h('td', {}, [p.assets]), h('td', {}, [p.share + '%']), h('td', {}, [p.risk])]);
          })) : note('No provider hints recorded.')]),
        chartPanel('Provider breakdown', 'assets per provider', function (box) { OSChart.bars(box, (r.provider_intelligence || []).map(function (p) { return { label: p.name, value: p.assets }; })); })
      ]));
      el.appendChild(sectionLabel('10 / Third Party Footprint'));
      el.appendChild(h('div', { class: 'panel', id: 'sec-third' }, [
        (r.third_party_footprint || []).length ? h('div', { class: 'grid g4' }, (r.third_party_footprint || []).map(function (p) {
          return h('div', { class: 'kpi' }, [h('b', {}, [p.assets]), h('span', {}, [p.name]), h('small', {}, [p.category])]);
        })) : note('No third-party services inferred.'),
        note('Inferred from passive hints; shared infrastructure is not proof of ownership.')
      ]));

      // 11 findings
      el.appendChild(sectionLabel('11 / Findings', (r.findings || []).length));
      el.appendChild(h('div', { class: 'panel', id: 'sec-findings' }, [
        (r.findings || []).length ? table(['Severity', 'Confidence', 'Asset', 'Finding', 'Status'], (r.findings || []).map(function (f) {
          return h('tr', { class: 'click', role: 'button', tabindex: '0', onkeydown: rowKeys, onclick: function () { openFinding(f); } }, [h('td', {}, [badge(f.severity)]),
            h('td', {}, [badge(f.confidence)]), h('td', { class: 'mono' }, [f.asset]), h('td', {}, [truncate(f.title, 70)]),
            h('td', {}, [badge(f.status)])]);
        })) : empty('No findings in this investigation.')
      ]));

      // 12 asset inventory
      el.appendChild(sectionLabel('12 / Asset Inventory', (r.asset_inventory || []).length));
      el.appendChild(h('div', { class: 'asset-grid', id: 'sec-assets' }, (r.asset_inventory || []).map(function (a) {
        return assetCard(a, function () { openAsset(a); });
      })));

      // 13 historical changes
      var ch = r.historical_changes || {};
      el.appendChild(sectionLabel('13 / Historical Changes', ch.total));
      el.appendChild(h('div', { class: 'panel', id: 'sec-changes' }, [
        !ch.has_previous ? note('Only one scan stored; scan again later to see changes.') : h('div', { class: 'grid g4' }, [
          h('div', { class: 'kpi' }, [h('b', {}, [(ch.new_assets || []).length]), h('span', {}, ['New assets'])]),
          h('div', { class: 'kpi' }, [h('b', {}, [(ch.removed_assets || []).length]), h('span', {}, ['Removed assets'])]),
          h('div', { class: 'kpi' }, [h('b', {}, [(ch.changed || []).length]), h('span', {}, ['Changed fields'])]),
          h('div', { class: 'kpi' }, [h('b', {}, [(ch.dns_changes || []).length + (ch.certificate_changes || []).length]), h('span', {}, ['DNS / cert changes'])])
        ]),
        (ch.new_assets || []).length ? h('div', { class: 'row' }, [h('b', { class: 'small' }, ['New: ']), h('span', { class: 'mono small' }, [(ch.new_assets || []).join(', ')])]) : null,
        (ch.removed_assets || []).length ? h('div', { class: 'row' }, [h('b', { class: 'small' }, ['Removed: ']), h('span', { class: 'mono small' }, [(ch.removed_assets || []).join(', ')])]) : null
      ]));

      // 14 timeline
      el.appendChild(sectionLabel('14 / Investigation Timeline'));
      el.appendChild(h('div', { class: 'panel', id: 'sec-timeline' }, [(r.timeline || []).length ?
        h('ol', { class: 'timeline' }, (r.timeline || []).map(function (t) {
          return h('li', {}, [h('time', {}, [t.time]), h('span', { class: 'tl-cat' }, [t.category]),
            h('span', {}, [t.detail]), t.reference ? h('div', { class: 'muted tiny mono' }, [t.reference]) : null]);
        })) : note('No timeline events recorded.')]));

      // 15 evidence explorer
      el.appendChild(sectionLabel('15 / Evidence Explorer', (r.evidence_explorer || []).length));
      el.appendChild(h('div', { class: 'panel', id: 'sec-evidence' }, [
        (r.evidence_explorer || []).length ? h('div', { class: 'stack' }, (r.evidence_explorer || []).slice(0, 60).map(function (x) {
          return h('details', { class: 'evidence-card' }, [h('summary', {}, [badge(x.status), h('b', { class: 'mono small' }, [x.id]),
            h('span', { class: 'muted small' }, [x.source]), h('span', { class: 'hash' }, [truncate(x.sha256, 12)]),
            badge(x.integrity ? 'ok' : 'review')]),
            h('div', { class: 'kv' }, [h('dt', {}, ['Kind']), h('dd', {}, [x.kind]), h('dt', {}, ['Target']), h('dd', {}, [x.target]),
              h('dt', {}, ['Class']), h('dd', {}, [x.class]), h('dt', {}, ['Fetched']), h('dd', {}, [fmtDate(x.fetched)])]),
            h('div', { class: 'raw' }, [x.raw || 'No raw value recorded.'])]);
        })) : note('No evidence recorded.')
      ]));

      // 16 analyst notes
      var notesBody = h('div', { class: 'stack', id: 'sec-notes' });
      (r.analyst_notes || []).forEach(function (n) {
        notesBody.appendChild(h('div', { class: 'panel' }, [h('div', { class: 'row' }, [badge(n.kind), h('span', { class: 'muted tiny' }, [fmtDate(n.timestamp)])]), h('p', {}, [n.text])]));
      });
      if (!(r.analyst_notes || []).length) notesBody.appendChild(note('No analyst notes recorded for this investigation.'));
      if (can('note')) {
        var ta = h('textarea', { rows: '3', placeholder: 'Record an observation…', 'aria-label': 'New analyst note' });
        ta.style.width = '100%'; ta.style.background = 'var(--surface-2)'; ta.style.color = 'var(--text)';
        ta.style.border = '1px solid var(--border)'; ta.style.borderRadius = '8px'; ta.style.padding = '10px';
        notesBody.appendChild(h('div', { class: 'stack' }, [ta, h('button', { class: 'btn accent', type: 'button', onclick: function () {
          if (!ta.value.trim()) return;
          api('/api/notes', 'POST', { domain: state.domain, id: state.id, text: ta.value }).then(function () { toast('Note saved'); navigate('report'); })
            .catch(function (e) { toast(e.message); });
        } }, ['Save note'])]));
      }
      el.appendChild(sectionLabel('16 / Analyst Notes')); el.appendChild(notesBody);

      // 17 conclusion
      var c = r.executive_conclusion || {};
      el.appendChild(sectionLabel('17 / Executive Conclusion'));
      el.appendChild(h('div', { class: 'panel', id: 'sec-conclusion' }, [
        h('h3', {}, [c.headline]), h('p', {}, [c.text || 'Not available in this investigation.']),
        (c.recommendations || []).length ? h('div', { class: 'stack' }, (c.recommendations || []).slice(0, 8).map(function (rec) {
          return h('div', { class: 'row small' }, [h('span', { class: 'control-led warning' }), h('b', {}, [rec.title]), h('span', { class: 'muted' }, [rec.action])]);
        })) : null,
        (c.caveats || []).length ? h('div', { class: 'panel tiny muted' }, [h('b', {}, ['Caveats: ']), (c.caveats || []).join(' · ')]) : null,
        h('div', { class: 'tiny muted' }, [r.meta.branding])
      ]));
      if (state.pendingSection) {
        var target = document.getElementById('sec-' + state.pendingSection);
        if (target) target.scrollIntoView({ block: 'start' });
        state.pendingSection = null;
      }
    }).catch(function (e) { clear(host); host.appendChild(empty(e.message)); });
  }

  // ---- 04 constellation ----------------------------------------------------
  function loadConstellation(el, my) {
    if (!need(el)) return;
    el.appendChild(pageHead('SIGNATURE VIEW', 'Attack Surface Constellation',
      'An animated, theme-aware relationship field. Drag nodes, scroll to zoom, search to dim, click a node to inspect it.'));
    var wrap = h('div', { class: 'constellation-stage', id: 'cstage' });
    var toolbar = h('div', { class: 'constellation-toolbar' }, []);
    var search = h('input', { class: 'ctool', type: 'text', placeholder: 'Find node…', 'aria-label': 'Find node' });
    var group = h('select', { class: 'ctool', 'aria-label': 'Filter group' }, [
      h('option', { value: 'all' }, ['All groups']), h('option', { value: 'core' }, ['Core']), h('option', { value: 'asset' }, ['Assets']),
      h('option', { value: 'network' }, ['Network']), h('option', { value: 'infrastructure' }, ['Infrastructure']), h('option', { value: 'threat' }, ['Threat'])
    ]);
    var min = h('input', { type: 'range', min: '0', max: '100', value: '0', 'aria-label': 'Minimum risk' });
    var info = h('span', { class: 'ctool muted' }, ['Loading…']);
    toolbar.appendChild(search); toolbar.appendChild(group);
    toolbar.appendChild(h('label', { class: 'ctool' }, ['min risk ', min]));
    toolbar.appendChild(h('button', { class: 'ctool', type: 'button', onclick: function () { if (state.constellation) state.constellation.zoomBy(1.25); } }, ['+ Zoom']));
    toolbar.appendChild(h('button', { class: 'ctool', type: 'button', onclick: function () { if (state.constellation) state.constellation.zoomBy(.8); } }, ['− Zoom']));
    toolbar.appendChild(h('button', { class: 'ctool', type: 'button', onclick: function () { if (state.constellation) state.constellation.fit(); } }, ['Fit']));
    toolbar.appendChild(info);
    wrap.appendChild(toolbar);
    var canvas = h('canvas', { id: 'constellation-canvas', role: 'img', 'aria-label': 'Attack surface constellation' });
    var ctoolTip = h('div', { class: 'constellation-tip', hidden: true });
    wrap.appendChild(canvas); wrap.appendChild(ctoolTip);
    el.appendChild(wrap);
    el.appendChild(h('div', { class: 'constellation-legend' }, [
      leg('var(--success)', 'risk none/low 0–24'), leg('var(--warning)', 'medium 25–49'), leg('var(--chart-4)', 'high 50–74'), leg('var(--danger)', 'critical 75+'),
      h('span', {}, ['◆ core  ● asset  ■ network  ⬡ infrastructure  ▲ threat'])
    ]));
    api('/api/constellation' + q()).then(function (data) {
      if (my !== seq) return;
      state.constellation = new Constellation(canvas, ctoolTip, openNode);
      state.constellation.set(data);
      info.textContent = data.total + ' nodes · ' + data.links.length + ' links';
      search.addEventListener('input', function (e) { state.constellation.setFilter({ query: e.target.value }); });
      group.addEventListener('change', function (e) { state.constellation.setFilter({ group: e.target.value }); });
      min.addEventListener('input', function (e) { state.constellation.setFilter({ minRisk: +e.target.value }); });
      setTimeout(function () { if (state.constellation) state.constellation.resize(); }, 40);
    }).catch(function (e) { info.textContent = e.message; });
  }
  function leg(color, label) {
    var sw = h('i', { class: 'leg-swatch' }); sw.style.background = color;
    return h('span', {}, [sw, label]);
  }

  // ---- 05 assets -----------------------------------------------------------
  function loadAssets(el) {
    if (!need(el)) return;
    el.appendChild(pageHead('ASSET INTELLIGENCE', 'Discovered asset inventory',
      'Every host observed for this target. Select a card to open the intelligence inspector.'));
    var host = h('div'); el.appendChild(host);
    api('/api/assets' + q() + '&per_page=200').then(function (r) {
      clear(host);
      if (!(r.items || []).length) { host.appendChild(empty('No assets recorded.')); return; }
      host.appendChild(h('div', { class: 'panel tiny muted' }, [r.total + ' assets · sorted by risk']));
      host.appendChild(h('div', { class: 'asset-grid' }, r.items.map(function (a) { return assetCard(a, function () { openAsset(a); }); })));
    }).catch(function (e) { clear(host); host.appendChild(empty(e.message)); });
  }

  // ---- 06 findings ---------------------------------------------------------
  function loadFindings(el) {
    if (!need(el)) return;
    el.appendChild(pageHead('FINDINGS', 'Active security findings',
      'Severity is impact; confidence is how well the evidence supports the observation. Both are shown independently.'));
    var host = h('div'); el.appendChild(host);
    function draw(sev) {
      api('/api/findings' + q() + '&per_page=200' + (sev && sev !== 'all' ? '&severity=' + sev : '')).then(function (r) {
        clear(host);
        var sel = h('select', { 'aria-label': 'Filter severity' }, ['all', 'high', 'medium', 'low', 'info'].map(function (s) {
          var o = h('option', { value: s }, [s]); if (s === (sev || 'all')) o.selected = true; return o;
        }));
        sel.addEventListener('change', function () { draw(sel.value); });
        host.appendChild(h('div', { class: 'panel' }, [h('div', { class: 'row' }, [h('span', { class: 'muted small' }, ['Severity: ']), sel, h('span', { class: 'muted small' }, [r.total + ' findings'])])]));
        if (!(r.items || []).length) { host.appendChild(empty('No findings match this filter.')); return; }
        host.appendChild(table(['ID', 'Severity', 'Confidence', 'Asset', 'Finding', 'Status'], r.items.map(function (f) {
          return h('tr', { class: 'click', role: 'button', tabindex: '0', onkeydown: rowKeys, onclick: function () { openFinding(f); } }, [h('td', { class: 'mono tiny' }, [f.id]),
            h('td', {}, [badge(f.severity)]), h('td', {}, [badge(f.confidence)]), h('td', { class: 'mono' }, [f.asset]),
            h('td', {}, [truncate(f.title, 70)]), h('td', {}, [badge(f.status)])]);
        })));
      }).catch(function (e) { clear(host); host.appendChild(empty(e.message)); });
    }
    draw('all');
  }

  // ---- 07 providers --------------------------------------------------------
  function loadProviders(el) {
    if (!need(el)) return;
    el.appendChild(pageHead('PROVIDER INTELLIGENCE', 'Third-party technology footprint',
      'Providers are inferred from passive DNS hints, CNAME targets and web fingerprints — never treated as proof of ownership.'));
    var host = h('div'); el.appendChild(host);
    api('/api/providers' + q()).then(function (r) {
      clear(host);
      if (!(r.providers || []).length) { host.appendChild(empty('No providers inferred.')); return; }
      host.appendChild(chartPanel('Assets per provider', 'real counts', function (box) {
        OSChart.bars(box, r.providers.map(function (p) { return { label: p.name, value: p.assets }; }));
      }));
      host.appendChild(table(['Provider', 'Type', 'Assets', 'Share', 'Risk', 'Signals'], r.providers.map(function (p) {
        return h('tr', {}, [h('td', {}, [p.name]), h('td', {}, [p.type]), h('td', {}, [p.assets]), h('td', {}, [p.share + '%']),
          h('td', {}, [p.risk]), h('td', { class: 'muted small' }, [p.signals])]);
      })));
    }).catch(function (e) { clear(host); host.appendChild(empty(e.message)); });
  }

  // ---- 08 evidence ---------------------------------------------------------
  function loadEvidence(el) {
    if (!need(el)) return;
    el.appendChild(pageHead('EVIDENCE', 'Evidence explorer',
      'Every observation carries a source, timestamp, integrity hash and recorded value. Hashes prove byte integrity, not source authenticity.'));
    var host = h('div'); el.appendChild(host);
    api('/api/report' + q()).then(function (r) {
      clear(host);
      var rows = r.evidence_explorer || [];
      if (!rows.length) { host.appendChild(empty('No evidence recorded.')); return; }
      var input = h('input', { type: 'text', placeholder: 'Filter evidence…', 'aria-label': 'Filter evidence' });
      var list = h('div', { class: 'stack' });
      function draw() {
        clear(list);
        var term = input.value.toLowerCase();
        rows.filter(function (x) { return !term || (x.id + x.source + x.kind + x.target).toLowerCase().indexOf(term) >= 0; })
          .forEach(function (x) {
            list.appendChild(h('details', { class: 'evidence-card' }, [h('summary', {}, [badge(x.status), h('b', { class: 'mono small' }, [x.id]),
              h('span', { class: 'muted small' }, [x.source]), h('span', { class: 'hash' }, [truncate(x.sha256, 14)]),
              badge(x.integrity ? 'ok' : 'review')]),
              h('div', { class: 'kv' }, [h('dt', {}, ['Kind']), h('dd', {}, [x.kind]), h('dt', {}, ['Target']), h('dd', {}, [x.target]),
                h('dt', {}, ['Class']), h('dd', {}, [x.class]), h('dt', {}, ['Confidence']), h('dd', {}, [x.confidence || 'not reported']),
                h('dt', {}, ['Parents']), h('dd', {}, [x.parents || '—'])]),
              h('div', { class: 'raw' }, [x.raw || 'No raw value recorded.'])]));
          });
      }
      input.addEventListener('input', draw);
      host.appendChild(h('div', { class: 'panel' }, [input]));
      host.appendChild(list); draw();
    }).catch(function (e) { clear(host); host.appendChild(empty(e.message)); });
  }

  // ---- 09 timeline ---------------------------------------------------------
  function loadTimeline(el) {
    if (!need(el)) return;
    el.appendChild(pageHead('TIMELINE', 'Investigation chronology',
      'Recorded timestamps only. Discovery, evidence, change and risk events are shown in order.'));
    var host = h('div'); el.appendChild(host);
    api('/api/timeline' + q()).then(function (r) {
      clear(host);
      if (!(r.events || []).length) { host.appendChild(empty('No timeline events recorded.')); return; }
      host.appendChild(h('div', { class: 'panel' }, [h('ol', { class: 'timeline' }, r.events.map(function (t) {
        return h('li', {}, [h('time', {}, [t.time]), h('span', { class: 'tl-cat' }, [t.category]),
          h('span', {}, [t.detail]), t.reference ? h('div', { class: 'muted tiny mono' }, [t.reference]) : null]);
      }))]));
    }).catch(function (e) { clear(host); host.appendChild(empty(e.message)); });
  }

  // ---- 10 global search ----------------------------------------------------
  function loadSearch(el) {
    el.appendChild(pageHead('GLOBAL SEARCH', 'Search across the intelligence graph',
      'Reports, assets, subdomains, providers, findings, evidence, certificates and DNS records.'));
    var input = h('input', { type: 'search', placeholder: 'Search everything…', value: state.searchTerm, 'aria-label': 'Global search query' });
    var host = h('div'); 
    el.appendChild(h('div', { class: 'panel' }, [input])); el.appendChild(host);
    function run() {
      var term = input.value.trim(); if (term.length < 2) { clear(host); host.appendChild(note('Enter at least two characters.')); return; }
      state.searchTerm = term;
      api('/api/search?q=' + encodeURIComponent(term)).then(function (r) {
        clear(host);
        if (!r.total) { host.appendChild(empty('No results for “' + term + '”.')); return; }
        host.appendChild(h('div', { class: 'panel tiny muted' }, [r.total + ' results · ' + Object.keys(r.groups || {}).map(function (k) { return k + ': ' + r.groups[k]; }).join(' · ')]));
        var groups = {};
        r.results.forEach(function (x) { (groups[x.type] = groups[x.type] || []).push(x); });
        Object.keys(groups).sort().forEach(function (type) {
          host.appendChild(sectionLabel(type.toUpperCase(), groups[type].length));
          host.appendChild(table(['Title', 'Detail', 'Target', 'Open'], groups[type].map(function (x) {
            return h('tr', {}, [h('td', {}, [x.title]), h('td', { class: 'muted small' }, [x.subtitle]), h('td', { class: 'mono small' }, [x.domain]),
              h('td', {}, [h('button', { class: 'btn', type: 'button', onclick: function () {
                var m = /domain=([^&]+)&id=([^&#]+)/.exec(x.href || '');
                if (m) { state.domain = decodeURIComponent(m[1]); state.id = decodeURIComponent(m[2]); }
                navigate(type === 'asset' ? 'assets' : type === 'finding' ? 'findings' : 'report', { section: type });
              } }, ['Open →'])])]);
          })));
        });
      }).catch(function (e) { clear(host); host.appendChild(empty(e.message)); });
    }
    input.addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
    if (state.searchTerm) run();
  }

  // ---- 11 exports ----------------------------------------------------------
  function loadExports(el) {
    if (!need(el)) return;
    el.appendChild(pageHead('EXPORT STUDIO', 'Generate intelligence reports',
      'HTML, PDF, CSV, JSON and Markdown exports are written inside OSINTMAP under reports/exports/. Every export carries the export footer.'));
    var format = h('select', { 'aria-label': 'Export format' }, ['html', 'pdf', 'csv', 'json', 'markdown'].map(function (f) { return h('option', { value: f }, [f.toUpperCase()]); }));
    var result = h('div');
    var panel = h('div', { class: 'panel' }, [
      h('div', { class: 'row' }, [h('span', { class: 'muted small' }, ['Target: ' + state.domain]), h('span', { class: 'muted small' }, ['Scan: ' + (state.id || 'latest')])]),
      h('div', { class: 'row' }, [h('span', { class: 'small' }, ['Format: ']), format,
        can('export') ? h('button', { class: 'btn accent', type: 'button', onclick: function () {
          api('/api/export', 'POST', { domain: state.domain, id: state.id, format: format.value }).then(function (r) {
            result.appendChild(h('div', { class: 'panel small' }, [h('b', {}, ['Export ready · ' + r.file]), h('br'),
              h('span', { class: 'muted' }, [r.bytes + ' bytes · ' + r.path]), h('br'), h('a', { href: r.download_url }, ['Download →']),
              h('div', { class: 'tiny muted' }, [r.branding])]));
            toast('Export generated');
          }).catch(function (e) { toast(e.message); });
        } }, ['Generate export']) : note('Read-only profile: exports are disabled.')])
    ]);
    el.appendChild(panel); el.appendChild(result);
    el.appendChild(h('div', { class: 'panel small muted' }, [
      'Exports are defanged and formula-injection safe. Nothing leaves the local workspace.'
    ]));
  }

  // ---- 12 audit ------------------------------------------------------------
  function loadAudit(el) {
    el.appendChild(pageHead('AUDIT TRAIL', 'Recorded platform actions',
      'Append-only log of user, action, timestamp, target and result. Available to Administrator and Auditor profiles.'));
    var host = h('div'); el.appendChild(host);
    if (!can('audit')) { host.appendChild(empty('Your working profile does not include audit access.')); return; }
    api('/api/audit?per_page=200').then(function (r) {
      clear(host);
      if (!(r.items || []).length) { host.appendChild(empty('No actions recorded yet.')); return; }
      host.appendChild(table(['Time', 'User', 'Role', 'Action', 'Target', 'Result', 'Detail'], r.items.map(function (ev) {
        return h('tr', {}, [h('td', { class: 'tiny mono' }, [fmtDate(ev.timestamp)]), h('td', {}, [ev.user]), h('td', {}, [ev.role]),
          h('td', { class: 'mono' }, [ev.action]), h('td', { class: 'mono' }, [ev.target]), h('td', {}, [badge(ev.result)]),
          h('td', { class: 'muted small' }, [ev.detail])]);
      })));
    }).catch(function (e) { clear(host); host.appendChild(empty(e.message)); });
  }

  // ---- 13 plugins ----------------------------------------------------------
  function loadPlugins(el) {
    el.appendChild(pageHead('PLUGINS', 'Capability registry',
      'Built-in modules and any drop-in plugins discovered in the plugins/ directory. Future modules can be added without changing the core platform.'));
    var host = h('div'); el.appendChild(host);
    api('/api/plugins').then(function (r) {
      clear(host);
      host.appendChild(h('div', { class: 'panel' }, [h('div', { class: 'row' }, [badge('hot drop enabled'), h('span', { class: 'muted small' }, ['Directory: ' + r.dir])])]));
      host.appendChild(sectionLabel('Built-in capabilities', (r.builtin || []).length));
      host.appendChild(table(['Module', 'Name', 'Type', 'Status'], (r.builtin || []).map(function (p) {
        return h('tr', {}, [h('td', { class: 'mono' }, [p.id]), h('td', {}, [p.name]), h('td', {}, [p.type]), h('td', {}, [badge(p.status)])]);
      })));
      host.appendChild(sectionLabel('Discovered plugins', (r.plugins || []).length));
      host.appendChild((r.plugins || []).length ? table(['ID', 'Path', 'Status', 'Manifest'], r.plugins.map(function (p) {
        return h('tr', {}, [h('td', { class: 'mono' }, [p.id]), h('td', { class: 'mono' }, [p.path]), h('td', {}, [badge(p.status)]),
          h('td', { class: 'small muted' }, [p.manifest ? JSON.stringify(p.manifest).slice(0, 90) : '—'])]);
      })) : empty('No drop-in plugins found. Add a folder with plugin.json under plugins/.'));
    }).catch(function (e) { clear(host); host.appendChild(empty(e.message)); });
  }

  // ---- 14 settings ---------------------------------------------------------
  function loadSettings(el) {
    el.appendChild(pageHead('SETTINGS', 'Workspace preferences', 'Local appearance, working profile and platform information.'));
    el.appendChild(h('div', { class: 'grid g2' }, [
      h('div', { class: 'panel' }, [h('h3', {}, ['Appearance']), note('Themes are generated from the shared design-token system.'),
        h('div', { class: 'row' }, ['midnight', 'arctic', 'cyber'].map(function (t) {
          return h('button', { class: 'btn ' + (state.theme === t ? 'accent' : ''), type: 'button', onclick: function () { applyTheme(t); loadSettings(el); } }, [t]);
        }))]),
      h('div', { class: 'panel' }, [h('h3', {}, ['Working profile']),
        note('Role: ' + state.role + ' — fixed by local server configuration (ui_role). Browser headers and selectors cannot change it.'),
        note('Grants: ' + (state.perms.join(', ') || 'none'))]),
      h('div', { class: 'panel' }, [h('h3', {}, ['Platform']), kv([
        ['Product', state.product && state.product.name], ['Tagline', state.product && state.product.tagline],
        ['Version', state.product && state.product.version], ['Author', state.product && state.product.author],
        ['GitHub', state.product && state.product.github], ['Website', state.product && state.product.website],
        ['Signature', state.product && state.product.signature]
      ])]),
      h('div', { class: 'panel' }, [h('h3', {}, ['Security posture']),
        note('The service binds to 127.0.0.1 only, validates the Host header, serves a strict Content-Security-Policy and requires a same-origin header for mutations.'),
        note('Indicators are defanged on the server. There are no external fonts, scripts or network calls.')])
    ]));
  }

  // ---- theme / role / boot -------------------------------------------------
  function applyTheme(name) {
    state.theme = name;
    document.getElementById('theme-css').setAttribute('href', '/theme.css?name=' + encodeURIComponent(name));
    document.getElementById('theme').value = name;
    document.getElementById('gate-theme').value = name;
    try { sessionStorage.setItem('osintmap-theme', name); } catch (e) {}
    if (state.constellation) state.constellation.kick();
    if (state.miniConstellation) state.miniConstellation.kick();
  }
  // Identity is reported by the server and is display-only. The previous
  // build let the browser pick its own role, which was privilege escalation.
  function applyIdentity(me) {
    state.role = me.role || 'Viewer';
    state.perms = me.permissions || [];
    document.getElementById('role-chip').textContent = state.role;
    var scanBtn = document.getElementById('new-scan');
    if (scanBtn) scanBtn.hidden = !can('scan');
    var sel = document.getElementById('gate-role');
    if (sel) {
      var canonical = { Administrator: 'Admin', Auditor: 'Investigator' };
      var value = canonical[state.role] || state.role;
      if (!Array.prototype.some.call(sel.options, function (o) { return o.value === value; })) {
        var opt = document.createElement('option'); opt.value = value; opt.textContent = value; sel.add(opt);
      }
      sel.value = value;
    }
  }

  function boot() {
    // static chrome bindings
    document.getElementById('nav').addEventListener('click', function (e) {
      var b = e.target.closest('[data-view]'); if (b) navigate(b.dataset.view);
    });
    document.getElementById('panel-close').addEventListener('click', closePanel);
    document.getElementById('target-picker').addEventListener('click', openTargetModal);
    document.getElementById('new-scan').addEventListener('click', openScanModal);
    document.getElementById('scan-submit').addEventListener('click', startScanFromForm);
    document.getElementById('scan-domain').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') { e.preventDefault(); startScanFromForm(); }
    });
    document.getElementById('mode-toggle').addEventListener('click', function () {
      uiMode = uiMode === 'simple' ? 'advanced' : 'simple';
      try { localStorage.setItem('osintmap-mode', uiMode); } catch (e) {}
      applyMode();
      toast(uiMode === 'simple' ? 'Simple Analyst Mode' : 'Advanced Mode');
    });
    applyMode();
    document.getElementById('about-btn').addEventListener('click', openAbout);
    document.getElementById('role-chip').addEventListener('click', function () {
      toast('Access profile: ' + state.role + ' (set by server configuration)');
    });
    document.getElementById('theme').addEventListener('change', function (e) { applyTheme(e.target.value); });
    document.querySelectorAll('[data-close-modal]').forEach(function (b) {
      b.addEventListener('click', function () { document.getElementById(b.dataset.closeModal).hidden = true; });
    });
    document.querySelectorAll('.modal').forEach(function (m) {
      m.addEventListener('click', function (e) { if (e.target === m) m.hidden = true; });
    });
    document.getElementById('global-search').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') { state.searchTerm = e.target.value; navigate('search'); }
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === '/' && !/input|textarea|select/i.test(document.activeElement.tagName)) {
        e.preventDefault(); document.getElementById('global-search').focus();
      }
      if (e.key === 'Escape') { closePanel(); document.querySelectorAll('.modal').forEach(function (m) { m.hidden = true; }); }
    });

    try { state.theme = sessionStorage.getItem('osintmap-theme') || 'midnight'; } catch (e) {}
    applyTheme(state.theme);

    // deep link
    var params = new URLSearchParams(location.search);
    state.domain = params.get('domain') || null; state.id = params.get('id') || null;
    var hash = (location.hash || '').replace('#', '');
    var bootSection = null;
    var initial = uiMode === 'advanced' ? 'command' : 'v2dashboard';
    if (VIEW_NAMES[hash]) {
      initial = hash;
    } else if (hash.indexOf('report') === 0) {
      initial = 'report';
      bootSection = hash.slice('report-'.length) || null;
      if (bootSection === 'report') bootSection = null;
    }
    state.pendingSection = bootSection;
    // A deep link (?domain=…) is an explicit request to open that workspace,
    // so skip the intro gate. There are no credentials to prompt for locally.
    if (state.domain) {
      document.getElementById('login').hidden = true;
      document.getElementById('app').hidden = false;
    }

    api('/api/me').then(function (me) {
      applyIdentity(me);
      return api('/api/product');
    }).then(function (p) {
      state.product = p;
      document.getElementById('gate-brand').textContent = p.branding.login;
      document.getElementById('about-brand').textContent = p.branding.about;
      document.getElementById('gate-version').textContent = 'v' + p.version;
      var brand = p.name || 'OSINTMAP';
      document.getElementById('gate-title').firstChild.nodeValue = brand.slice(0, 5);
      document.getElementById('gate-title').querySelector('span').textContent = brand.slice(5);
      return api('/api/dashboard');
    }).then(function (d) {
      var st = document.getElementById('rail-status');
      var degraded = d.system_health.status !== 'operational';
      st.textContent = degraded ? 'SYSTEM DEGRADED' : 'SYSTEM ONLINE';
      document.querySelector('.health-dot').classList.toggle('degraded', degraded);
      document.getElementById('rail-detail').textContent = d.kpis.targets + ' targets · ' + d.kpis.assets + ' assets';
      navigate(initial, { section: bootSection });
    }).catch(function (e) {
      document.getElementById('rail-detail').textContent = 'Local workspace';
      navigate(initial, { section: bootSection });
    });

    document.getElementById('gate-enter').addEventListener('click', function () {
      applyTheme(document.getElementById('gate-theme').value);
      document.getElementById('login').hidden = true;
      document.getElementById('app').hidden = false;
      navigate(uiMode === 'advanced' ? (state.domain ? 'report' : 'command') : 'v2dashboard');
    });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
})();
