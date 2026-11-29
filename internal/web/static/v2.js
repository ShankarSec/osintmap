/* OSINTMAP v2 workspace views.
 * Offline-only: no CDN, no external assets, no HTML injection. All nodes are built
 * with createElement/createElementNS and all text with textContent.
 */
(function () {
  'use strict';
  var NS = 'http://www.w3.org/2000/svg';

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function svg(tag, attrs) {
    var n = document.createElementNS(NS, tag);
    if (attrs) Object.keys(attrs).forEach(function (k) { n.setAttribute(k, String(attrs[k])); });
    return n;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function txt(v) { return v === undefined || v === null ? '' : String(v); }
  function num(v) { var n = Number(v); return isFinite(n) ? n : 0; }

  function api(path) {
    return fetch('/api/v2/' + path, { headers: { 'Accept': 'application/json' } })
      .then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
      .then(function (j) {
        var data = Array.isArray(j.data) ? j.data : [];
        // Keep pagination metadata on the array so tables can state exactly
        // how many records exist instead of silently truncating.
        if (j.meta) {
          data.meta = j.meta;
          data.truncated = typeof j.meta.total === 'number' && j.meta.total > data.length;
        }
        return data;
      });
  }

  function heading(host, title, sub) {
    var h = el('div', 'v2-head');
    h.appendChild(el('h2', 'v2-title', title));
    if (sub) h.appendChild(el('p', 'v2-sub', sub));
    host.appendChild(h);
  }
  function table(host, rows, cols, onRow) {
    if (!rows.length) { host.appendChild(el('p', 'v2-empty', 'No records in this workspace yet.')); return; }
    var t = el('table', 'v2-table');
    var thead = el('thead'), hr = el('tr');
    cols.forEach(function (c) { hr.appendChild(el('th', null, c.label)); });
    thead.appendChild(hr); t.appendChild(thead);
    var tb = el('tbody');
    rows.forEach(function (row) {
      var tr = el('tr');
      cols.forEach(function (c) {
        var td = el('td', null, txt(row[c.key]));
        tr.appendChild(td);
      });
      if (onRow) onRow(tr, row);
      tb.appendChild(tr);
    });
    t.appendChild(tb); host.appendChild(t);
    if (rows.meta && typeof rows.meta.total === 'number') {
      var note = rows.truncated
        ? 'Showing ' + rows.length + ' of ' + rows.meta.total + ' records (page ' + rows.meta.page + ' of ' + rows.meta.pages + ').'
        : 'Showing all ' + rows.meta.total + ' records.';
      host.appendChild(el('p', 'v2-sub', note));
    }
  }
  function summary(host, items) {
    var box = el('div', 'v2-cards');
    items.forEach(function (it) {
      var c = el('div', 'v2-card');
      c.appendChild(el('span', 'v2-card-label', it.label));
      c.appendChild(el('strong', 'v2-card-value', it.value));
      box.appendChild(c);
    });
    host.appendChild(box);
  }
  function fail(host, err) { host.appendChild(el('p', 'v2-error', 'Could not load v2 data: ' + err.message)); }

  function renderDashboard(host) {
    heading(host, 'Workspace overview', 'Live totals from every stored investigation, not just a versioned read-only shell.');
    // Every call is soft-failing: a role without one permission still sees the
    // rest of the workspace instead of an empty error page.
    function soft(p, fallback) { return p.catch(function () { return fallback; }); }
    function json(path) {
      return fetch(path, { headers: { 'Accept': 'application/json' } })
        .then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); });
    }
    Promise.all([
      soft(json('/api/dashboard'), {}),
      soft(json('/api/v2/health'), null),
      soft(api('cases'), []),
      soft(api('campaigns'), [])
    ]).then(function (r) {
      var d = r[0] || {};
      var k = d.kpis || {};
      var status = r[1] && r[1].data ? r[1].data.status : 'unavailable';
      summary(host, [
        { label: 'Targets', value: num(k.targets) },
        { label: 'Assets', value: num(k.assets) },
        { label: 'Findings', value: num(k.findings) },
        { label: 'High severity', value: num(k.high_risk) },
        { label: 'Evidence', value: num(k.evidence) },
        { label: 'Avg risk', value: num(k.average_risk) },
        { label: 'Reports', value: num(k.reports) },
        { label: 'API status', value: status }
      ]);
      host.appendChild(el('p', 'v2-sub', 'Cases: ' + r[2].length + ' · Campaigns: ' + r[3].length +
        ' · Start a passive scan with the New scan button in the toolbar.'));

      heading(host, 'Highest risk targets', 'Risk is an explainable heuristic, not a verdict.');
      table(host, (d.highest_risk_targets || []).map(function (t) {
        return { target: txt(t.domain), risk: num(t.risk), level: txt(t.level),
          assets: num(t.assets), findings: num(t.findings) };
      }), [
        { key: 'target', label: 'Target' }, { key: 'risk', label: 'Risk' },
        { key: 'level', label: 'Level' }, { key: 'assets', label: 'Assets' },
        { key: 'findings', label: 'Findings' }
      ]);

      heading(host, 'Recent findings', 'The same findings the CLI reports, with severity and confidence.');
      table(host, (d.active_findings || []).slice(0, 25).map(function (f) {
        return { severity: txt(f.severity), title: txt(f.title), asset: txt(f.asset),
          confidence: txt(f.confidence || 'not reported') };
      }), [
        { key: 'severity', label: 'Severity' }, { key: 'title', label: 'Finding' },
        { key: 'asset', label: 'Asset' }, { key: 'confidence', label: 'Confidence' }
      ]);
    }).catch(function (e) { fail(host, e); });
  }
  function renderInvestigations(host) {
    heading(host, 'Investigations', 'Cross-case correlations from the correlation engine.');
    api('correlation').then(function (rows) {
      table(host, rows, [
        { key: 'id', label: 'Finding' }, { key: 'rule', label: 'Rule' },
        { key: 'severity', label: 'Severity' }, { key: 'confidence', label: 'Confidence' },
        { key: 'title', label: 'Title' }, { key: 'case_id', label: 'Case' }
      ]);
    }).catch(function (e) { fail(host, e); });
  }
  function renderCases(host) {
    heading(host, 'Case overview', 'State changes and workflow history are managed by the osintmap case CLI.');
    var filter = el('input', 'v2-input'); filter.setAttribute('placeholder', 'Filter by case or state');
    host.appendChild(filter);
    api('cases').then(function (rows) {
      var draw = function () {
        var q = filter.value.toLowerCase();
        var host2 = host;
        while (host2.lastChild && host2.lastChild !== filter) host2.removeChild(host2.lastChild);
        table(host2, rows.filter(function (r) { return JSON.stringify(r).toLowerCase().indexOf(q) >= 0; }), [
          { key: 'case_id', label: 'Case' }, { key: 'risk', label: 'Risk' },
          { key: 'level', label: 'Level' }, { key: 'findings', label: 'Findings' },
          { key: 'time', label: 'Updated' }
        ]);
      };
      filter.addEventListener('input', draw); draw();
    }).catch(function (e) { fail(host, e); });
  }
  function renderSimple(title, path, cols, sub) {
    return function (host) {
      heading(host, title, sub);
      api(path).then(function (rows) { table(host, rows, cols); }).catch(function (e) { fail(host, e); });
    };
  }

  // ---- Sprint 12: correlation graph -----------------------------------------
  function renderGraph(host) {
    heading(host, 'Correlation Graph', 'Zoom, filter, expand/collapse and relationship details.');
    var controls = el('div', 'v2-controls');
    var filter = el('input', 'v2-input'); filter.setAttribute('placeholder', 'Filter entities');
    var zoomIn = el('button', 'v2-btn', '+');
    var zoomOut = el('button', 'v2-btn', '-');
    var collapse = el('button', 'v2-btn', 'Collapse');
    var timeline = el('input', 'v2-range'); timeline.type = 'range';
    timeline.min = '0'; timeline.max = '100'; timeline.value = '100';
    var detail = el('div', 'v2-detail', 'Select a node or edge to inspect its evidence.');
    controls.appendChild(filter); controls.appendChild(zoomIn);
    controls.appendChild(zoomOut); controls.appendChild(collapse);
    controls.appendChild(el('span', 'v2-sub', 'Node limit')); controls.appendChild(timeline);
    host.appendChild(controls);
    var wrap = el('div', 'v2-graph');
    var canvas = svg('svg', { viewBox: '0 0 800 420', 'aria-label': 'Correlation graph' });
    wrap.appendChild(canvas); host.appendChild(wrap); host.appendChild(detail);
    var scale = 1, collapsed = false;
    api('correlation').then(function (rows) {
      var nodes = {}, links = [];
      rows.forEach(function (r, i) {
        var from = txt(r.id || r.case_id || ('node-' + i));
        var to = txt(r.rule || 'related');
        nodes[from] = true; nodes[to] = true;
        links.push({ from: from, to: to, label: txt(r.title) });
      });
      var keys = Object.keys(nodes).slice(0, 40);
      var draw = function () {
        while (canvas.firstChild) canvas.removeChild(canvas.firstChild);
        var q = filter.value.toLowerCase();
        var visible = keys.filter(function (k) { return !q || k.toLowerCase().indexOf(q) >= 0; });
        if (collapsed) visible = visible.slice(0, 8);
        var shown = Math.max(1, Math.round(visible.length * num(timeline.value) / 100));
        visible = visible.slice(0, shown);
        var pos = {};
        visible.forEach(function (k, i) {
          pos[k] = { x: 90 + (i % 6) * 115 * scale, y: 70 + Math.floor(i / 6) * 95 * scale };
        });
        links.forEach(function (l) {
          if (!pos[l.from] || !pos[l.to]) return;
          var line = svg('line', { x1: pos[l.from].x, y1: pos[l.from].y, x2: pos[l.to].x, y2: pos[l.to].y,
            'class': 'v2-edge', 'stroke-width': 1 });
          line.appendChild(svg('title', null)); line.lastChild.textContent = l.label;
          line.addEventListener('click', function () { detail.textContent = l.from + ' -> ' + l.to + ': ' + l.label; });
          canvas.appendChild(line);
        });
        visible.forEach(function (k) {
          var g = svg('g');
          var circle = svg('circle', { cx: pos[k].x, cy: pos[k].y, r: 7, 'class': 'v2-node' });
          var label = svg('text', { x: pos[k].x + 10, y: pos[k].y + 4, 'class': 'v2-label', 'font-size': 11 });
          label.textContent = k;
          g.appendChild(circle); g.appendChild(label);
          g.addEventListener('click', function () { detail.textContent = 'Entity: ' + k; });
          canvas.appendChild(g);
        });
      };
      filter.addEventListener('input', draw);
      timeline.addEventListener('input', draw);
      zoomIn.addEventListener('click', function () { scale = Math.min(2, scale + 0.15); draw(); });
      zoomOut.addEventListener('click', function () { scale = Math.max(0.5, scale - 0.15); draw(); });
      collapse.addEventListener('click', function () { collapsed = !collapsed; collapse.textContent = collapsed ? 'Expand' : 'Collapse'; draw(); });
      draw();
    }).catch(function (e) { fail(host, e); });
  }

  // ---- Sprint 13: MITRE center ----------------------------------------------
  function renderMITRE(host) {
    heading(host, 'MITRE Center', 'Framework technique references and campaign/case mapping (indicative only; no heatmap).');
    api('mitre').then(function (rows) {
      var coverage = el('div', 'v2-cards');
      var tactics = {}, ids = {};
      rows.forEach(function (r) { tactics[r.framework || 'ATT&CK'] = true; ids[r.id] = true; });
      coverage.appendChild(el('span', 'v2-card-label', 'Techniques observed: ' + Object.keys(ids).length));
      host.appendChild(coverage);
      table(host, rows, [
        { key: 'id', label: 'Technique' }, { key: 'name', label: 'Name' },
        { key: 'framework', label: 'Framework' }, { key: 'category', label: 'Category' },
        { key: 'risk', label: 'Risk' }
      ]);
    }).catch(function (e) { fail(host, e); });
  }

  // ---- Sprint 14: evidence center -------------------------------------------
  function renderEvidence(host) {
    heading(host, 'Evidence Vault', 'Custody chain, artifacts, verification, integrity and evidence timeline.');
    api('evidence').then(function (rows) {
      summary(host, [
        { label: 'Artifacts', value: rows.length },
        { label: 'Cases', value: Object.keys(rows.reduce(function (a, r) { a[r.case_id] = 1; return a; }, {})).length }
      ]);
      table(host, rows, [
        { key: 'id', label: 'Artifact' }, { key: 'case_id', label: 'Case' },
        { key: 'kind', label: 'Kind' }, { key: 'source', label: 'Source' },
        { key: 'status', label: 'Status' }, { key: 'sha256', label: 'SHA-256' },
        { key: 'time', label: 'Collected' }
      ]);
      // No fake verification button: integrity is verified by the CLI.
      var note = el('p', 'v2-sub', 'Verify integrity with: osintmap verify <case-folder>');
      host.appendChild(note);
    }).catch(function (e) { fail(host, e); });
  }

  // ---- Sprint 23: mission-first screens -----------------------------------
  function downloadJSON(name, value) {
    var blob = new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' });
    var url = URL.createObjectURL(blob);
    var a = el('a', 'v2-btn', 'Export JSON');
    a.setAttribute('href', url);
    a.setAttribute('download', name);
    // The anchor must be attached before click() in all browsers, and the
    // blob URL must survive until the download has been scheduled.
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function renderIPAnalysis(host) {
    heading(host, 'IP Analysis', 'Search persisted IP investigations. Facts and provider reports are shown separately.');
    var filter = el('input', 'v2-input');
    filter.setAttribute('placeholder', 'Search IP, ASN, country or report ID');
    var exportBtn = el('button', 'v2-btn', 'Export JSON');
    host.appendChild(filter); host.appendChild(exportBtn);
    var body = el('div', 'v2-body'); host.appendChild(body);
    var rows = [];
    var shownRows = [];
    function draw() {
      clear(body);
      var q = filter.value.toLowerCase();
      var shown = rows.filter(function (r) { return JSON.stringify(r).toLowerCase().indexOf(q) >= 0; });
      shownRows = shown;
      summary(body, [
        { label: 'IP records', value: rows.length },
        { label: 'Shown', value: shown.length }
      ]);
      table(body, shown, [
        { key: 'ip', label: 'IP' }, { key: 'risk', label: 'Risk' },
        { key: 'reputation', label: 'Reputation' }, { key: 'geolocation', label: 'Geolocation' },
        { key: 'asn', label: 'ASN' }, { key: 'whois', label: 'WHOIS / network' },
        { key: 'threat', label: 'Threat intel' }, { key: 'time', label: 'Collected' }
      ], function (tr, row) { tr.title = txt(row.report_id); });
    }
    exportBtn.addEventListener('click', function () { downloadJSON('ip-analysis.json', shownRows); });
    filter.addEventListener('input', draw);
    api('ips').then(function (r) { rows = r; draw(); }).catch(function (e) { fail(body, e); });
  }

  function renderUnifiedEmail(host) {
    heading(host, 'Analyze Email', 'One results screen: verdict, authentication, indicators and recommendations.');
    var picker = el('select', 'v2-input');
    var detail = el('div', 'v2-body');
    host.appendChild(picker); host.appendChild(detail);
    var emails = [], auth = [], iocs = [];
    function field(label, value) {
      var row = el('div', 'v2-kv');
      row.appendChild(el('strong', null, label + ': '));
      row.appendChild(el('span', null, txt(value)));
      return row;
    }
    function section(title, lines) {
      var box = el('div', 'v2-section');
      box.appendChild(el('h3', 'v2-title', title));
      lines.forEach(function (line) { box.appendChild(line); });
      return box;
    }
    function draw() {
      clear(detail);
      var id = picker.value;
      var e = null, a = null;
      for (var i = 0; i < emails.length; i++) if (emails[i].id === id) e = emails[i];
      for (var j = 0; j < auth.length; j++) if (auth[j].id === id + '-auth') a = auth[j];
      if (!e) { detail.appendChild(el('p', 'v2-empty', 'No message selected.')); return; }
      detail.appendChild(section('Summary', [
        field('Subject', e.subject), field('Verdict', e.verdict),
        field('Risk', e.risk), field('Analysed', e.time)
      ]));
      detail.appendChild(section('Authentication', [
        field('SPF', a ? a.spf : 'not recorded'),
        field('DKIM', a ? a.dkim : 'not recorded'),
        field('DMARC', a ? a.dmarc : 'not recorded')
      ]));
      var mine = iocs.filter(function (x) { return x.case_id === e.case_id; });
      detail.appendChild(section('IOCs', [
        field('Indicators', mine.length),
        field('URLs', mine.filter(function (x) { return x.type === 'url'; }).length)
      ]));
      table(detail, mine.slice(0, 100), [
        { key: 'type', label: 'Type' }, { key: 'value', label: 'Indicator' }, { key: 'hash', label: 'Hash' }
      ]);
      detail.appendChild(section('Attachments', [el('p', 'v2-sub', 'Attachment metadata is available in the full report export.')]));
      detail.appendChild(section('Recommendations', [
        el('p', 'v2-sub', 'Verify the sender out of band. Do not follow links or open attachments from this message.')
      ]));
      var exp = el('button', 'v2-btn', 'Export JSON');
      exp.addEventListener('click', function () { downloadJSON('email-' + id + '.json', { email: e, authentication: a, indicators: mine }); });
      detail.appendChild(exp);
    }
    Promise.all([api('emails'), api('authentication'), api('iocs')]).then(function (r) {
      emails = r[0]; auth = r[1]; iocs = r[2];
      emails.forEach(function (e) {
        var o = el('option', null, txt(e.subject || e.id));
        o.setAttribute('value', txt(e.id)); picker.appendChild(o);
      });
      if (emails.truncated) {
        picker.appendChild(el('option', null, 'Showing first ' + emails.length + ' of ' + emails.meta.total + ' messages; use the API for the rest'));
      }
      picker.addEventListener('change', draw);
      draw();
    }).catch(function (e) { fail(detail, e); });
  }

  var loaders = {
    v2ips: renderIPAnalysis,
    v2email: renderUnifiedEmail,
    v2dashboard: renderDashboard,
    v2investigations: renderInvestigations,
    v2cases: renderCases,
    v2emails: renderSimple('Email Analysis', 'emails', [
      { key: 'id', label: 'ID' }, { key: 'subject', label: 'Subject' },
      { key: 'verdict', label: 'Verdict' }, { key: 'risk', label: 'Risk' }, { key: 'time', label: 'Time' }
    ], 'Analysed messages and their verdicts.'),
    v2auth: renderSimple('Authentication', 'authentication', [
      { key: 'id', label: 'Email' }, { key: 'spf', label: 'SPF' },
      { key: 'dkim', label: 'DKIM' }, { key: 'dmarc', label: 'DMARC' }, { key: 'risk', label: 'Risk' }
    ], 'Independent SPF/DMARC results where available.'),
    v2iocs: renderSimple('IOC Explorer', 'iocs', [
      { key: 'type', label: 'Type' }, { key: 'value', label: 'Indicator' },
      { key: 'hash', label: 'Hash' }, { key: 'case_id', label: 'Case' }
    ], 'Defanged indicators from message analysis.'),
    v2campaigns: renderSimple('Campaign Center', 'campaigns', [
      { key: 'id', label: 'Campaign' }, { key: 'name', label: 'Name' },
      { key: 'size', label: 'Size' }, { key: 'risk', label: 'Risk' }
    ], 'Deterministic campaign clusters.'),
    v2graph: renderGraph,
    v2mitre: renderMITRE,
    v2evidence: renderEvidence,
    v2reports: renderSimple('Reports', 'reports', [
      { key: 'id', label: 'Report' }, { key: 'title', label: 'Title' },
      { key: 'target', label: 'Target' }, { key: 'timestamp', label: 'Generated' }
    ], 'Registered investigation reports.')
  };

  window.V2 = {
    views: Object.keys(loaders),
    render: function (name, host) {
      clear(host);
      if (loaders[name]) loaders[name](host);
      else host.appendChild(el('p', 'v2-error', 'Unknown v2 view: ' + name));
    }
  };
})();
