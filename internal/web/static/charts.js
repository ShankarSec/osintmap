// OSINTMAP custom visualization system.
// Charts are built as SVG from numeric observations only. No chart library,
// no external assets, no markup injection: text is always set as text nodes.
'use strict';
(function () {
  var NS = 'http://www.w3.org/2000/svg';

  function tok(name, fallback) {
    var v = getComputedStyle(document.documentElement).getPropertyValue(name);
    return (v && v.trim()) ? v.trim() : fallback;
  }
  function colors() {
    return [tok('--chart-1', '#4d9fff'), tok('--chart-2', '#2dd4bf'), tok('--chart-3', '#6ba8ff'),
      tok('--chart-4', '#e3a844'), tok('--chart-5', '#a78bfa')];
  }
  function el(tag, attrs, text) {
    var e = document.createElementNS(NS, tag);
    Object.keys(attrs || {}).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    if (text != null) e.textContent = String(text);
    return e;
  }
  function make(w, h, label) {
    var s = el('svg', { class: 'chart-svg', viewBox: '0 0 ' + w + ' ' + h, role: 'img', 'aria-label': label || 'chart' });
    s.setAttribute('preserveAspectRatio', 'xMidYMid meet');
    return s;
  }
  function escBox(host) { while (host.firstChild) host.removeChild(host.firstChild); }

  // Risk radar: six axes, values 0..100, derived from finding categories.
  function radar(host, data) {
    escBox(host);
    if (!data || !data.length) { host.appendChild(document.createTextNode('Not available in this investigation.')); return; }
    var n = data.length, w = 420, h = 320, cx = 210, cy = 158, R = 112;
    var s = make(w, h, 'Risk radar');
    var grid = tok('--border', '#243450');
    [0.25, 0.5, 0.75, 1].forEach(function (f) {
      var pts = [];
      for (var i = 0; i < n; i++) {
        var a = -Math.PI / 2 + i * 2 * Math.PI / n;
        pts.push((cx + Math.cos(a) * R * f).toFixed(1) + ',' + (cy + Math.sin(a) * R * f).toFixed(1));
      }
      s.appendChild(el('polygon', { points: pts.join(' '), fill: 'none', stroke: grid, 'stroke-width': 1 }));
    });
    for (var i = 0; i < n; i++) {
      var a = -Math.PI / 2 + i * 2 * Math.PI / n;
      s.appendChild(el('line', { x1: cx, y1: cy, x2: cx + Math.cos(a) * R, y2: cy + Math.sin(a) * R, stroke: grid, 'stroke-width': 1 }));
      var lx = cx + Math.cos(a) * (R + 24), ly = cy + Math.sin(a) * (R + 20);
      var anchor = Math.abs(Math.cos(a)) < 0.3 ? 'middle' : (Math.cos(a) > 0 ? 'start' : 'end');
      s.appendChild(el('text', { x: lx, y: ly, 'text-anchor': anchor, class: 'chart-label' }, data[i].label));
    }
    var acc = tok('--accent', '#4d9fff'), acc2 = tok('--accent-2', '#2dd4bf');
    var poly = [], pts = [];
    for (var j = 0; j < n; j++) {
      var ang = -Math.PI / 2 + j * 2 * Math.PI / n, v = Math.max(0, Math.min(100, data[j].value || 0)) / 100;
      pts.push((cx + Math.cos(ang) * R * v).toFixed(1) + ',' + (cy + Math.sin(ang) * R * v).toFixed(1));
      poly.push([cx + Math.cos(ang) * R * v, cy + Math.sin(ang) * R * v]);
    }
    s.appendChild(el('polygon', { points: pts.join(' '), fill: acc, 'fill-opacity': .18, stroke: acc, 'stroke-width': 2 }));
    poly.forEach(function (p) {
      s.appendChild(el('circle', { cx: p[0].toFixed(1), cy: p[1].toFixed(1), r: 3.5, fill: acc2, stroke: acc, 'stroke-width': 1.5 }));
    });
    host.appendChild(s);
  }

  // Risk ring: circular gauge with score in the middle.
  function ring(host, score, level) {
    escBox(host);
    var v = Math.max(0, Math.min(100, score || 0));
    var w = 180, h = 180, cx = 90, cy = 90, r = 66, circ = 2 * Math.PI * r;
    var s = make(w, h, 'Risk score ' + v + ' of 100');
    var track = tok('--border', '#243450');
    var col = v >= 70 ? tok('--danger', '#ef6b73') : v >= 40 ? tok('--warning', '#e3a844') : tok('--success', '#3ecf8e');
    s.appendChild(el('circle', { cx: cx, cy: cy, r: r, fill: 'none', stroke: track, 'stroke-width': 11 }));
    var arc = el('circle', { cx: cx, cy: cy, r: r, fill: 'none', stroke: col, 'stroke-width': 11,
      'stroke-linecap': 'round', 'stroke-dasharray': (circ * v / 100).toFixed(1) + ' ' + circ.toFixed(1),
      transform: 'rotate(-90 ' + cx + ' ' + cy + ')' });
    s.appendChild(arc);
    s.appendChild(el('text', { x: cx, y: cy + 2, 'text-anchor': 'middle', fill: tok('--text', '#e2ecf7'),
      'font-size': 34, 'font-family': 'ui-monospace, monospace', 'font-weight': 700 }, v));
    s.appendChild(el('text', { x: cx, y: cy + 24, 'text-anchor': 'middle', fill: tok('--muted', '#93a4bd'),
      'font-size': 10, 'font-family': 'system-ui' }, String(level || '').toUpperCase()));
    host.appendChild(s);
  }

  // Horizontal bars with real counts.
  function bars(host, data, opts) {
    escBox(host);
    opts = opts || {};
    if (!data || !data.length) { host.appendChild(document.createTextNode('Not available in this investigation.')); return; }
    var C = colors(), rowH = 30, w = 520, h = 30 + data.length * rowH;
    var s = make(w, h, opts.label || 'Distribution');
    var max = 1;
    data.forEach(function (d) { if (d.value > max) max = d.value; });
    data.forEach(function (d, i) {
      var y = 8 + i * rowH, bw = Math.max(2, d.value / max * 320);
      var color = C[(typeof d.color === 'number' ? d.color : i + 1) % C.length];
      s.appendChild(el('text', { x: 175, y: y + 15, 'text-anchor': 'end', class: 'chart-label' }, truncate(d.label, 26)));
      s.appendChild(el('rect', { x: 185, y: y + 3, width: bw.toFixed(1), height: 16, rx: 3, fill: color, 'fill-opacity': .85 }));
      s.appendChild(el('text', { x: 185 + bw + 7, y: y + 15, class: 'chart-value' }, d.value));
    });
    host.appendChild(s);
  }

  // Area/line trend from a series of {label, value}.
  function area(host, series, opts) {
    escBox(host);
    opts = opts || {};
    if (!series || !series.length) { host.appendChild(document.createTextNode('Not available in this investigation.')); return; }
    var w = 640, h = 230, pad = 34, acc = tok('--accent', '#4d9fff'), acc2 = tok('--accent-2', '#2dd4bf');
    var s = make(w, h, opts.label || 'Trend');
    var max = 1;
    series.forEach(function (p) { if (p.value > max) max = p.value; });
    var step = series.length > 1 ? (w - pad * 2) / (series.length - 1) : 0;
    function Y(v) { return h - 40 - (v / max) * (h - 70); }
    [0, .5, 1].forEach(function (f) {
      s.appendChild(el('line', { x1: pad, y1: Y(max * f), x2: w - pad, y2: Y(max * f),
        stroke: tok('--border', '#243450'), 'stroke-width': 1, 'stroke-dasharray': '3 4' }));
    });
    var pts = series.map(function (p, i) { return [pad + i * step, Y(p.value)]; });
    var line = pts.map(function (p) { return p[0].toFixed(1) + ',' + p[1].toFixed(1); }).join(' ');
    var base = (h - 40).toFixed(1);
    s.appendChild(el('polygon', { points: pad + ',' + base + ' ' + line + ' ' + (w - pad) + ',' + base,
      fill: acc, 'fill-opacity': .16 }));
    s.appendChild(el('polyline', { points: line, fill: 'none', stroke: acc, 'stroke-width': 2.5, 'stroke-linejoin': 'round' }));
    pts.forEach(function (p, i) {
      s.appendChild(el('circle', { cx: p[0].toFixed(1), cy: p[1].toFixed(1), r: 3.2, fill: acc2 }));
      if (i === 0 || i === pts.length - 1 || pts.length < 8) {
        s.appendChild(el('text', { x: p[0].toFixed(1), y: h - 18, 'text-anchor': 'middle', class: 'chart-label' }, truncate(series[i].label, 10)));
      }
    });
    host.appendChild(s);
  }

  // Grouped bars: {label, high, medium, low}.
  function grouped(host, series) {
    escBox(host);
    if (!series || !series.length) { host.appendChild(document.createTextNode('Not available in this investigation.')); return; }
    var C = [tok('--danger', '#ef6b73'), tok('--warning', '#e3a844'), tok('--chart-3', '#6ba8ff')];
    var w = 520, h = 210, pad = 34, max = 1;
    series.forEach(function (p) { max = Math.max(max, p.high || 0, p.medium || 0, p.low || 0); });
    var s = make(w, h, 'Threat distribution');
    var groupW = (w - pad * 2) / series.length;
    series.forEach(function (p, i) {
      var vals = [p.high || 0, p.medium || 0, p.low || 0];
      var bx = pad + i * groupW + groupW * .18;
      vals.forEach(function (v, j) {
        var bh = (v / max) * (h - 70);
        s.appendChild(el('rect', { x: bx + j * (groupW * .22), y: h - 40 - bh, width: Math.max(2, groupW * .18),
          height: bh, rx: 2, fill: C[j] }));
      });
      s.appendChild(el('text', { x: bx + groupW * .33, y: h - 18, 'text-anchor': 'middle', class: 'chart-label' }, truncate(p.label, 12)));
    });
    host.appendChild(s);
  }

  function truncate(s, n) { s = String(s); return s.length > n ? s.slice(0, n - 1) + '…' : s; }

  window.OSChart = { radar: radar, ring: ring, bars: bars, area: area, grouped: grouped, token: tok, ns: NS };
})();
