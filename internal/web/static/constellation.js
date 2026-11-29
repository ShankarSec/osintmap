/* ==========================================================================
   ATTACK SURFACE CONSTELLATION — OSINTMAP's signature visual.
   An animated, zoomable, theme-aware relationship field. Core target sits at
   the centre; assets orbit it; network, infrastructure and threat nodes form
   outer bands. Every colour is read from the live theme tokens on each draw.
   No dependencies. Reduced-motion is respected.
   ========================================================================== */
'use strict';
(function () {
  function tok(name, fallback) {
    var v = getComputedStyle(document.documentElement).getPropertyValue(name);
    return (v && v.trim()) ? v.trim() : fallback;
  }
  function riskColor(r) {
    if (r >= 70) return tok('--danger', '#ef6b73');
    if (r >= 40) return tok('--warning', '#e3a844');
    if (r >= 15) return tok('--chart-4', '#e3a844');
    return tok('--success', '#3ecf8e');
  }
  var RING = { core: 0, asset: 135, network: 225, infrastructure: 285, threat: 330, external: 250, other: 300 };
  var SHAPE = { domain: 'star', host: 'circle', ip: 'square', cname: 'ring', ns: 'hex', mx: 'hex', service: 'hex', lookalike: 'triangle' };

  function Constellation(canvas, tip, onSelect) {
    this.c = canvas; this.ctx = canvas.getContext('2d'); this.tip = tip; this.onSelect = onSelect || function () {};
    this.nodes = []; this.links = []; this.byId = {};
    this.scale = 1; this.ox = 0; this.oy = 0; this.drag = null; this.hover = null; this.selected = null;
    this.query = ''; this.minRisk = 0; this.group = 'all'; this.alpha = 1; this.raf = 0; this.tickN = 0;
    this.motion = !window.matchMedia || !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    this.stars = [];
    var g = this;
    canvas.addEventListener('mousedown', function (e) { g.down(e); });
    canvas.addEventListener('click', function (e) { g.click(e); });
    window.addEventListener('mousemove', function (e) { g.move(e); });
    window.addEventListener('mouseup', function () { if (g.drag) { g.drag = null; g.c.style.cursor = 'grab'; g.kick(); } });
    canvas.addEventListener('wheel', function (e) { e.preventDefault(); g.zoomAt(e, e.deltaY < 0 ? 1.14 : 1 / 1.14); }, { passive: false });
    window.addEventListener('resize', function () { g.resize(); });
    this.seedStars();
    this.resize();
  }

  Constellation.prototype.seedStars = function () {
    var seed = 7;
    function rnd() { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff; }
    for (var i = 0; i < 110; i++) this.stars.push({ x: rnd(), y: rnd(), r: rnd() * 1.2 + .2, a: rnd() * .5 + .1 });
  };

  Constellation.prototype.resize = function () {
    var r = this.c.getBoundingClientRect(), d = window.devicePixelRatio || 1;
    this.w = Math.max(1, r.width); this.h = Math.max(1, r.height);
    this.c.width = Math.max(1, r.width * d); this.c.height = Math.max(1, r.height * d);
    this.ctx.setTransform(d, 0, 0, d, 0, 0);
    this.kick();
  };

  Constellation.prototype.set = function (data) {
    var nodes = data.nodes || [], links = data.links || [], self = this, n = nodes.length;
    this.byId = {};
    this.nodes = nodes.map(function (d, i) {
      var ring = RING[d.group] != null ? RING[d.group] : RING.other;
      var a = (i / Math.max(1, n)) * Math.PI * 2 + (ring ? ring * .01 : 0);
      var o = {
        id: d.id, label: d.label || d.id, type: d.type || 'host', risk: d.risk || 0,
        alive: d.alive !== false, provider: d.provider || '', group: d.group || 'other',
        x: self.w / 2 + Math.cos(a) * (ring * .45 + 30), y: self.h / 2 + Math.sin(a) * (ring * .45 + 30),
        vx: 0, vy: 0, deg: 0, ring: ring, phase: i * 1.7, pulse: 0
      };
      self.byId[o.id] = o; return o;
    });
    this.links = links.map(function (e) {
      var a = self.byId[e.source], b = self.byId[e.target];
      if (a) a.deg++; if (b) b.deg++;
      return { a: a, b: b, rel: e.rel || '', weight: e.weight || 1 };
    }).filter(function (e) { return e.a && e.b; });
    this.scale = 1; this.ox = 0; this.oy = 0; this.selected = null; this.alpha = 1; this.pendingFit = true;
    this.kick();
  };

  Constellation.prototype.visible = function (n) {
    if (this.group !== 'all' && n.group !== this.group) return false;
    if (n.risk < this.minRisk && n.group !== 'core') return false;
    if (this.query && n.label.toLowerCase().indexOf(this.query) < 0 && n.group !== 'core') return false;
    return true;
  };
  Constellation.prototype.radius = function (n) {
    var base = n.group === 'core' ? 16 : 5 + Math.min(9, Math.sqrt(n.deg + 1) * 2.2);
    return base + (n.risk >= 70 ? 2 : 0);
  };
  Constellation.prototype.kick = function () {
    if (this.dead) return;
    if (!this.raf) { var g = this; this.raf = requestAnimationFrame(function () { g.raf = 0; g.tick(); }); }
  };

  Constellation.prototype.destroy = function () {
    this.dead = true;
    if (this.raf) cancelAnimationFrame(this.raf);
    this.raf = 0; this.nodes = []; this.links = [];
  };

  Constellation.prototype.tick = function () {
    if (this.dead) return;
    var N = this.nodes, i, j, a, b, dx, dy, d2, d, f;
    if (this.alpha > 0.015 || this.motion) {
      var stride = N.length > 420 ? Math.ceil(N.length / 260) : 1;
      if (this.alpha > 0.015) {
        for (i = 0; i < N.length; i++) {
          a = N[i];
          for (j = (i + 1) % stride; j < N.length; j += stride) {
            if (i === j) continue; b = N[j];
            dx = a.x - b.x; dy = a.y - b.y; d2 = dx * dx + dy * dy + .01;
            if (d2 > 120000) continue;
            f = (2600 * stride) / d2; d = Math.sqrt(d2);
            a.vx += dx / d * f; a.vy += dy / d * f; b.vx -= dx / d * f; b.vy -= dy / d * f;
          }
        }
        this.links.forEach(function (e) {
          var dx = e.b.x - e.a.x, dy = e.b.y - e.a.y, dd = Math.sqrt(dx * dx + dy * dy) + .01, ff = (dd - 96) * .014;
          e.a.vx += dx / dd * ff; e.a.vy += dy / dd * ff; e.b.vx -= dx / dd * ff; e.b.vy -= dy / dd * ff;
        });
      }
      var cx = this.w / 2, cy = this.h / 2, al = this.alpha, drag = this.drag, motion = this.motion, self = this;
      N.forEach(function (n) {
        if (n.group === 'core') {
          if (!drag || drag.node !== n) { n.x = cx; n.y = cy; n.vx = n.vy = 0; }
          return;
        }
        // radial band force keeps the constellation's orbital structure
        var rx = n.x - cx, ry = n.y - cy, rr = Math.sqrt(rx * rx + ry * ry) + .01;
        var target = n.ring || 160, rf = (target - rr) * .012;
        n.vx += rx / rr * rf; n.vy += ry / rr * rf;
        if (motion && al <= .015) {
          n.vx += -ry / rr * .05; n.vy += rx / rr * .05;
        }
        if (drag && drag.node === n) { n.vx = n.vy = 0; return; }
        n.x += n.vx * .09 * Math.max(al, motion ? .35 : 1); n.y += n.vy * .09 * Math.max(al, motion ? .35 : 1);
        n.vx *= .72; n.vy *= .72;
      });
      this.alpha *= .982;
    }
    this.tickN++;
    this.draw();
    if (this.alpha <= .015 && this.pendingFit) { this.pendingFit = false; this.fit(); }
    if (this.alpha > .015 || this.drag || this.motion) this.kick();
  };

  Constellation.prototype.draw = function () {
    var ctx = this.ctx, s = this.scale, ox = this.ox, oy = this.oy, g = this, q = this.query.toLowerCase();
    var fg = tok('--text', '#e2ecf7'), muted = tok('--muted', '#93a4bd'), accent = tok('--accent', '#4d9fff');
    var accent2 = tok('--accent-2', '#2dd4bf'), line = tok('--border', '#243450');
    ctx.clearRect(0, 0, this.w, this.h);
    // deterministic star field
    ctx.fillStyle = fg;
    this.stars.forEach(function (st) { ctx.globalAlpha = st.a; ctx.fillRect(st.x * g.w, st.y * g.h, st.r, st.r); });
    ctx.globalAlpha = 1;
    ctx.save(); ctx.translate(ox, oy); ctx.scale(s, s);

    // orbital rings
    ctx.setLineDash([3, 7]); ctx.lineWidth = 1 / s; ctx.strokeStyle = line;
    ctx.globalAlpha = .75;
    [135, 225, 285, 330].forEach(function (r) { ctx.beginPath(); ctx.arc(g.w / 2, g.h / 2, r, 0, Math.PI * 2); ctx.stroke(); });
    ctx.setLineDash([]); ctx.globalAlpha = 1;

    // edges: curved signal paths with optional flowing dash
    this.links.forEach(function (e) {
      if (!g.visible(e.a) || !g.visible(e.b)) return;
      var mx = (e.a.x + e.b.x) / 2, my = (e.a.y + e.b.y) / 2;
      var dx = e.b.x - e.a.x, dy = e.b.y - e.a.y;
      var bend = Math.min(22, Math.sqrt(dx * dx + dy * dy) * .12);
      var nx = -dy, ny = dx, nl = Math.sqrt(nx * nx + ny * ny) + .01;
      var cxp = mx + nx / nl * bend, cyp = my + ny / nl * bend;
      var dim = q && !((e.a.label + e.b.label).toLowerCase().indexOf(q) > -1);
      ctx.globalAlpha = dim ? .07 : .32;
      ctx.strokeStyle = e.rel === 'lookalike' || e.rel === 'look-alike' ? tok('--danger', '#ef6b73') : accent;
      ctx.lineWidth = 1 / s;
      ctx.beginPath(); ctx.moveTo(e.a.x, e.a.y); ctx.quadraticCurveTo(cxp, cyp, e.b.x, e.b.y); ctx.stroke();
      if (g.motion && e.b.risk >= 40) {
        ctx.globalAlpha = .85; ctx.setLineDash([2, 10]);
        ctx.lineDashOffset = -(g.tickN * .35) % 12;
        ctx.strokeStyle = accent2; ctx.beginPath();
        ctx.moveTo(e.a.x, e.a.y); ctx.quadraticCurveTo(cxp, cyp, e.b.x, e.b.y); ctx.stroke();
        ctx.setLineDash([]);
      }
    });
    ctx.globalAlpha = 1;

    // nodes
    this.nodes.forEach(function (n) {
      if (!g.visible(n)) return;
      var r = g.radius(n), col = riskColor(n.risk), match = q && n.label.toLowerCase().indexOf(q) > -1;
      var dim = q && !match && n.group !== 'core';
      ctx.globalAlpha = dim ? .18 : (n.alive === false ? .6 : 1);
      if (n.risk >= 40 || n.group === 'core') {
        ctx.shadowColor = col; ctx.shadowBlur = n.group === 'core' ? 26 : 14;
      }
      var shape = SHAPE[n.type] || 'circle';
      var pulse = g.motion && n.risk >= 70 ? Math.sin(g.tickN * .08 + n.phase) * 1.8 : 0;
      ctx.fillStyle = col;
      ctx.beginPath();
      if (shape === 'square') ctx.rect(n.x - r, n.y - r, r * 2, r * 2);
      else if (shape === 'star') {
        for (var k = 0; k < 16; k++) {
          var ang = k * Math.PI / 8, rr = k % 2 ? r * .62 : r;
          var px = n.x + Math.cos(ang) * rr, py = n.y + Math.sin(ang) * rr;
          if (k) ctx.lineTo(px, py); else ctx.moveTo(px, py);
        }
        ctx.closePath();
      } else if (shape === 'triangle') {
        ctx.moveTo(n.x, n.y - r - pulse); ctx.lineTo(n.x + r, n.y + r); ctx.lineTo(n.x - r, n.y + r); ctx.closePath();
      } else if (shape === 'hex') {
        for (var h = 0; h < 6; h++) { var ha = Math.PI / 3 * h; var hx = n.x + Math.cos(ha) * r, hy = n.y + Math.sin(ha) * r; if (h) ctx.lineTo(hx, hy); else ctx.moveTo(hx, hy); }
        ctx.closePath();
      } else ctx.arc(n.x, n.y, r + pulse, 0, Math.PI * 2);
      ctx.fill(); ctx.shadowBlur = 0;

      if (shape === 'ring') {
        ctx.strokeStyle = fg; ctx.lineWidth = 1.5 / s; ctx.beginPath(); ctx.arc(n.x, n.y, r * .45, 0, Math.PI * 2); ctx.stroke();
      }
      if (n.group === 'core') {
        ctx.strokeStyle = accent2; ctx.lineWidth = 1.4 / s; ctx.globalAlpha = .9;
        ctx.beginPath(); ctx.arc(n.x, n.y, r + 8, 0, Math.PI * 2); ctx.stroke();
      }
      if (g.selected === n || g.hover === n || match) {
        ctx.globalAlpha = 1; ctx.strokeStyle = accent; ctx.lineWidth = 2 / s;
        ctx.beginPath(); ctx.arc(n.x, n.y, r + 5, 0, Math.PI * 2); ctx.stroke();
      }
      if (s > .85 && (n.risk >= 40 || n.group === 'core' || g.hover === n || match)) {
        ctx.globalAlpha = 1; ctx.fillStyle = fg; ctx.font = (11 / Math.max(.8, s)) + 'px system-ui';
        var label = n.label.length > 30 ? n.label.slice(0, 29) + '…' : n.label;
        ctx.fillText(label, n.x + r + 6, n.y + 4);
      }
    });
    ctx.globalAlpha = 1; ctx.restore();
  };

  Constellation.prototype.fit = function () {
    var xs = [], ys = [], g = this;
    this.nodes.forEach(function (n) { if (g.visible(n)) { xs.push(n.x); ys.push(n.y); } });
    if (!xs.length) return;
    xs.sort(function (a, b) { return a - b; }); ys.sort(function (a, b) { return a - b; });
    var lo = xs.length > 50 ? Math.floor(xs.length * .03) : 0, hi = xs.length > 50 ? Math.ceil(xs.length * .97) - 1 : xs.length - 1;
    var minx = xs[lo], maxx = xs[hi], miny = ys[lo], maxy = ys[hi];
    var bw = Math.max(1, maxx - minx), bh = Math.max(1, maxy - miny), pad = 70;
    var sc = Math.max(.05, Math.min(1.8, Math.min((this.w - pad * 2) / bw, (this.h - pad * 2) / bh)));
    this.scale = sc; this.ox = this.w / 2 - (minx + bw / 2) * sc; this.oy = this.h / 2 - (miny + bh / 2) * sc;
    this.kick();
  };
  Constellation.prototype.zoomAt = function (e, k) {
    var r = this.c.getBoundingClientRect(), px = e.clientX - r.left, py = e.clientY - r.top;
    var ns = Math.max(.04, Math.min(6, this.scale * k));
    this.ox = px - (px - this.ox) * (ns / this.scale); this.oy = py - (py - this.oy) * (ns / this.scale);
    this.scale = ns; this.kick();
  };
  Constellation.prototype.zoomBy = function (k) {
    var px = this.w / 2, py = this.h / 2, ns = Math.max(.04, Math.min(6, this.scale * k));
    this.ox = px - (px - this.ox) * (ns / this.scale); this.oy = py - (py - this.oy) * (ns / this.scale);
    this.scale = ns; this.kick();
  };
  Constellation.prototype.pos = function (e) { var r = this.c.getBoundingClientRect(); return { x: e.clientX - r.left, y: e.clientY - r.top }; };
  Constellation.prototype.at = function (p) {
    var x = (p.x - this.ox) / this.scale, y = (p.y - this.oy) / this.scale, best = null, g = this;
    this.nodes.forEach(function (n) {
      if (!g.visible(n)) return; var r = g.radius(n) + 5;
      if ((n.x - x) * (n.x - x) + (n.y - y) * (n.y - y) <= r * r) best = n;
    });
    return best;
  };
  Constellation.prototype.down = function (e) {
    var p = this.pos(e), n = this.at(p);
    this.drag = n ? { node: n } : { pan: true, sx: p.x, sy: p.y, ox: this.ox, oy: this.oy };
    this.c.style.cursor = 'grabbing'; if (n) { this.alpha = Math.max(this.alpha, .3); } this.kick();
  };
  Constellation.prototype.move = function (e) {
    var p = this.pos(e);
    if (this.drag && this.drag.node) {
      this.drag.node.x = (p.x - this.ox) / this.scale; this.drag.node.y = (p.y - this.oy) / this.scale; this.kick(); return;
    }
    if (this.drag && this.drag.pan) { this.ox = this.drag.ox + p.x - this.drag.sx; this.oy = this.drag.oy + p.y - this.drag.sy; this.kick(); return; }
    var n = (p.x >= 0 && p.y >= 0 && p.x <= this.w && p.y <= this.h) ? this.at(p) : null;
    if (n !== this.hover) { this.hover = n; this.kick(); }
    if (n) {
      this.tip.hidden = false;
      this.tip.textContent = n.label + '\n' + n.group + ' · ' + n.type + ' · risk ' + n.risk + (n.provider ? '\n' + n.provider : '');
      this.tip.style.left = Math.min(p.x + 14, this.w - 220) + 'px'; this.tip.style.top = (p.y + 14) + 'px';
    } else this.tip.hidden = true;
  };
  Constellation.prototype.click = function (e) {
    var n = this.at(this.pos(e));
    if (n) { this.selected = n; this.onSelect(n); this.kick(); }
  };
  Constellation.prototype.setFilter = function (f) {
    if (f.query != null) this.query = String(f.query).toLowerCase();
    if (f.minRisk != null) this.minRisk = +f.minRisk;
    if (f.group != null) this.group = f.group;
    this.kick();
  };

  window.Constellation = Constellation;
})();
