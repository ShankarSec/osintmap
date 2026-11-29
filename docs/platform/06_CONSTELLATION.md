# OSINTMAP — Attack Surface Constellation

> **Document status:** Design specification (signature visualization)
> **Related:** [03 — REST API](03_REST_API.md) (`GET /api/constellation`, `GET /api/graph`, `/theme.css`), [02 — RBAC](02_RBAC.md), [00 — Overview](00_PLATFORM_OVERVIEW.md)

---

## 1. Purpose

The **Attack Surface Constellation** is OSINTMAP's signature visual: an interactive, animated, zoomable, node-based representation of an organization's external attack surface and the relationships between assets and providers. It turns a flat asset list into a spatial, risk-aware model that an analyst can explore and an executive can grasp at a glance.

> The Constellation is not a clone of any existing graph tool. Its design is driven by OSINTMAP's evidence-first, passive-OSINT model: every node is an observed asset or attributed provider, every link is a relationship backed by evidence IDs, and risk is a first-class visual dimension. The "orbit / risk ring" grammar, source-attributed glow, and Constellation-specific interaction model are unique to the platform.

---

## 2. Requirements

| ID | Requirement |
|---|---|
| R1 | Interactive: pan, zoom, drag nodes, click for detail |
| R2 | Animated: subtle motion (orbit, pulse) that respects reduced-motion |
| R3 | Zoomable: continuous zoom with level-of-detail (LoD) |
| R4 | Node-based: assets and providers as first-class nodes |
| R5 | Theme-aware: light/dark/auto palettes via `/theme.css` |
| R6 | Relationship-aware: edges, asset↔provider links, exposure paths |
| R7 | Risk-aware: risk encoded by color, ring, and glow |
| R8 | Accessible: keyboard navigation, ARIA labels, reduced-motion |
| R9 | Performant: capped node count, lazy layout, frame budget |

---

## 3. Data Contract

The Constellation is fed by `GET /api/constellation` (canonical) and `GET /api/graph` (raw). The schema — `nodes`, `edges`, `links`, `theme`, `meta` — is defined in [03 — REST API](03_REST_API.md) §2 (see `/api/constellation`). Key points:

- **node**: `id`, `label`, `display` (defanged), `type`, `risk`, `risk_band`, `attributes`, `evidence`.
- **edge**: directed relationship between two nodes (`subdomain`, `resolves_to`, `related_to`, `exposure_path`).
- **link**: asset-to-provider attribution (`hosted_by`, `cdn`, `email`, `registrar`) with evidence.
- **theme**: `light | dark | auto` resolved by the client.
- **meta**: `truncated`, `total_nodes`, `returned` — used to show a "showing N of M" notice.

Node `type` values: `apex`, `hostname`, `ip`, `wildcard`, `service`, `provider`, `third_party`, `lookalike`.

---

## 4. Visual Grammar

### 4.1 Node shapes by type

| Node type | Shape | Visual cue |
|---|---|---|
| `apex` | Large filled circle with double ring | Central anchor; strongest presence |
| `hostname` | Circle | Standard asset |
| `ip` | Hexagon | Network endpoint |
| `wildcard` | Dashed circle | Derived / inferred discovery |
| `service` | Rounded square | Running service |
| `provider` | Diamond | External attribution (CDN/host/cloud) |
| `third_party` | Triangle | Partner / SaaS / external entity |
| `lookalike` | Dashed diamond with warning tint | Impersonation candidate (future data) |

### 4.2 Orbit & risk rings

- Each asset node sits within an **orbit ring** representing its relationship tier: apex at center, subdomains in the first orbit, deeper discoveries in outer orbits. Orbit radius is a function of `depth`/relationship distance, producing a "constellation" rather than a flat cloud.
- A **risk ring** encircles each node; its color maps to `risk_band`:
  - `low` → green, thin ring
  - `medium` → amber ring
  - `high` → red ring, thicker
  - `critical` → magenta/violet double ring
- Ring thickness and saturation scale with numeric `risk` (0–100).

### 4.3 Edge semantics

| Edge kind | Rendering | Meaning |
|---|---|---|
| `subdomain` | Solid, subtle | Parent → child hierarchy |
| `resolves_to` | Solid, cool tone | DNS resolution to IP/service |
| `related_to` | Dashed, muted | Correlated / inferred relationship |
| `exposure_path` | Highlighted, directional with arrow | Ranked path to sensitive asset |

Provider `links` are drawn as lighter tethers from an asset to its provider node, visually distinguishing *attribution* from *topology*.

### 4.4 Glow & pulse for high risk

- Nodes with `risk_band = high|critical` receive a soft **glow** whose intensity correlates with risk and with the confidence of the supporting evidence.
- A slow **pulse** animation draws the eye to critical nodes. Pulse amplitude is bounded and disabled under reduced-motion.
- Evidence-rich nodes show a small evidence-count badge; hovering reveals evidence IDs (defanged).

### 4.5 Layout

- **Lazy layout:** the initial render uses only the first `DefaultGraphLimit` nodes (200). Expanding fetches more up to `MaxGraphNodes` (1500). The view shows `meta.truncated`/`total_nodes` so the analyst knows the scope.
- **Force simulation:** a lightweight force-directed simulation (repulsion, spring attraction on edges, radial anchoring by orbit) produces stable, legible placement. Layout is seeded deterministically from node IDs so the same graph settles the same way.
- **Level-of-detail:** at low zoom, labels and evidence badges are hidden and only shapes/risk rings render; at high zoom, full labels and details appear. This keeps large graphs readable.

---

## 5. Interactions

| Interaction | Behavior |
|---|---|
| **Pan** | Drag empty canvas to translate the view |
| **Zoom** | Mouse wheel / pinch / `+`/`-` buttons; continuous with LoD transitions |
| **Drag node** | Reposition a node; pin it so the simulation respects manual placement |
| **Search-dim** | Typing a query dims non-matching nodes and highlights matches (uses `/api/search` semantics) |
| **Click → side panel** | Selecting a node opens a side panel with type, risk, attributes, evidence IDs (defanged), and a link to the related report section |
| **Filters** | Toggle node types, risk bands, and providers; filter updates visibility and re-runs a light layout |
| **Fit / reset** | Re-center and fit all visible nodes; clears manual pins |
| **Expand** | Load additional nodes up to the hard cap when `meta.truncated = true` |

### 5.1 Side panel content

The click-to-side-panel shows: defanged label, node type, risk score/band, source attribution, attribute key/values, supporting evidence IDs, and related findings. All hostile strings are defanged per the platform's defang-on-display rule.

---

## 6. Accessibility & Reduced Motion

- **Keyboard:** nodes are focusable; arrow keys move focus between nodes, `Enter` opens the side panel, `+`/`-` zoom, `Esc` closes the panel.
- **ARIA:** the graph container has an accessible name; nodes expose `role="img"`/`aria-label` describing type and risk; a live region announces selection and filter changes.
- **Reduced motion:** when `prefers-reduced-motion: reduce` is set (or `/theme.css?theme=...` signals it), orbit drift, pulses, and transition animations are disabled; layout still functions. Risk remains encoded by static color/ring so no information is lost.
- **Color independence:** risk bands differ by ring style/shape in addition to hue, so meaning survives color-vision differences.
- **Text alternative:** a "list view" toggle presents the same nodes/edges as a table for screen readers and non-visual use.

---

## 7. Performance Budgets

| Budget | Target |
|---|---|
| Initial nodes rendered | ≤ 200 (`DefaultGraphLimit`) |
| Expanded hard cap | ≤ 1500 (`MaxGraphNodes`) |
| Frame time | ≤ 16 ms (60 fps) during interaction on baseline hardware |
| Initial render | ≤ 1 s after data arrives |
| Layout settle | ≤ 2 s for 200 nodes |
| Payload size | Graph JSON ≤ ~2 MB for capped node set |

Techniques: Canvas rendering for dense graphs (SVG for the accessible list/individual focus), spatial indexing for hit-testing, requestAnimationFrame-batched updates, simulation throttling after settle, and lazy label rendering by LoD.

---

## 8. Component Architecture (sketch)

```mermaid
flowchart TB
    API["GET /api/constellation<br/>(nodes, edges, links, theme, meta)"]
    THEME["/theme.css<br/>(light/dark/auto tokens)"]
    STORE[("Graph state<br/>nodes · edges · links · filters · selection")]
    LAYOUT["Force layout engine<br/>repulsion · springs · orbit anchoring · seeded"]
    RENDER["Canvas renderer<br/>shapes · rings · edges · glow · LoD"]
    INTERACT["Interaction layer<br/>pan · zoom · drag · search-dim · click"]
    PANEL["Side panel<br/>defanged detail + evidence"]
    A11Y["Accessibility layer<br/>keyboard · ARIA · reduced-motion · list view"]

    API --> STORE
    THEME --> RENDER
    INTERACT --> STORE
    STORE --> LAYOUT --> RENDER
    STORE --> PANEL
    STORE --> A11Y
    INTERACT --> RENDER
```

---

## 9. Why It Is Uniquely OSINTMAP

1. **Evidence-bound nodes.** Every node and link traces to evidence IDs; the visual is a view over the same evidence that grounds findings and scores, not a decorative network diagram.
2. **Orbit/risk grammar.** The combination of relationship orbits and risk rings encodes both *structure* and *exposure* simultaneously — a grammar designed for attack-surface analysis, not generic graph display.
3. **Passive-source attribution.** Node glow and provider tethers reflect which passive source observed an asset, making collection coverage visible in the picture.
4. **Offline, dependency-free.** It runs entirely in the embedded HTML/CSS/JS frontend with no external charting library or CDN, consistent with the platform's offline guarantee.
5. **Theme- and accessibility-aware from the start.** Risk is never conveyed by color alone, and motion degrades gracefully — properties retrofitted into most graph tools, designed in here.
