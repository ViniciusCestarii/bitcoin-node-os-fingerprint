// Data is built by scripts/build_site_data.py. Values such as user agents and AS
// names come from third parties, so they are only ever inserted as text.
(async () => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  // names are positional: this is the OS order in scripts/build_site_data.py
  const OS = ["Linux", "Windows", "Other / device", "BSD", "macOS", "Android", "Unknown"];
  const UNKNOWN = 6;
  const color = (i) => `var(--os${i})`;
  const classIndex = (c) => c === "Other/Device" || c === "Solaris" || c === "Other" ? 2 : OS.indexOf(c);
  // things that make scans before and after a date not comparable, see CHANGELOG.md
  const CHANGES = [
    ["2026-11-01", "Targets switched from an aggregated history list to a live snapshot, so counts before and after are not comparable."],
    ["2026-12-01", "Darwin-based guesses now count as macOS instead of Other / device."],
    ["2026-12-02", "nmap 7.993 with patched IPv6 detection. IPv6 results before this are not comparable."],
  ];
  const regions = new Intl.DisplayNames(["en"], { type: "region" });
  const country = (cc) => cc === "ZZ" ? "Unknown location" : regions.of(cc);
  const num = (n) => n.toLocaleString("en-US");
  const pct = (a, b, d = 1) => b ? (a / b * 100).toFixed(d) + "%" : "n/a";
  const sum = (a) => a.reduce((x, y) => x + y, 0);
  const getJSON = async (url) => {
    const r = await fetch(url);
    if (!r.ok) throw new Error(`Could not load ${url} (${r.status}).`);
    return r.json();
  };
  const el = (tag, props = {}, ...kids) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "onclick") n.onclick = v;
      else if (k === "tip") setTip(n, v);
      else if (v !== undefined && v !== false) n.setAttribute(k, v === true ? "" : v);
    }
    n.append(...kids.filter((k) => k !== null && k !== undefined));
    return n;
  };

  /* ---------- tooltip ---------- */
  const tip = $("tip");
  function setTip(n, text) {
    const show = () => {
      tip.textContent = text;
      tip.style.display = "block";
      const r = n.getBoundingClientRect();
      tip.style.left = Math.max(8, Math.min(r.left + r.width / 2 - tip.offsetWidth / 2, innerWidth - tip.offsetWidth - 8)) + "px";
      const top = r.top - tip.offsetHeight - 8;
      tip.style.top = (top < 8 ? r.bottom + 8 : top) + "px";
    };
    n.addEventListener("mouseenter", show);
    n.addEventListener("focus", show);
    n.addEventListener("mouseleave", hideTip);
    n.addEventListener("blur", hideTip);
  }
  function hideTip() { tip.style.display = "none"; }
  addEventListener("scroll", hideTip, { passive: true });

  /* ---------- theme ---------- */
  const root = document.documentElement;
  const dark = matchMedia("(prefers-color-scheme: dark)");
  let chosen = false;
  const setTheme = (t) => {
    root.dataset.theme = t;
    $("theme").textContent = t === "dark" ? "Light mode" : "Dark mode";
  };
  setTheme(dark.matches ? "dark" : "light");
  dark.onchange = () => { if (!chosen) setTheme(dark.matches ? "dark" : "light"); };
  $("theme").onclick = () => { chosen = true; setTheme(root.dataset.theme === "dark" ? "light" : "dark"); };

  /* ---------- state ---------- */
  const st = { scan: null, family: "all", unknown: true, mode: "share", tab: "as", query: "", limit: 15, open: null,
    view: "world", place: "node", minN: 5, sort: "n", desc: true, hidden: new Set(), hiddenVersions: new Set(), hiddenNet: new Set(),
    detail: { key: null, shown: 20 } }; // how far the open row is paged, kept across redraws
  let summary, geo, data; // data: the selected scan
  let nodes = []; // data.nodes after the IP family filter
  const inFamily = (ip) => st.family === "all" || ip.includes(":") === (st.family === "6");
  const classes = () => OS.map((_, i) => i).filter((i) => st.unknown || i !== UNKNOWN);
  const shownTotal = (counts) => sum(classes().map((i) => counts[i]));
  const ofWhat = () => st.unknown ? "reachable nodes" : "reachable nodes with an OS guess";

  function segmented(id, options, key, onchange) {
    const draw = () => $(id).replaceChildren(...options.map(([v, label]) =>
      el("button", { type: "button", "aria-pressed": String(st[key] === v), onclick: () => {
        st[key] = v; draw(); onchange();
        [...$(id).children][options.findIndex((o) => o[0] === v)].focus({ preventScroll: true });
      } }, label)));
    draw();
    return draw;
  }
  // legend whose entries hide and show a class; at least one always stays
  function toggleLegend(id, hidden, redraw) {
    $(id).replaceChildren(...OS.map((_, i) => el("button", { type: "button", "aria-pressed": String(classes().includes(i) && !hidden.has(i)),
      disabled: !classes().includes(i), title: !classes().includes(i) ? "Left out by the filter at the top" : hidden.has(i) ? "Show" : "Hide", onclick: () => {
        if (hidden.has(i)) hidden.delete(i);
        else if (classes().some((x) => x !== i && !hidden.has(x))) hidden.add(i);
        redraw();
        $(id).children[i].focus({ preventScroll: true });
      } }, el("i", { class: "sw", style: `background:${color(i)}` }), OS[i])));
  }
  function mix(counts, name, focusable, ids = classes()) {
    const total = sum(ids.map((i) => counts[i]));
    const bar = el("div", { class: "mix", role: "img",
      "aria-label": `${name}: ` + ids.filter((i) => counts[i]).map((i) => `${OS[i]} ${pct(counts[i], total, 0)}`).join(", ") });
    for (const i of ids) if (counts[i]) {
      bar.append(el("i", { style: `flex:${counts[i]} 1 0;background:${color(i)}`, tabindex: focusable ? "0" : undefined,
        tip: `${name}\n${OS[i]}: ${num(counts[i])} nodes, ${pct(counts[i], total)}` }));
    }
    return bar;
  }
  const countOS = (list) => {
    const c = OS.map(() => 0);
    for (const n of list) c[n[2]]++;
    return c;
  };
  const group = (list, key) => {
    const m = new Map();
    for (const n of list) {
      const k = key(n);
      if (!m.has(k)) m.set(k, []);
      m.get(k).push(n);
    }
    return m;
  };

  /* ---------- overview ---------- */
  function drawOverview() {
    const c = countOS(nodes), total = shownTotal(c);
    const s = summary.scans.find((x) => x.date === st.scan);
    const states = (k) => sum(["4", "6"].filter((f) => st.family === "all" || f === st.family).map((f) => s[f].states[k]));
    $("overview-cap").textContent = `Scan of ${st.scan}. OS shares are of ${ofWhat()}.`;
    const tile = (label, value, note) => el("div", { class: "tile" }, el("span", {}, label), el("b", {}, value), el("small", {}, note));
    const scanned = states("reachable") + states("unreachable") + states("timeout");
    $("tiles").replaceChildren(
      tile("Reachable nodes", num(nodes.length), `of ${num(scanned)} scanned`),
      tile("Linux", pct(c[0], total), `${num(c[0])} nodes`),
      tile("Unknown OS", pct(c[UNKNOWN], nodes.length), `${num(c[UNKNOWN])} of reachable`),
      tile("Networks", num(new Set(nodes.map((n) => n[4])).size), "autonomous systems"),
      tile("Countries", num(new Set(nodes.map((n) => n[5]).filter((x) => x !== "ZZ")).size), "by node location"));
    // every class, also empty or left out ones, so filters do not change the height
    const list = OS.map((_, i) => i).sort((a, b) => c[b] - c[a]);
    const used = (i) => classes().includes(i) && c[i];
    const rows = el("div", { class: "rows" });
    const max = Math.max(...classes().map((i) => c[i]));
    for (const i of list) rows.append(
      el("span", {}, el("i", { class: "sw", style: `background:${color(i)}` }), OS[i]),
      el("div", { class: "track", tabindex: "0", tip: classes().includes(i) ? `${OS[i]}\n${num(c[i])} nodes, ${pct(c[i], total)}` : `${OS[i]}\nleft out` },
        used(i) ? el("i", { style: `width:${c[i] / max * 100}%;background:${color(i)}` }) : null),
      el("span", { class: "v" }, classes().includes(i) ? pct(c[i], total) : "left out", el("small", {}, num(c[i]))));
    $("os-bars").replaceChildren(rows);
  }

  /* ---------- trends ---------- */
  const famOS = (s) => OS.map((_, i) => (st.family !== "6" ? s[4].os[i] : 0) + (st.family !== "4" ? s[6].os[i] : 0));
  function drawTrends() {
    // one scan per month: the latest day in each month wins
    const months = [...new Map(summary.scans.map((s) => [s.date.slice(0, 7), s])).values()];
    const vis = classes().filter((i) => !st.hidden.has(i));
    const all = months.map(famOS), totals = all.map((c) => sum(vis.map((i) => c[i])));
    const share = st.mode === "share";
    const top = share ? 100 : d3.scaleLinear().domain([0, Math.max(...totals) || 1]).nice(4).domain()[1];
    const ticks = share ? [0, 25, 50, 75, 100] : d3.ticks(0, top, 4);
    $("trends-cap").textContent = `One scan per month, the latest of each. ${share ? "Share" : "Number"} of ${ofWhat()}${st.hidden.size ? ", hidden classes left out" : ""}.`;

    const used = CHANGES.map(([from, text]) => [months.find((s) => s.date >= from), text]).filter((x) => x[0] && x[0] !== months[0]);
    const plot = el("div", { class: "plot" });
    for (const t of ticks) plot.append(el("div", { class: "gl", style: `bottom:${t / top * 100}%` }, el("span", {}, share ? `${t}%` : num(t))));
    const cols = el("div", { class: "cols" }), axis = el("div", { class: "xt" });
    months.forEach((s, m) => {
      const c = all[m], total = totals[m];
      const h = share ? (total ? 300 : 0) : total / top * 300;
      const col = el("div", { class: "col", style: `height:${h}px` });
      for (const i of [...vis].reverse()) if (c[i]) {
        const big = i === 0 && c[i] / total * h > 30;
        col.append(el("i", { style: `flex:${c[i]} 1 0;background:${color(i)}`, tabindex: "0",
          tip: `${s.date}\n${OS[i]}: ${num(c[i])} nodes, ${pct(c[i], total)}` }, big ? (share ? pct(c[i], total, 0) : num(c[i])) : ""));
      }
      const marks = used.flatMap((u, i) => u[0] === s ? [i + 1] : []);
      cols.append(el("div", {}, col, share ? null : el("div", { class: "tot" }, num(total))));
      axis.append(el("div", {}, s.date.slice(0, 7), el("small", {}, marks.length ? `note ${marks.join(", ")}` : "")));
    });
    plot.append(cols);
    $("trend-chart").replaceChildren(plot, axis);
    $("trend-chart").parentNode.scrollLeft = 9999; // on narrow screens start at the latest scan
    $("trend-notes").replaceChildren(...used.map(([s, text]) => el("li", {}, `${s.date}: ${text}`)));
    toggleLegend("trend-legend", st.hidden, drawTrends);
  }

  /* ---------- versions ---------- */
  function drawVersions() {
    const ids = classes().filter((i) => !st.hiddenVersions.has(i));
    const known = nodes.filter((n) => n[6] >= 0), shown = known.filter((n) => ids.includes(n[2])), by = group(shown, (n) => n[6]);
    $("versions-cap").textContent = `${num(shown.length)} nodes by reported software, scan of ${st.scan}. Counts and OS mix cover the classes shown. Version known for ${num(known.length)} of ${num(nodes.length)} reachable nodes.`;
    toggleLegend("versions-legend", st.hiddenVersions, drawVersions);
    const rows = [];
    data.versions.forEach((name, v) => {
      const list = by.get(v) || [], c = countOS(list);
      rows.push(el("span", {}, name), list.length ? mix(c, name, true, ids) : el("span", {}, "no nodes"),
        el("span", { class: "v" }, pct(list.length, shown.length), el("small", {}, `${num(list.length)} nodes`)));
    });
    $("version-rows").replaceChildren(...rows);
  }

  /* ---------- networks ---------- */
  // [lon, lat] of places missing from the 110m map, drawn as dots
  const EXTRA = { AD: [1.5, 42.5], AI: [-63.05, 18.22], CW: [-68.99, 12.17], FO: [-6.9, 62], GG: [-2.58, 49.45], HK: [114.17, 22.32], KN: [-62.75, 17.3],
    LI: [9.55, 47.15], MO: [113.55, 22.2], MT: [14.4, 35.9], RE: [55.5, -21.1], SG: [103.8, 1.35], GP: [-61.55, 16.25], IM: [-4.55, 54.23], JE: [-2.13, 49.21] };
  const STEPS = [10, 50, 200, 1000], STEP_LABELS = ["1-9", "10-49", "50-199", "200-999", "1,000+"];

  // predefined clusters: networks grouped by the OS mix of their guessed nodes
  const CLUSTERS = [
    ["Linux 90%+", "90% or more of guessed nodes are Linux. Mostly hosting providers."],
    ["Desktop mix", "Windows and macOS are 10% or more of guessed nodes. Mostly home ISPs."],
    ["Mixed", "No single pattern stands out."],
    ["BSD-heavy", "BSD is 15% or more. Likely the ISP's router answering, not the node."],
    ["Android-heavy", "Android is 15% or more. Likely Linux VMs misread by nmap."],
    ["Device-heavy", "Other / device is 15% or more. Likely a middlebox in front of the node."],
    ["Mostly Unknown", "Half or more of the nodes got no OS guess."],
    ["Small networks", "Fewer than 5 nodes, too few to classify."],
  ];
  function clusterOf(c) {
    const n = sum(c), guessed = n - c[UNKNOWN], sh = (i) => guessed ? c[i] / guessed : 0;
    if (n < 5) return "Small networks";
    if (c[UNKNOWN] / n >= 0.5) return "Mostly Unknown";
    if (sh(5) >= 0.15) return "Android-heavy";
    if (sh(3) >= 0.15) return "BSD-heavy";
    if (sh(2) >= 0.15) return "Device-heavy";
    if (sh(1) + sh(4) >= 0.1) return "Desktop mix";
    return sh(0) >= 0.9 ? "Linux 90%+" : "Mixed";
  }
  const asCluster = () => new Map([...group(nodes, (n) => n[4])].map(([k, l]) => [k, clusterOf(countOS(l))]));
  // map and table share one set of hidden classes
  const netClasses = () => classes().filter((i) => !st.hiddenNet.has(i));
  // the nodes every count in this section is based on; clusters keep using all nodes
  const netNodes = () => nodes.filter((n) => netClasses().includes(n[2]));
  const netLegend = (id) => toggleLegend(id, st.hiddenNet, () => { drawNet(); drawMap(true); });
  const asName = (k) => data.ases[k][0] ? `AS${data.ases[k][0]} ${data.ases[k][1]}` : "No announced AS";

  const W = 900, H = 520;
  const proj = d3.geoNaturalEarth1().fitExtent([[4, 4], [W - 4, H - 4]],
    { type: "MultiPoint", coordinates: [[-168, 20], [178, 20], [0, 82], [0, -56]] }), geoPath = d3.geoPath(proj);
  const svg = d3.select("#map").attr("viewBox", `0 0 ${W} ${H}`), layer = svg.append("g");
  // the wheel and single touches keep scrolling the page
  const zoom = d3.zoom().scaleExtent([1, 40]).translateExtent([[-W / 2, -H / 2], [W * 1.5, H * 1.5]]) // room to centre things at the edges
    .filter((e) => e.type === "wheel" ? e.ctrlKey || e.metaKey : e.type === "touchstart" ? e.touches.length > 1 : !e.button)
    .on("zoom", (e) => {
      hideTip();
      layer.attr("transform", e.transform);
      const k = e.transform.k; // keep labels at screen size
      layer.selectAll("text").attr("font-size", 14 / k).attr("stroke-width", 4 / k).attr("y", (d) => d.y - 10 / k);
      layer.selectAll("circle.land").attr("r", 5 / k);
    });
  svg.call(zoom).on("dblclick.zoom", null); // a double click on a target would cut its zoom short
  const resetZoom = () => svg.call(zoom.transform, d3.zoomIdentity);
  const boxOf = (b) => [b.x - b.r, b.y - b.r, b.x + b.r, b.y + b.r];
  // centres the map on boxes of [x0, y0, x1, y1]
  function flyTo(boxes) {
    if (!boxes.length) return;
    const x0 = d3.min(boxes, (b) => b[0]), y0 = d3.min(boxes, (b) => b[1]), x1 = d3.max(boxes, (b) => b[2]), y1 = d3.max(boxes, (b) => b[3]);
    const k = Math.max(1, Math.min(6, 0.85 / Math.max((x1 - x0) / W, (y1 - y0) / H)));
    svg.transition().duration(matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : 600)
      .call(zoom.transform, d3.zoomIdentity.translate(W / 2, H / 2).scale(k).translate(-(x0 + x1) / 2, -(y0 + y1) / 2));
  }
  // what to show for the open row, in the current view
  function focusBoxes() {
    if (st.open === null) return [];
    if (st.tab === "cluster") {
      const g = rings.find((x) => x.name === st.open);
      if (g) return [[g.x - g.R, g.cy - g.R - 8, g.x + g.R, g.cy + g.R]]; // with room for the name
      const of = asCluster();
      return bubbles.filter((b) => of.get(b.key) === st.open).map(boxOf);
    }
    if (st.tab === "as") return bubbles.filter((b) => b.key === st.open).map(boxOf);
    const boxes = st.view === "cluster" ? [] : bubbles.filter((b) => b.cc === st.open).map(boxOf);
    if (boxes.length) return boxes;
    if (st.view === "cluster") return [];
    const f = geo.features.find((x) => x.properties.cc === st.open);
    if (f) { const [[x0, y0], [x1, y1]] = geoPath.bounds(mainland(f)); return [[x0, y0, x1, y1]]; }
    if (!EXTRA[st.open]) return [];
    const [x, y] = proj(EXTRA[st.open]);
    return [[x - 5, y - 5, x + 5, y + 5]];
  }
  const radius = (n, k) => k * (2.5 + Math.sqrt(n) * 2.2);
  // largest part only, so overseas territories don't pull the centre
  function mainland(f) {
    const g = f.geometry;
    return g.type !== "MultiPolygon" ? g
      : { type: "Polygon", coordinates: g.coordinates.reduce((m, p) => { const a = d3.geoArea({ type: "Polygon", coordinates: p }); return a > m[0] ? [a, p] : m; }, [0, null])[1] };
  }
  const centers = () => {
    const c = {};
    for (const f of geo.features) c[f.properties.cc] = proj(d3.geoCentroid(mainland(f)));
    for (const [cc, ll] of Object.entries(EXTRA)) c[cc] = proj(ll);
    c.EU = proj([-22, 47]); // AS registered with no single country
    c.ZZ = proj([-120, -45]);
    return c;
  };
  let centerCache, bubbles = [], rings = []; // rings: the drawn clusters
  const bubble = (key, list, cc) => ({ key, cc, n: list.length, counts: countOS(list) });
  function worldBubbles() {
    const c = centerCache ||= centers();
    const list = [...group(netNodes(), (n) => n[4])].filter(([, l]) => l.length >= st.minN)
      .flatMap(([k, l]) => st.place === "as" ? [bubble(k, l, data.ases[k][2])] : [...group(l, (n) => n[5])].map(([cc, x]) => bubble(k, x, cc)));
    for (const b of list) {
      [b.cx, b.cy] = c[b.cc] || c.ZZ;
      b.r = radius(b.n, 0.42); b.x = b.cx; b.y = b.cy;
    }
    d3.forceSimulation(list).stop().force("x", d3.forceX((b) => b.cx).strength(0.15)).force("y", d3.forceY((b) => b.cy).strength(0.15))
      .force("c", d3.forceCollide((b) => b.r + 0.6).iterations(2)).tick(120);
    return list;
  }
  // packs each cluster on its own, then lays the clusters out in rows
  function clusterBubbles() {
    const all = [...group(netNodes(), (n) => n[4])].filter(([, l]) => l.length >= st.minN).map(([k, l]) => bubble(k, l, data.ases[k][2]));
    const of = asCluster();
    const groups = CLUSTERS.map(([name]) => {
      const kids = all.filter((b) => of.get(b.key) === name).map((b) => ({ b, r: radius(b.n, 1) + 0.8 }));
      if (!kids.length) return null;
      d3.packSiblings(kids);
      const e = d3.packEnclose(kids);
      return { name, kids, e, label: (name.length + 6) * 7.6 };
    }).filter(Boolean);
    const LABEL = 26, GAP = 24;
    const width = (g, sc) => Math.max(2 * g.e.r * sc + 10, g.label);
    const layout = (sc) => {
      const rows = [];
      let row = [], w = 0;
      for (const g of groups) {
        if (row.length && w + GAP + width(g, sc) > W - 16) { rows.push(row); row = []; w = 0; }
        w += (row.length ? GAP : 0) + width(g, sc);
        row.push(g);
      }
      rows.push(row);
      const hs = rows.map((r) => LABEL + d3.max(r, (g) => 2 * g.e.r * sc + 10));
      return { rows, hs, total: d3.sum(hs) + GAP * (rows.length - 1) };
    };
    let sc = 1, L = layout(sc);
    while (sc > 0.05 && (L.total > H - 16 || groups.some((g) => width(g, sc) > W - 16))) L = layout(sc *= 0.97);
    let y = (H - L.total) / 2;
    L.rows.forEach((r, i) => {
      let x = (W - d3.sum(r, (g) => width(g, sc)) - GAP * (r.length - 1)) / 2;
      for (const g of r) {
        const w = width(g, sc);
        g.x = x + w / 2; g.cy = y + LABEL + (L.hs[i] - LABEL) / 2; g.R = g.e.r * sc + 5; g.y = g.cy - g.R;
        for (const { b, x: kx, y: ky, r: kr } of g.kids) Object.assign(b, { x: g.x + (kx - g.e.x) * sc, y: g.cy + (ky - g.e.y) * sc, r: (kr - 0.8) * sc });
        x += w + GAP;
      }
      y += L.hs[i] + GAP;
    });
    return { groups, list: groups.flatMap((g) => g.kids.map((k) => k.b)) };
  }
  function drawBubbles() {
    const pie = d3.pie().sort(null).value((i) => i[1]);
    const ids = netClasses();
    layer.append("g").selectAll("g").data(bubbles).join("g").attr("class", "bub").attr("transform", (b) => `translate(${b.x},${b.y})`)
      .on("click", (e, b) => { showRow("as", b.key); flyTo([boxOf(b)]); })
      .each(function (b) {
        const slices = ids.filter((i) => b.counts[i]).map((i) => [i, b.counts[i]]);
        const total = sum(ids.map((i) => b.counts[i]));
        d3.select(this).selectAll("path").data(pie(slices)).join("path")
          .attr("d", d3.arc().innerRadius(0).outerRadius(b.r)).style("fill", (p) => color(p.data[0]));
        setTip(this, `${asName(b.key)}\n${country(b.cc)}${st.view === "world" && st.place === "node" ? "" : " (registered)"}, ${num(b.n)} nodes\n`
          + slices.map(([i, n]) => `${OS[i]} ${pct(n, total, 0)}`).join(", "));
      });
  }
  function paintLand(cc, shade, by) {
    const list = by.get(cc), sel = d3.select(this).classed("land", true);
    if (!list) return;
    if (shade) sel.style("fill", `var(--q${STEPS.filter((x) => list.length >= x).length})`);
    const open = () => showRow("country", cc, true);
    sel.classed("has", true).attr("tabindex", 0).attr("role", "button").attr("aria-label", `${country(cc)}, ${list.length} nodes`)
      .on("click", open).on("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
    setTip(this, `${country(cc)}\n${num(list.length)} nodes, ${pct(list.length, netNodes().length)}`);
  }
  function drawMap(keepZoom) {
    const choro = st.view === "country", clusters = st.view === "cluster";
    document.querySelector(".map-opts .world").hidden = st.view !== "world";
    document.querySelector(".map-opts").hidden = choro;
    layer.selectAll("*").remove();
    bubbles = [];
    rings = [];
    if (clusters) {
      const { groups, list } = clusterBubbles();
      bubbles = list;
      rings = groups;
      layer.append("g").selectAll("circle").data(groups).join("circle").attr("class", "ring").attr("cx", (g) => g.x).attr("cy", (g) => g.cy).attr("r", (g) => g.R);
      drawBubbles();
      const text = layer.append("g").selectAll("text").data(groups).join("text").attr("x", (g) => g.x).text((g) => g.name + " ")
        .on("click", (e, g) => showRow("cluster", g.name, true));
      text.append("tspan").text((g) => `(${g.kids.length})`);
    } else {
      const by = group(netNodes(), (n) => n[5]);
      const land = layer.append("g");
      land.selectAll("path").data(geo.features.filter((f) => f.properties.cc !== "AQ")).join("path").attr("d", geoPath).each(function (f) { paintLand.call(this, f.properties.cc, choro, by); });
      if (choro) {
        land.selectAll("circle").data(Object.entries(EXTRA).filter(([cc]) => by.has(cc))).join("circle")
          .attr("cx", (d) => proj(d[1])[0]).attr("cy", (d) => proj(d[1])[1]).attr("r", 5).each(function (d) { paintLand.call(this, d[0], choro, by); });
      } else {
        bubbles = worldBubbles();
        drawBubbles();
        if (bubbles.some((b) => b.cc === "ZZ")) {
          layer.append("g").selectAll("text").data([{ x: centerCache.ZZ[0], y: centerCache.ZZ[1] - 12 }]).join("text").attr("x", (d) => d.x).text("Unknown location");
        }
      }
    }
    if (!choro) netLegend("map-legend");
    else $("map-legend").replaceChildren(
      ...STEP_LABELS.map((l, i) => el("span", {}, el("i", { class: "sw", style: `background:var(--q${i})` }), l)),
      el("span", {}, el("i", { class: "sw", style: "background:var(--grid)" }), "none"));
    $("map-cap").textContent = { world: "One bubble per network and country, sized by node count, sliced by OS. Positions are country level.",
      cluster: "Networks grouped by OS mix, sized by node count. Click a bubble or a cluster name.",
      country: "Click a country to list its nodes. Locations are IP geolocation, country level." }[st.view]
      + " Drag to pan, zoom with the buttons, Ctrl + scroll or pinch.";
    svg.call(zoom.transform, keepZoom ? d3.zoomTransform(svg.node()) : d3.zoomIdentity);
    markSelected();
  }
  // highlights the open row on the map, and optionally flies to it
  function markSelected(fly) {
    layer.selectAll(".bub").classed("sel", (b) => st.tab === "as" && b.key === st.open);
    layer.selectAll(".land").classed("sel", (d) => st.tab === "country" && (d.properties ? d.properties.cc : d[0]) === st.open);
    if (fly) flyTo(focusBoxes());
  }
  function showRow(tab, key, fly) {
    st.tab = tab; st.open = key; st.query = ""; st.sort = "n"; st.desc = true; st.limit = 15;
    $("net-filter").value = "";
    drawTabs(); drawNet(); markSelected(fly);
    // only the panel scrolls, so that the row and its nodes are in view
    const panel = $("net-panel"), row = document.querySelector("#net-table tr.open");
    panel.scrollTop += row.getBoundingClientRect().top - panel.getBoundingClientRect().top - 12;
  }
  function netRows() {
    const of = st.tab === "cluster" ? asCluster() : null;
    const keyOf = { as: (n) => n[4], country: (n) => n[5], cluster: (n) => of.get(n[4]) }[st.tab];
    return [...group(netNodes(), keyOf)].map(([key, list]) => {
      const counts = countOS(list);
      const r = { key, list, counts, n: list.length, name: key, sub: "" };
      if (st.tab === "country") r.name = country(key);
      if (st.tab === "cluster") r.sub = CLUSTERS.find((c) => c[0] === key)[1];
      if (st.tab === "as") {
        const [asn, name, cc] = data.ases[key];
        r.name = asn ? name : "No announced AS";
        if (asn) r.sub = `AS${asn}, registered in ${country(cc)}`;
      }
      return r;
    }).sort((a, b) => (st.sort === "name" ? a.name.localeCompare(b.name) : a[st.sort] - b[st.sort]) * (st.desc ? -1 : 1) || b.n - a.n);
  }
  function drawNet() {
    const rows = netRows(), total = sum(rows.map((r) => r.n)), q = st.query.trim().toLowerCase();
    rows.slice().sort((a, b) => b.n - a.n).forEach((r, i) => { r.rank = i + 1; });
    const hits = q ? rows.filter((r) => `${r.name} ${r.sub}`.toLowerCase().includes(q)) : rows;
    $("networks-cap").textContent = `${num(total)} of ${num(nodes.length)} reachable nodes, scan of ${st.scan}. Counts and OS mix cover the classes shown. Select a row to list its nodes.`;
    netLegend("net-legend");
    const th = (key, label, cls) => el("th", { class: cls, "aria-sort": st.sort === key ? (st.desc ? "descending" : "ascending") : undefined },
      el("button", { type: "button", onclick: () => {
        st.desc = st.sort === key ? !st.desc : key !== "name";
        st.sort = key;
        drawNet();
      } }, label + (st.sort === key ? (st.desc ? " ↓" : " ↑") : "")));
    const body = el("tbody");
    const opened = hits.findIndex((r) => r.key === st.open); // listed even when past the limit
    for (const r of hits.filter((_, i) => i < st.limit || i === opened)) {
      const open = st.open === r.key;
      body.append(el("tr", { class: open ? "open" : undefined },
        el("td", { class: "r" }, r.rank),
        el("td", { class: "name" }, el("button", { class: "link", type: "button", "aria-expanded": String(open), onclick: () => {
          st.open = open ? null : r.key;
          drawNet(); markSelected(true);
          if (st.open === null) resetZoom();
        } }, r.name), r.sub ? el("div", { class: "cap", style: "margin:0" }, r.sub) : null),
        el("td", { class: "r" }, num(r.n), el("div", { class: "cap", style: "margin:0" }, pct(r.n, total))),
        el("td", { class: "mixcell" }, mix(r.counts, r.name, false, netClasses()))));
      if (open) body.append(el("tr", { class: "detail" }, el("td", { colspan: 4 }, detail(r))));
    }
    if (!hits.length) body.append(el("tr", {}, el("td", { colspan: 4 }, "Nothing matches.")));
    $("net-table").replaceChildren(el("thead", {}, el("tr", {}, el("th", { class: "r" }, "#"), th("name", { as: "Network", country: "Country", cluster: "Cluster" }[st.tab]),
      th("n", "Nodes", "r"), el("th", {}, "OS mix"))), body);
    $("net-more").hidden = hits.length <= st.limit;
    $("net-more").textContent = `Show more (${num(hits.length - st.limit)} left)`;
  }
  function detail(r) {
    if (st.tab === "cluster") return clusterDetail(r);
    const id = `${st.tab} ${r.key}`;
    if (st.detail.key !== id) st.detail = { key: id, shown: 20 };
    const body = el("tbody"), more = el("button", { type: "button" });
    const add = () => {
      for (const n of r.list.slice(body.children.length, st.detail.shown)) body.append(el("tr", {},
        el("td", {}, el("button", { class: "link", type: "button", onclick: () => goTo(n[0]) }, n[0])),
        el("td", { class: "r" }, n[1]), el("td", {}, OS[n[2]]), el("td", { class: "r" }, n[3] ? `${n[3]}%` : ""), el("td", {}, country(n[5]))));
      more.hidden = st.detail.shown >= r.n;
      more.textContent = `Show more nodes (${num(Math.max(0, r.n - st.detail.shown))} left)`;
    };
    more.onclick = () => { st.detail.shown += 20; add(); };
    add();
    return el("div", {},
      el("p", { class: "cap" }, OS.map((o, i) => r.counts[i] ? `${o} ${num(r.counts[i])}` : "").filter(Boolean).join(" · ")),
      el("div", { class: "scroll-x" }, el("table", {}, el("thead", {}, el("tr", {}, el("th", {}, "IP"), el("th", { class: "r" }, "Port"), el("th", {}, "OS"),
        el("th", { class: "r" }, "Accuracy"), el("th", {}, "Location"))), body)), more);
  }
  function clusterDetail(r) {
    const list = [...group(r.list, (n) => n[4])].sort((a, b) => b[1].length - a[1].length);
    return el("div", { class: "scroll-y" }, el("p", { class: "cap" }, `${num(list.length)} networks`), el("table", {}, el("tbody", {}, ...list.map(([k, l]) =>
      el("tr", {}, el("td", {}, el("button", { class: "link", type: "button", onclick: () => showRow("as", k, true) }, asName(k))),
        el("td", { class: "r" }, num(l.length)))))));
  }
  let drawTabs;

  /* ---------- lookup ---------- */
  // same as shard() in scripts/build_site_data.py
  function shard(ip) {
    let h = 0x811c9dc5;
    for (let i = 0; i < ip.length; i++) h = Math.imul(h ^ ip.charCodeAt(i), 0x01000193) >>> 0;
    return ((h ^ h >>> 8 ^ h >>> 16 ^ h >>> 24) & 0xff).toString(16).padStart(2, "0");
  }
  // canonical address (lowercase, compressed IPv6), or null. A port is dropped.
  function parseIP(text) {
    let s = text.trim().toLowerCase();
    const v4 = /^(\d+\.\d+\.\d+\.\d+)(:\d+)?$/.exec(s);
    if (v4) return v4[1].split(".").every((p) => p === String(+p) && +p < 256) ? v4[1] : null;
    const v6 = /^\[(.+)\](:\d+)?$/.exec(s);
    if (v6) s = v6[1];
    if (!/^[0-9a-f:.]+$/.test(s) || !s.includes(":")) return null;
    try { return new URL(`http://[${s}]/`).hostname.slice(1, -1); } catch { return null; }
  }
  const STATE = { unreachable: "Unreachable", timeout: "Timed out" };
  let request = 0;
  async function lookup(text) {
    const id = ++request, box = $("result");
    const say = (msg) => box.replaceChildren(el("div", { class: "card" }, msg));
    if (!text.trim()) return box.replaceChildren();
    const ip = parseIP(text);
    if (!ip) return say("That is not a valid IPv4 or IPv6 address. Tor, I2P and CJDNS nodes are not scanned.");
    say("Looking up…");
    try {
      const s = await getJSON(`data/ip/${shard(ip)}.json`);
      if (id !== request) return;
      if (!s.ips[ip]) return say(`${ip} is not in any of the ${summary.scans.length} scans. Only nodes listed as public at scan time are probed.`);
      renderIP(ip, s);
    } catch (e) {
      if (id === request) say(e.message);
    }
  }
  function renderIP(ip, s) {
    const rows = s.ips[ip].map(([scan, port, state, os, acc, as, cc, ua]) => ({ scan, date: summary.scans[scan].date, port, state, os, acc,
      as: as === undefined ? null : s.ases[as], cc, ua: ua === undefined ? "" : s.agents[ua] }));
    const last = Math.max(...rows.map((r) => r.scan));
    const latest = rows.filter((r) => r.scan === last).sort((a, b) => (b.state === "reachable") - (a.state === "reachable"))[0];
    const seen = rows.filter((r) => r.state === "reachable").at(-1);
    const main = latest.state === "reachable" ? latest : seen;
    const fact = (label, value, note, big) => el("div", {}, el("dt", {}, label), el("dd", { class: big ? "big" : undefined }, value, note ? el("small", {}, note) : null));
    const asText = (a) => a[0] ? `AS${a[0]} ${a[1]}` : "No announced AS";
    const ports = [...new Set(rows.map((r) => r.port))].sort((a, b) => a - b);
    const stale = last < summary.scans.length - 1;
    const facts = el("dl", { class: "facts" },
      fact("Latest result", latest.state === "reachable" ? latest.os : STATE[latest.state],
        `${latest.state === "reachable" ? (latest.acc ? `${latest.acc}% nmap accuracy` : "no nmap guess") + ", " : ""}port ${latest.port}, ${latest.date}${stale ? ". Not in later node lists" : ""}`, true));
    if (main && main !== latest) facts.append(fact("Last OS seen", main.os, `port ${main.port}, ${main.date}`, true));
    if (main) facts.append(
      fact("Network", asText(main.as), main.as[0] ? `registered in ${country(main.as[2])}` : ""),
      fact("Location", country(main.cc), "IP geolocation"),
      fact("Node software", main.ua || "Not recorded", `as of ${main.date}`));
    const card = el("div", { class: "card" }, el("h3", {}, ip), facts);
    if (!main) card.append(el("p", { class: "cap" }, "This address was never reachable in a scan, so its OS, network, location and software were not recorded."));

    for (const port of ports) {
      const tl = el("div", { class: "tl" });
      summary.scans.forEach((sc, i) => {
        const r = rows.find((x) => x.scan === i && x.port === port);
        const ok = r && r.state === "reachable";
        tl.append(el("div", { class: r ? r.state : "absent" }, el("i", { style: ok ? `background:${color(classIndex(r.os))}` : undefined }),
          ok ? r.os : r ? STATE[r.state] : "Not listed", el("span", {}, sc.date)));
      });
      card.append(el("div", { class: "port" }, `Port ${port}`), tl);
    }

    const body = el("tbody");
    for (const port of ports) {
      let prev = null;
      for (const r of rows.filter((x) => x.port === port)) {
        const ok = r.state === "reachable";
        const td = (value, changed, cls = "") => el("td", { class: `${cls}${changed ? " chg" : ""}`, title: changed ? "Changed since the previous reachable scan" : undefined }, value);
        const chg = (f) => ok && prev && f(prev) && f(r) && f(prev) !== f(r);
        body.append(el("tr", {}, td(r.date), td(String(port), false, "r"), td(ok ? "Reachable" : STATE[r.state]),
          td(ok ? r.os : "", chg((x) => x.os)), td(ok && r.acc ? `${r.acc}%` : "", false, "r"),
          td(ok ? asText(r.as) : "", chg((x) => x.as[0])), td(ok ? country(r.cc) : "", chg((x) => x.cc)), td(r.ua || (ok ? "Not recorded" : ""), chg((x) => x.ua))));
        if (ok) prev = r;
      }
    }
    card.append(el("details", { class: "hist", open: true }, el("summary", {}, "Scan history (changes highlighted)"), el("div", { class: "scroll-x" }, el("table", {},
      el("thead", {}, el("tr", {}, ...["Date", "Port", "State", "OS", "Accuracy", "Network", "Location", "Software"].map((h) => el("th", { class: h === "Port" || h === "Accuracy" ? "r" : undefined }, h)))), body))),
    el("p", { class: "cap", style: "margin-top:12px" }, "\"Not listed\" means the address and port were not in that scan's node list. A guess can describe a router in front of the node. ",
      el("a", { href: "https://github.com/ViniciusCestarii/bitcoin-node-os-fingerprint/blob/master/docs/limitations.md" }, "Limitations")));
    $("result").replaceChildren(card);
    // on narrow screens start at the latest scan
    for (const tl of card.querySelectorAll(".tl")) tl.scrollLeft = tl.scrollWidth;
  }
  function goTo(text) {
    const hash = "#ip=" + encodeURIComponent(parseIP(text) || text.trim());
    if (location.hash === hash) readHash(); else location.hash = hash;
  }
  function readHash() {
    if (!location.hash.startsWith("#ip=")) return;
    let text = location.hash.slice(4);
    try { text = decodeURIComponent(text); } catch { /* malformed escape: search it as typed */ }
    $("ip").value = text;
    lookup(text);
    $("lookup").scrollIntoView();
  }
  $("search").onsubmit = (e) => { e.preventDefault(); goTo($("ip").value); };
  addEventListener("hashchange", readHash);

  /* ---------- about ---------- */
  async function drawAbout() {
    const row = (label, f) => el("tr", {}, el("td", {}, label), ...summary.scans.map((s) => el("td", { class: "r" }, num(f(s)))));
    $("all-table").replaceChildren(
      el("thead", {}, el("tr", {}, el("th", {}, "Hosts"), ...summary.scans.map((s) => el("th", { class: "r" }, s.date)))),
      el("tbody", {}, ...["reachable", "unreachable", "timeout"].map((k) => row(k === "timeout" ? "Timed out" : k[0].toUpperCase() + k.slice(1), (s) => s[4].states[k] + s[6].states[k])),
        ...[["IPv4", 4], ["IPv6", 6]].flatMap(([n, f]) => OS.map((o, i) => row(`${n} ${o}`, (s) => s[f].os[i])))));
    const { files } = await getJSON("data/index.json");
    $("downloads").replaceChildren(...files.map((f) => el("li", {}, el("a", { href: `data/${f}`, download: true }, f))));
  }

  /* ---------- boot ---------- */
  const fail = (e) => { $("error").hidden = false; $("error").textContent = e.message; };
  let drawn = false; // the first draw fills empty sections, so there is nothing to hold
  function drawScan() {
    nodes = data.nodes.filter((n) => inFamily(n[0]));
    hideTip();
    // sections above can change height: keep the one being read where it is
    const sections = [...document.querySelectorAll("section")];
    const reading = sections.find((s) => s.getBoundingClientRect().bottom > innerHeight / 2) || sections.at(-1);
    const top = reading.getBoundingClientRect().top;
    drawOverview(); drawTrends(); drawVersions(); drawNet(); drawMap();
    if (drawn) scrollBy({ top: reading.getBoundingClientRect().top - top, behavior: "instant" });
    drawn = true;
  }
  let scanRequest = 0;
  async function loadScan(date) {
    const id = ++scanRequest;
    const d = await getJSON(`data/enriched/scan-${date}.json`);
    if (id !== scanRequest) return;
    st.scan = date; data = d; st.open = null;
    $("error").hidden = true;
    drawScan();
  }

  // highlight the section being read
  const links = [...document.querySelectorAll(".bar nav a")];
  const spy = () => {
    let on = links[0];
    for (const a of links) if (document.querySelector(a.getAttribute("href")).getBoundingClientRect().top < 180) on = a;
    if (innerHeight + scrollY >= document.body.scrollHeight - 2) on = links.at(-1);
    links.forEach((a) => a.classList.toggle("on", a === on));
  };
  addEventListener("scroll", spy, { passive: true });

  try {
    [summary, geo] = await Promise.all([getJSON("data/summary.json"), getJSON("vendor/countries.json")]);
    const dates = summary.scans.map((s) => s.date);
    const want = new URLSearchParams(location.search).get("scan");
    $("scan").append(...[...dates].reverse().map((d) => el("option", { value: d }, d)));
    $("scan").value = dates.includes(want) ? want : dates.at(-1);
    $("scan").onchange = () => {
      history.replaceState(null, "", `?scan=${$("scan").value}${location.hash}`);
      loadScan($("scan").value).catch(fail);
    };
    segmented("family", [["all", "All IPs"], ["4", "IPv4"], ["6", "IPv6"]], "family", () => { st.open = null; drawScan(); });
    $("unknown").onchange = () => { st.unknown = $("unknown").checked; st.hidden.clear(); st.hiddenVersions.clear(); st.hiddenNet.clear(); drawScan(); };
    segmented("trend-mode", [["share", "Share"], ["count", "Count"]], "mode", drawTrends);
    segmented("map-view", [["world", "World"], ["cluster", "Clusters"], ["country", "Countries"]], "view", () => drawMap());
    $("map-zoom").append(...[["+", "Zoom in", () => svg.call(zoom.scaleBy, 1.6)], ["-", "Zoom out", () => svg.call(zoom.scaleBy, 1 / 1.6)], ["Reset", "Reset view", resetZoom]]
      .map(([t, label, onclick]) => el("button", { type: "button", "aria-label": label, onclick }, t)));
    $("min-n").onchange = () => { st.minN = +$("min-n").value; drawMap(); };
    $("place").onchange = () => { st.place = $("place").value; drawMap(); };
    drawTabs = segmented("net-tab", [["as", "Networks (AS)"], ["country", "Countries"], ["cluster", "Clusters"]], "tab", () => { st.open = null; st.limit = 15; drawNet(); markSelected(); resetZoom(); });
    $("net-filter").oninput = () => { st.query = $("net-filter").value; st.limit = 15; drawNet(); };
    $("net-more").onclick = () => { st.limit += 25; drawNet(); };
    if (location.hash.startsWith("#ip=")) readHash();
    await loadScan($("scan").value);
    await drawAbout();
    // the sections were empty when the browser handled the fragment
    const target = location.hash && !location.hash.startsWith("#ip=") && document.getElementById(location.hash.slice(1));
    if (target) target.scrollIntoView();
    spy();
  } catch (e) { fail(e); }
})();
