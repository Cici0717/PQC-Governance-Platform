/**
 * Project View 01: Target System Profile (Dynamic & Multi-Project Ready)
 */
window.renderView1System = function () {
  const { esc, getShards, getActiveProject, jumpToGc, jumpToEvidence } = window.PqcApp;
  const { system, evidence, risk, rules } = getShards();
  const proj = getActiveProject();
  const K = risk.summary_kpis;
  const rt = evidence.enabling_baseline.runtime_baseline;

  document.getElementById('v1ProjectTitle').textContent = `01｜目标系统画像：${proj ? proj.name : risk.baseline.system_name}`;
  document.getElementById('v1ProjectSub').textContent = `${rt.build_tool || 'Java'} 生态 · Java ${rt.jdk_toolchain_version || 'Unknown'} — 面积表资产规模，颜色深浅表量子风险热度。`;
  document.getElementById('v1CommitBadge').textContent = `基线：${risk.baseline.version_tag || 'Static'}`;

  // 1. Typical Transaction Bridge
  document.getElementById('txFlowContainer').innerHTML = (rules.tx_bridge_steps || [])
    .map(
      (s) => `<div class="tx-step" data-tx-gc="${esc(s.primary_gc)}">
        <div class="tx-step-head">${esc(s.step)}</div>
        <div class="tx-step-body">${esc(s.desc)}</div>
        <div class="tx-step-gc">${(s.badges || []).map((b) => `<span class="pill ${esc(b.style)}">${esc(b.text)}</span>`).join('')}</div>
      </div>`
    )
    .join('');
  document.querySelectorAll('[data-tx-gc]').forEach((el) => el.addEventListener('click', () => jumpToGc(el.dataset.txGc)));

  // 2. Compact KPIs
  document.getElementById('v1Kpis').innerHTML = [
    { label: '入图核心资产', val: K.in_graph_assets.toLocaleString(), sub: `全仓 ${K.total_repo_files.toLocaleString()} · 剥离噪音 ${K.noise_files.toLocaleString()}` },
    { label: '业务域 / 分组结构', val: `${K.l1_domains} 域 / ${K.l2_subdomains} 子域`, sub: `生产 Java ${K.prod_java.toLocaleString()} · 非Java ${K.core_non_java}` },
    { label: '构建模块与依赖', val: `${K.gradle_modules} 模块`, sub: `${system.module_stats.prod_dependency_edges} 条生产模块依赖边` },
    { label: '运行时使能底座', val: `Java ${rt.jdk_toolchain_version || 'Unknown'}`, sub: `Spring Boot ${rt.spring_boot_version || 'N/A'}` },
  ]
    .map((c) => `<div class="kpi-card"><div class="kpi-label">${c.label}</div><div class="kpi-val">${c.val}</div><div class="kpi-sub">${c.sub}</div></div>`)
    .join('');

  // 3. 3-Level Drill-Down Treemap (Size = Asset Count, Color Intensity = Quantum Risk)
  const drillState = { l1Id: null, l2Id: null, pkgName: null };

  function getQuantumRiskColor(qvCount, cryptoCount) {
    if (qvCount >= 15) return '#991b1b';
    if (qvCount >= 5) return '#dc2626';
    if (qvCount >= 1) return '#ea580c';
    if (cryptoCount > 0) return '#d97706';
    return '#64748b';
  }

  function getQuantumRiskLabel(qvCount, cryptoCount) {
    if (qvCount >= 15) return '极高量子风险';
    if (qvCount >= 5) return '高量子风险';
    if (qvCount >= 1) return '中低量子风险';
    if (cryptoCount > 0) return '仅经典密码';
    return '无直接密码(依赖底座)';
  }

  function layoutTreemap(items, x, y, w, h) {
    if (!items.length || w <= 0 || h <= 0) return [];
    const sorted = [...items].sort((a, b) => b.val - a.val);
    const total = sorted.reduce((s, i) => s + Math.max(1, i.val), 0);
    const rects = [];
    function split(arr, rx, ry, rw, rh, sum) {
      if (arr.length === 1) { rects.push({ ...arr[0], x: rx, y: ry, w: rw, h: rh }); return; }
      let acc = 0, cut = 0;
      for (let i = 0; i < arr.length - 1; i++) { acc += Math.max(1, arr[i].val); cut = i + 1; if (acc >= sum / 2) break; }
      const left = arr.slice(0, cut), right = arr.slice(cut), ratio = acc / sum;
      if (rw >= rh) { const lw = rw * ratio; split(left, rx, ry, lw, rh, acc); split(right, rx + lw, ry, rw - lw, rh, sum - acc); }
      else { const lh = rh * ratio; split(left, rx, ry, rw, lh, acc); split(right, rx, ry + lh, rw, rh - lh, sum - acc); }
    }
    split(sorted, x, y, w, h, total);
    return rects;
  }

  function renderDrilldown() {
    const tree = system.v1_drilldown_tree || [];
    const l1Obj = drillState.l1Id ? tree.find((d) => d.l1_id === drillState.l1Id) : null;
    const l2Obj = l1Obj && drillState.l2Id ? l1Obj.subdomains.find((s) => s.l2_id === drillState.l2Id) : null;

    let crumbs = `<button class="crumb-btn" id="cbRoot">全部 ${tree.length} 个一级域/分组 (${K.in_graph_assets.toLocaleString()})</button>`;
    if (l1Obj) crumbs += ` <span>›</span> <button class="crumb-btn" id="cbL1">${esc(l1Obj.l1_id)} ${esc(l1Obj.l1_name)} (${l1Obj.total_assets})</button>`;
    if (l2Obj) crumbs += ` <span>›</span> <span class="crumb-cur">${esc(l2Obj.l2_id)} ${esc(l2Obj.name)} (${l2Obj.total_assets})</span>`;
    document.getElementById('drillCrumbs').innerHTML = crumbs;
    document.getElementById('cbRoot').onclick = () => { drillState.l1Id = null; drillState.l2Id = null; drillState.pkgName = null; renderDrilldown(); };
    if (l1Obj) document.getElementById('cbL1').onclick = () => { drillState.l2Id = null; drillState.pkgName = null; renderDrilldown(); };

    const W = 580, H = 326;
    const l1RiskMap = Object.fromEntries((risk.l1_domains || []).map((x) => [x.l1_id, x]));
    let items = [], level = 1;
    if (!l1Obj) {
      level = 1;
      items = tree.map((d) => {
        const qv = d.direct_qv || 0, cf = d.direct_findings || 0, ap = d.direct_antipatterns || 0;
        const rk = l1RiskMap[d.l1_id];
        const gcsTxt = rk && rk.linked_gcs && rk.linked_gcs.length ? rk.linked_gcs.map((g) => `${g.gc_id}(${g.priority})`).join('、') : '无';
        const badge = qv > 0 ? `脆弱:${qv}/密码:${cf}` : (cf > 0 ? `经典:${cf}` : `${d.subdomains.length}子域`);
        return {
          id: d.l1_id, title: d.l1_id, sub: d.l1_name.replace(/域$/, ''), val: d.total_assets,
          color: getQuantumRiskColor(qv, cf), badge,
          tipHtml: `<div class="tt-title">${esc(d.l1_id + ' ' + d.l1_name)}</div>
            <div class="tt-sub">${esc(d.bian_reference || '')}</div>
            <div class="tt-row"><span class="tt-k">入图资产规模</span><span class="tt-v">${d.total_assets} 文件 (${d.subdomains.length} 子域 · ${d.modules.length} 模块)</span></div>
            <div class="tt-row"><span class="tt-k">量子风险热度</span><span class="tt-v">${esc(getQuantumRiskLabel(qv, cf))}</span></div>
            <div class="tt-row"><span class="tt-k">直接密码 / 脆弱 / 反模式</span><span class="tt-v">${cf} / ${qv} / ${ap}</span></div>
            <div class="tt-row"><span class="tt-k">关联密码图组件</span><span class="tt-v">${esc(gcsTxt)}</span></div>`,
        };
      });
    } else if (!l2Obj) {
      level = 2;
      items = l1Obj.subdomains.map((s) => {
        const qv = s.qv_hits || 0, cf = s.crypto_hits || 0;
        const badge = qv > 0 ? `脆弱:${qv}/密码:${cf}` : (cf > 0 ? `经典:${cf}` : `${s.package_count}包`);
        return {
          id: s.l2_id, title: s.l2_id, sub: s.name, val: s.total_assets,
          color: getQuantumRiskColor(qv, cf), badge,
          tipHtml: `<div class="tt-title">${esc(s.l2_id + ' ' + s.name)}</div>
            <div class="tt-sub">${esc(s.description || s.official_feature || '子域/分组')}</div>
            <div class="tt-row"><span class="tt-k">资产与包规模</span><span class="tt-v">${s.total_assets} 文件 · ${s.package_count} 代码包</span></div>
            <div class="tt-row"><span class="tt-k">量子风险热度</span><span class="tt-v">${esc(getQuantumRiskLabel(qv, cf))} (脆弱 ${qv} / 密码 ${cf})</span></div>`,
        };
      });
    } else {
      level = 3;
      items = l2Obj.packages.slice(0, 16).map((p) => {
        const qv = p.qv_hits || 0, cf = p.crypto_hits || 0;
        const badge = qv > 0 ? `脆弱:${qv}` : (cf > 0 ? `经典:${cf}` : `${p.modules.length}模块`);
        return {
          id: p.package, title: p.package.split('.').slice(-1)[0].slice(0, 14), sub: p.is_split_package ? '跨模块包' : `${p.file_count}文件`, val: p.file_count,
          color: getQuantumRiskColor(qv, cf), badge,
          tipHtml: `<div class="tt-title" style="word-break:break-all;">${esc(p.package)}</div>
            <div class="tt-row"><span class="tt-k">包内文件数</span><span class="tt-v">${p.file_count} 个</span></div>
            <div class="tt-row"><span class="tt-k">所属模块</span><span class="tt-v">${esc(p.modules.join(', '))}</span></div>
            <div class="tt-row"><span class="tt-k">量子风险热度</span><span class="tt-v">${esc(getQuantumRiskLabel(qv, cf))} (脆弱 ${qv} / 密码 ${cf})</span></div>`,
        };
      });
    }

    const itemById = Object.fromEntries(items.map((it) => [it.id, it]));
    let tipEl = document.getElementById('vizFloatTooltip');
    if (!tipEl) {
      tipEl = document.createElement('div');
      tipEl.id = 'vizFloatTooltip';
      tipEl.className = 'viz-tooltip';
      document.body.appendChild(tipEl);
    }
    tipEl.style.display = 'none';

    const rects = layoutTreemap(items, 2, 2, W - 4, H - 4);
    document.getElementById('bubbleStage').innerHTML = rects.length
      ? `<svg width="100%" height="100%" viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet">${rects.map((b) => {
          const isSel = level === 3 && drillState.pkgName === b.id, rw = Math.max(0, b.w - 4), rh = Math.max(0, b.h - 4);
          const maxChars = Math.max(4, Math.floor((rw - 14) / 10.5));
          const fitSub = b.sub.length > maxChars ? b.sub.slice(0, maxChars - 1) + '…' : b.sub;
          return `<g class="drill-bubble" data-level="${level}" data-id="${esc(b.id)}" style="cursor:pointer;">
            <rect x="${(b.x + 2).toFixed(1)}" y="${(b.y + 2).toFixed(1)}" width="${rw.toFixed(1)}" height="${rh.toFixed(1)}" rx="6" fill="${b.color}" fill-opacity="${isSel ? 0.96 : 0.85}" stroke="${isSel ? '#0f172a' : '#fff'}" stroke-width="${isSel ? 2.6 : 1.4}"/>
            ${rw > 38 && rh > 18 ? `<text x="${(b.x + 8).toFixed(1)}" y="${(b.y + 18).toFixed(1)}" font-size="${rw > 110 ? 12 : 10.5}" font-weight="800" fill="#fff">${esc(b.title)}</text>` : ''}
            ${rw > 58 && rh > 34 ? `<text x="${(b.x + 8).toFixed(1)}" y="${(b.y + 33).toFixed(1)}" font-size="10.5" fill="#f8fafc">${esc(fitSub)}</text>` : ''}
            ${rw > 94 && rh > 50 ? `<text x="${(b.x + 8).toFixed(1)}" y="${(b.y + 48).toFixed(1)}" font-size="${rw > 125 ? 10 : 9.2}" font-weight="700" fill="#e2e8f0">${b.val} 资产 · ${esc(b.badge)}</text>` : ''}
          </g>`;
        }).join('')}</svg>`
      : '<div style="margin:auto;color:#64748b;">暂无可下钻资产数据</div>';

    document.querySelectorAll('.drill-bubble').forEach((g) => {
      g.addEventListener('click', () => {
        tipEl.style.display = 'none';
        const lv = Number(g.dataset.level), id = g.dataset.id;
        if (lv === 1) { drillState.l1Id = id; drillState.l2Id = null; drillState.pkgName = null; }
        else if (lv === 2) { drillState.l2Id = id; drillState.pkgName = null; }
        else if (lv === 3) { drillState.pkgName = id; }
        renderDrilldown();
      });
      g.addEventListener('mouseenter', (ev) => {
        const it = itemById[g.dataset.id];
        if (!it) return;
        tipEl.innerHTML = it.tipHtml;
        tipEl.style.display = 'block';
        const tx = Math.min(window.innerWidth - tipEl.offsetWidth - 14, ev.clientX + 14);
        const ty = Math.min(window.innerHeight - tipEl.offsetHeight - 14, ev.clientY + 14);
        tipEl.style.left = Math.max(10, tx) + 'px';
        tipEl.style.top = Math.max(10, ty) + 'px';
      });
      g.addEventListener('mousemove', (ev) => {
        if (tipEl.style.display !== 'block') return;
        const tx = Math.min(window.innerWidth - tipEl.offsetWidth - 14, ev.clientX + 14);
        const ty = Math.min(window.innerHeight - tipEl.offsetHeight - 14, ev.clientY + 14);
        tipEl.style.left = Math.max(10, tx) + 'px';
        tipEl.style.top = Math.max(10, ty) + 'px';
      });
      g.addEventListener('mouseleave', () => { tipEl.style.display = 'none'; });
    });

    const insp = document.getElementById('drillInspector');
    if (!l1Obj) {
      insp.innerHTML = `<div style="font-weight:700;font-size:14px;margin-bottom:6px;">第 1 层：一级域 / 模块分组总览 (${tree.length})</div>
        <div style="font-size:12px;color:#64748b;margin-bottom:10px;">面积 = 资产规模，颜色深浅 = 量子风险热度。点击任意项下钻。</div>
        ${tree.map((d) => {
          const rk = l1RiskMap[d.l1_id];
          const gcsHtml = rk && rk.linked_gcs && rk.linked_gcs.length ? rk.linked_gcs.map((g) => `<span class="pill ${g.tier === 'HIGH' ? 'pill-red' : 'pill-amber'}" style="font-size:10.5px;padding:1px 6px;">${g.gc_id}</span>`).join(' ') : '';
          return `<div class="pkg-item" data-pick-l1="${d.l1_id}">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;"><strong>${d.l1_id} ${esc(d.l1_name)}</strong><span class="pill pill-blue">${d.total_assets} 资产</span></div>
            <div style="font-size:11.5px;color:#475569;margin-top:3px;">${d.subdomains.length} 子域 · ${d.modules.length} 模块 ${d.direct_findings ? `· <strong style="color:#dc2626">量子脆弱 ${d.direct_qv || 0} / 密码 ${d.direct_findings}</strong>` : '· 无直接密码（依赖共享底座）'}</div>
            ${gcsHtml ? `<div style="margin-top:4px;display:flex;gap:4px;flex-wrap:wrap;align-items:center;"><span style="font-size:11px;color:#64748b;">关联组件：</span>${gcsHtml}</div>` : ''}
          </div>`;
        }).join('')}`;
      insp.querySelectorAll('[data-pick-l1]').forEach((el) => el.addEventListener('click', () => { drillState.l1Id = el.dataset.pickL1; drillState.l2Id = null; drillState.pkgName = null; renderDrilldown(); }));
    } else if (!l2Obj) {
      insp.innerHTML = `<div style="font-weight:700;font-size:14px;margin-bottom:4px;">第 2 层：${esc(l1Obj.l1_id)} ${esc(l1Obj.l1_name)}</div>
        <div style="margin-bottom:8px;display:flex;gap:5px;flex-wrap:wrap;">${l1Obj.modules.map((m) => `<span class="chip">${esc(m)}</span>`).join('')}</div>
        ${l1Obj.subdomains.map((s) => `<div class="pkg-item" data-pick-l2="${s.l2_id}">
          <div style="display:flex;justify-content:space-between;align-items:center;"><strong>${s.l2_id} ${esc(s.name)}</strong><span class="pill ${(s.qv_hits || 0) > 0 ? 'pill-red' : (s.crypto_hits > 0 ? 'pill-amber' : 'pill-blue')}">${s.total_assets} 文件${(s.qv_hits || 0) > 0 ? ` · 脆弱 ${s.qv_hits}` : (s.crypto_hits > 0 ? ` · 经典 ${s.crypto_hits}` : '')}</span></div>
        </div>`).join('')}`;
      insp.querySelectorAll('[data-pick-l2]').forEach((el) => el.addEventListener('click', () => { drillState.l2Id = el.dataset.pickL2; drillState.pkgName = null; renderDrilldown(); }));
    } else {
      const activePkg = drillState.pkgName ? l2Obj.packages.find((p) => p.package === drillState.pkgName) : l2Obj.packages[0];
      insp.innerHTML = `<div style="font-weight:700;font-size:14px;margin-bottom:4px;">第 3 层：${esc(l2Obj.l2_id)} ${esc(l2Obj.name)} — 代码包与文件</div>
        <div style="font-size:11.5px;color:#64748b;margin-bottom:8px;">共 ${l2Obj.package_count} 个代码包/目录</div>
        ${l2Obj.packages.map((p) => {
          const isAct = activePkg && activePkg.package === p.package;
          return `<div class="pkg-item ${isAct ? 'active' : ''}" data-pick-pkg="${esc(p.package)}">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
              <code class="mono">${esc(p.package)}</code>
              <span style="white-space:nowrap;">${p.crypto_hits > 0 ? `<span class="pill pill-red">密码 ${p.crypto_hits}</span> ` : ''}<span class="pill pill-gray">${p.file_count}</span></span>
            </div>
            ${isAct ? `<div style="margin-top:8px;padding-top:8px;border-top:1px dashed #cbd5e1;font-size:11.5px;">
              ${p.sample_files.map((sf) => `<div style="margin:3px 0;display:flex;justify-content:space-between;gap:8px;align-items:center;">
                <code class="mono ${sf.crypto ? 'jump-file-evidence' : ''}" data-file="${esc(sf.name)}" style="${sf.crypto ? 'background:#fef2f2;color:#b91c1c;font-weight:700;cursor:pointer;text-decoration:underline;' : ''}">${esc(sf.name)}${sf.crypto ? ' ↗' : ''}</code>
                <span style="color:#64748b;white-space:nowrap;">${esc(sf.layer)}</span>
              </div>`).join('')}
            </div>` : ''}
          </div>`;
        }).join('')}`;
      insp.querySelectorAll('[data-pick-pkg]').forEach((el) => el.addEventListener('click', (ev) => {
        if (ev.target.classList.contains('jump-file-evidence')) return;
        drillState.pkgName = el.dataset.pickPkg; renderDrilldown();
      }));
      insp.querySelectorAll('.jump-file-evidence').forEach((el) => el.addEventListener('click', (ev) => {
        ev.stopPropagation(); jumpToEvidence(el.dataset.file, 'v5t1', 'ALL');
      }));
    }
  }
  renderDrilldown();

  // 4. Heatmap
  const hm = system.v1_heatmap;
  const hmMax = Math.max(...hm.rows.flatMap((r) => Object.values(r.cells)), 1);
  const heatColor = (v) => (!v ? '#ffffff' : `rgba(37, 99, 235, ${(0.08 + (Math.log1p(v) / Math.log1p(hmMax)) * 0.68).toFixed(2)})`);
  document.getElementById('heatmapWrap').innerHTML = `<table class="hm-table">
    <thead><tr><th>一级域/分组 (点击行下钻)</th>${hm.columns.map((c) => `<th>${esc(c.label)}</th>`).join('')}<th>合计</th></tr></thead>
    <tbody>${hm.rows.map((r) => `<tr class="hm-row" data-hm-l1="${r.l1_id}">
      <td class="hm-domain"><strong>${r.l1_id}</strong> ${esc(r.l1_name)}</td>
      ${hm.columns.map((c) => { const v = r.cells[c.key] || 0; const dark = Math.log1p(v) / Math.log1p(hmMax) > 0.62; return `<td style="background:${heatColor(v)};color:${dark ? '#fff' : '#0f172a'};font-weight:${v > 0 ? 700 : 400};">${v || '·'}</td>`; }).join('')}
      <td style="font-weight:800;background:#f8fafc;">${r.total}</td>
    </tr>`).join('')}</tbody></table>`;
  document.querySelectorAll('[data-hm-l1]').forEach((tr) => tr.addEventListener('click', () => {
    drillState.l1Id = tr.dataset.hmL1; drillState.l2Id = null; drillState.pkgName = null;
    renderDrilldown();
    document.getElementById('drillCrumbs').scrollIntoView({ behavior: 'smooth', block: 'center' });
  }));

  // 5. Module Dependency Graph
  const mTopo = system.v1_module_topology;
  const tierY = [24, 108, 198, 288];
  const tierColors = [
    { fill: '#eff6ff', stroke: '#2563eb', text: '#1e3a8a' },
    { fill: '#ecfdf5', stroke: '#059669', text: '#065f46' },
    { fill: '#fffbeb', stroke: '#d97706', text: '#92400e' },
    { fill: '#f5f3ff', stroke: '#7c3aed', text: '#5b21b6' },
  ];
  const modPos = {}, MW = 1040, MH = 360;
  [0, 1, 2, 3].forEach((t) => {
    const arr = (mTopo.nodes || []).filter((n) => n.tier === t), bw = t === 0 ? 220 : (arr.length >= 7 ? 132 : 146), gap = 12;
    let sx = (MW - (arr.length * bw + (arr.length - 1) * gap)) / 2;
    arr.forEach((n) => { modPos[n.id] = { ...n, x: sx, y: tierY[t], w: bw, h: 46 }; sx += bw + gap; });
  });
  const defaultModHint = '<div class="callout-body">提示：点击上方任意模块，查看其依赖关系、归属业务域与 Top 5 代码包。</div>';
  function renderModGraph(activeMod) {
    const depsOf = activeMod ? new Set(mTopo.edges.filter((e) => e.source === activeMod).map((e) => e.target)) : new Set();
    const callersOf = activeMod ? new Set(mTopo.edges.filter((e) => e.target === activeMod).map((e) => e.source)) : new Set();
    const edgeSvg = mTopo.edges.map((e) => {
      const s = modPos[e.source], t = modPos[e.target]; if (!s || !t) return '';
      const x1 = s.x + s.w / 2, y1 = s.y + s.h, x2 = t.x + t.w / 2, y2 = t.y, my = (y1 + y2) / 2;
      let col = '#cbd5e1', op = 0.45, sw = 1.1;
      if (activeMod) {
        if (e.source === activeMod) { col = '#2563eb'; op = 0.92; sw = 2.2; }
        else if (e.target === activeMod) { col = '#dc2626'; op = 0.92; sw = 2.2; }
        else { op = 0.08; }
      }
      return `<path d="M ${x1} ${y1} C ${x1} ${my}, ${x2} ${my}, ${x2} ${y2}" fill="none" stroke="${col}" stroke-width="${sw}" opacity="${op}"/>`;
    }).join('');
    const nodeSvg = Object.values(modPos).map((n) => {
      const st = tierColors[n.tier] || tierColors[0], isAct = activeMod === n.id, isRel = !activeMod || isAct || depsOf.has(n.id) || callersOf.has(n.id);
      return `<g class="mod-node" data-mod="${esc(n.id)}" style="cursor:pointer;opacity:${isRel ? 1 : 0.22};">
        <rect x="${n.x}" y="${n.y}" width="${n.w}" height="${n.h}" rx="8" fill="${st.fill}" stroke="${isAct ? '#0f172a' : st.stroke}" stroke-width="${isAct ? 2.6 : 1.4}"/>
        <text x="${n.x + n.w / 2}" y="${n.y + 19}" text-anchor="middle" font-size="11" font-weight="700" fill="${st.text}">${esc(n.id.replace(/^fineract-/, '').slice(0, 18))}</text>
        <text x="${n.x + n.w / 2}" y="${n.y + 35}" text-anchor="middle" font-size="10" fill="#64748b">${n.java_count} Java</text>
      </g>`;
    }).join('');
    document.getElementById('modGraphSvgWrap').innerHTML = `<svg width="100%" height="${MH}" viewBox="0 0 ${MW} ${MH}">${edgeSvg}${nodeSvg}</svg>`;
    document.querySelectorAll('.mod-node').forEach((g) => g.addEventListener('click', () => {
      const next = activeMod === g.dataset.mod ? null : g.dataset.mod;
      renderModGraph(next);
      const box = document.getElementById('modDetailBox');
      if (!next) { box.innerHTML = defaultModHint; return; }
      const info = modPos[next];
      const up = mTopo.edges.filter((e) => e.target === next).map((e) => e.source);
      const dn = mTopo.edges.filter((e) => e.source === next).map((e) => e.target);
      box.innerHTML = `<div class="callout-title">${esc(info.id)} <span class="pill pill-blue">${esc(info.tier_label)}</span> <span class="pill pill-gray">${info.java_count} Java</span></div>
        <div class="callout-body">
          <div><strong>主要归属域：</strong>${info.top_l1s.map((x) => `<code class="mono">${esc(x)}</code>`).join(' ')}</div>
          <div style="margin-top:4px;"><strong style="color:#2563eb;">依赖下游 (${dn.length})：</strong>${dn.length ? dn.map((x) => `<code class="mono">${esc(x)}</code>`).join(' ') : '无'}</div>
          <div style="margin-top:4px;"><strong style="color:#dc2626;">被上游依赖 (${up.length})：</strong>${up.length ? up.map((x) => `<code class="mono">${esc(x)}</code>`).join(' ') : '无'}</div>
          <div style="margin-top:4px;"><strong>Top 5 代码包：</strong>${info.top_packages.map((p) => `<code class="mono">${esc(p)}</code>`).join(' ')}</div>
        </div>`;
    }));
  }
  renderModGraph(null);
  document.getElementById('modDetailBox').innerHTML = defaultModHint;
  document.getElementById('resetModGraphBtn').onclick = () => {
    renderModGraph(null);
    document.getElementById('modDetailBox').innerHTML = defaultModHint;
  };

  // 6. Reconciliation Drawer
  const tot = Math.max(K.total_repo_files, 1);
  const pJava = (K.prod_java / tot * 100).toFixed(1);
  const pNonJ = (K.core_non_java / tot * 100).toFixed(1);
  const pNoise = (K.noise_files / tot * 100).toFixed(1);
  document.getElementById('reconcileBarWrap').innerHTML = `
    <div style="height:22px;border-radius:8px;overflow:hidden;display:flex;background:#f1f5f9;">
      <div style="width:${pJava}%;background:#2563eb;"></div><div style="width:${pNonJ}%;background:#10b981;"></div><div style="width:${pNoise}%;background:#cbd5e1;"></div>
    </div>
    <div style="display:flex;gap:14px;font-size:12px;margin-top:8px;color:#475569;flex-wrap:wrap;">
      <span><span class="dot" style="background:#2563eb;"></span>正式 Java ${K.prod_java.toLocaleString()} (${pJava}%)</span>
      <span><span class="dot" style="background:#10b981;"></span>核心非 Java ${K.core_non_java} (${pNonJ}%)</span>
      <span><span class="dot" style="background:#cbd5e1;"></span>剥离噪音 ${K.noise_files.toLocaleString()} (${pNoise}%)</span>
    </div>`;
  const nm = system.reconciliation.noise_by_category || {};
  const nTot = Math.max(K.noise_files, 1);
  document.getElementById('reconcileList').innerHTML = [
    { name: 'N1 测试代码与 BDD (剥离)', cnt: nm.N1_TEST_AND_BDD?.count || 0 },
    { name: 'N2 文档与图片 (剥离)', cnt: nm.N2_DOCS_AND_DIAGRAMS?.count || 0 },
    { name: 'N3 CI/CD 与脚本 (剥离)', cnt: nm.N3_CICD_RELEASE_AND_TOOLING?.count || 0 },
    { name: 'N4 其他/历史静态文件 (剥离)', cnt: nm.N4_LEGACY_DB_DUMPS?.count || 0 },
  ].map((it) => `<div class="bar-row"><div class="bar-name">${it.name}</div><div class="bar-track"><div class="bar-fill" style="width:${Math.max(2, it.cnt / nTot * 100)}%;background:#94a3b8;"></div></div><div class="bar-num">${it.cnt}</div></div>`).join('');

  document.getElementById('nonJavaTableBody').innerHTML = Object.entries(system.reconciliation.core_non_java_by_category || {})
    .map(([k, v]) => `<tr><td><code class="mono">${esc(k)}</code></td><td><strong>${v}</strong></td></tr>`).join('');

  const drawerBtn = document.getElementById('reconcileDrawerBtn');
  const drawerBody = document.getElementById('reconcileDrawerBody');
  if (drawerBtn && drawerBody) {
    drawerBtn.onclick = () => {
      const open = drawerBody.classList.toggle('open');
      drawerBtn.querySelector('.drawer-arrow').textContent = open ? '收起对账详情 ▲' : '展开核查全仓文件对账明细 ▼';
    };
  }
};
