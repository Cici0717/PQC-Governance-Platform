/**
 * Project View 04: Dynamic ETSI 3-Column Dependency Topology, GC Playbooks & Libraries
 */
window.renderView4Graph = function () {
  const { esc, getShards, hooks, jumpToEvidence } = window.PqcApp;
  const { evidence, risk, rules } = getShards();
  const K = risk.summary_kpis;

  document.getElementById('v4GraphBadge').textContent = `${K.graph_nodes} 节点 · ${K.graph_edges} 定向边 · ${K.graph_cycles} 循环依赖`;

  // Pre-aggregate modules & files per GC
  const gcScope = {};
  (risk.risk_matrix || []).forEach((r) => {
    gcScope[r.graph_component_id] = { modules: new Set(), files: new Set(), invCount: 0, apCount: 0 };
  });
  (evidence.inventory || []).forEach((f) => {
    const s = gcScope[f.gc_id];
    if (!s) return;
    s.invCount += 1;
    if (f.file_path) {
      s.files.add(f.file_path);
      s.modules.add(f.file_path.split('/')[0]);
    }
  });
  (evidence.antipatterns || []).forEach((a) => {
    const s = gcScope[a.gc_id];
    if (!s) return;
    s.apCount += 1;
    if (a.file_path) {
      s.files.add(a.file_path);
      s.modules.add(a.file_path.split('/')[0]);
    }
  });

  // Dynamic topology nodes & edges from backend shard
  const topo = risk.topology_graph || { svg_width: 915, svg_height: 360, nodes: [], edges: [] };
  const topoNodes = topo.nodes || [];
  const topoEdges = topo.edges || [];
  const nodeMap = Object.fromEntries(topoNodes.map((n) => [n.id, n]));

  const styleByType = {
    ext: { fill: '#f5f3ff', stroke: '#7c3aed', text: '#5b21b6' },
    high: { fill: '#fef2f2', stroke: '#dc2626', text: '#991b1b' },
    med: { fill: '#fffbeb', stroke: '#d97706', text: '#92400e' },
    dom: { fill: '#eff6ff', stroke: '#2563eb', text: '#1e40af' },
    db: { fill: '#f0f9ff', stroke: '#0284c7', text: '#075985' },
    jdk: { fill: '#ecfdf5', stroke: '#059669', text: '#065f46' },
  };
  const edgeColors = { TRUST: '#dc2626', SERVICE: '#2563eb', DATA: '#0284c7', ATTR: '#059669' };

  let activeGc = null;
  let activeEt = 'ALL';

  function renderTopo(gc, et) {
    if (gc !== undefined) activeGc = gc;
    if (et !== undefined) activeEt = et;

    const edgeEls = topoEdges
      .map((e) => {
        const sId = e.source, tId = e.target, t = e.edge_type;
        const s = nodeMap[sId], d = nodeMap[tId];
        if (!s || !d) return '';
        const x1 = s.x < d.x ? s.x + s.w : s.x, y1 = s.y + s.h / 2;
        const x2 = s.x < d.x ? d.x : d.x + d.w, y2 = d.y + d.h / 2, mx = (x1 + x2) / 2;
        const related = (!activeGc || sId === activeGc || tId === activeGc) && (activeEt === 'ALL' || t === activeEt);
        return `<path d="M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}" fill="none" stroke="${edgeColors[t] || '#64748b'}" stroke-width="${related && (activeGc || activeEt !== 'ALL') ? 2.4 : 1.4}" opacity="${related ? (activeGc || activeEt !== 'ALL' ? 0.88 : 0.42) : 0.08}" />`;
      })
      .join('');

    const nodeEls = topoNodes
      .map((n) => {
        const st = styleByType[n.type] || styleByType.dom, rel = !activeGc || (n.gcs || []).includes(activeGc), lines = n.label.split('\n');
        const txt = lines.length === 1
          ? `<text x="${n.x + n.w / 2}" y="${n.y + n.h / 2 + 4}" text-anchor="middle" font-size="11.5" font-weight="700" fill="${st.text}">${esc(n.label)}</text>`
          : `<text x="${n.x + n.w / 2}" y="${n.y + n.h / 2 - 4}" text-anchor="middle" font-size="11.5" font-weight="700" fill="${st.text}">${esc(lines[0])}</text><text x="${n.x + n.w / 2}" y="${n.y + n.h / 2 + 13}" text-anchor="middle" font-size="11" fill="${st.text}">${esc(lines[1])}</text>`;
        return `<g class="topo-node" data-id="${n.id}" style="cursor:${n.id.startsWith('GC-') ? 'pointer' : 'default'};opacity:${rel ? 1 : 0.22};">
          <rect x="${n.x}" y="${n.y}" width="${n.w}" height="${n.h}" rx="8" fill="${st.fill}" stroke="${activeGc === n.id ? '#0f172a' : st.stroke}" stroke-width="${activeGc === n.id ? 2.8 : 1.4}"/>${txt}</g>`;
      })
      .join('');

    const colHeaders = `
      <rect x="20" y="6" width="195" height="26" rx="6" fill="#f5f3ff" stroke="#ddd6fe"/>
      <text x="117.5" y="23" text-anchor="middle" font-size="11.5" font-weight="800" fill="#5b21b6">① 外部协同依赖 (EXT)</text>
      <rect x="295" y="6" width="265" height="26" rx="6" fill="#fef2f2" stroke="#fecaca"/>
      <text x="427.5" y="23" text-anchor="middle" font-size="11.5" font-weight="800" fill="#991b1b">② 独立密码改造单元 (${K.graph_components} 个 GC)</text>
      <rect x="645" y="6" width="245" height="26" rx="6" fill="#eff6ff" stroke="#bfdbfe"/>
      <text x="767.5" y="23" text-anchor="middle" font-size="11.5" font-weight="800" fill="#1e40af">③ 受影响业务域 / DB 约束 / 底座</text>
    `;

    const svgW = topo.svg_width || 915, svgH = topo.svg_height || 380;
    document.getElementById('topoSvgContainer').innerHTML = topoNodes.length
      ? `<svg width="${svgW}" height="${svgH}" viewBox="0 0 ${svgW} ${svgH}">${colHeaders}${edgeEls}${nodeEls}</svg>`
      : '<div style="padding:24px;text-align:center;color:#64748b;">该项目未检出密码组件拓扑。</div>';

    document.querySelectorAll('.topo-node').forEach((g) => {
      if (g.dataset.id.startsWith('GC-')) g.addEventListener('click', () => renderTopo(activeGc === g.dataset.id ? null : g.dataset.id, activeEt));
    });

    const cbox = document.getElementById('topoContractBox');
    const contract = activeGc && rules.gc_playbooks?.[activeGc]?.interop_contract;
    if (activeGc) {
      const sc = gcScope[activeGc] || { modules: new Set(), files: new Set(), invCount: 0, apCount: 0 };
      const modChips = [...sc.modules].sort().map((m) => `<span class="chip">${esc(m)}</span>`).join(' ');
      const filePreview = [...sc.files].sort().slice(0, 8).map((fp) => {
        const shortName = fp.split('/').pop();
        return `<code class="mono gc-file-jump" data-file="${esc(shortName)}" title="${esc(fp)}" style="cursor:pointer;color:#1d4ed8;text-decoration:underline;">${esc(shortName)}</code>`;
      }).join(' ');
      const moreCount = sc.files.size > 8 ? ` <span style="color:#64748b;font-size:11.5px;">等共 ${sc.files.size} 个文件</span>` : '';
      cbox.innerHTML = `<div class="callout-body">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:6px;">
          <div><strong>${activeGc}</strong>｜${esc(contract || '独立密码改造单元')}</div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            <button class="btn btn-primary btn-sm" id="topoJumpInvBtn">查看 ${activeGc} 源码证据 (${sc.invCount} 条) ↗</button>
            ${sc.apCount > 0 ? `<button class="btn btn-sm" id="topoJumpApBtn">查看反模式 (${sc.apCount} 条) ↗</button>` : ''}
          </div>
        </div>
        <div style="margin-top:4px;display:flex;gap:6px;flex-wrap:wrap;align-items:center;"><strong>涉及模块/目录 (${sc.modules.size})：</strong>${modChips || '无'}</div>
        <div style="margin-top:5px;display:flex;gap:6px;flex-wrap:wrap;align-items:center;"><strong>聚合文件清单 (${sc.files.size})：</strong>${filePreview}${moreCount}</div>
      </div>`;
      document.getElementById('topoJumpInvBtn').onclick = () => jumpToEvidence('', 'v5t1', activeGc);
      const apBtn = document.getElementById('topoJumpApBtn');
      if (apBtn) apBtn.onclick = () => jumpToEvidence(activeGc, 'v5t2', activeGc);
      cbox.querySelectorAll('.gc-file-jump').forEach((el) => el.addEventListener('click', () => jumpToEvidence(el.dataset.file, 'v5t1', activeGc)));
    } else {
      cbox.innerHTML = `<div class="callout-body">提示：点击上方任意图组件（<code>GC-*</code>）查看其聚合的<strong>涉及模块、源码/配置文件清单</strong>，并一键跳转 05 页核查行号证据。</div>`;
    }
  }

  hooks.highlightTopo = (gcId) => renderTopo(gcId, 'ALL');
  renderTopo(null, 'ALL');

  document.getElementById('resetTopoBtn').onclick = () => {
    document.querySelectorAll('#topoEdgeFilters [data-ef]').forEach((b) => b.classList.toggle('btn-primary', b.dataset.ef === 'ALL'));
    renderTopo(null, 'ALL');
  };
  document.querySelectorAll('#topoEdgeFilters [data-ef]').forEach((btn) => {
    btn.onclick = () => {
      document.querySelectorAll('#topoEdgeFilters [data-ef]').forEach((b) => b.classList.remove('btn-primary'));
      btn.classList.add('btn-primary');
      renderTopo(activeGc, btn.dataset.ef);
    };
  });

  // GC Expandable Table
  document.getElementById('gcTableBody').innerHTML = (risk.risk_matrix || [])
    .map((r) => {
      const pb = rules.gc_playbooks?.[r.graph_component_id] || {};
      const sc = gcScope[r.graph_component_id] || { modules: new Set(), files: new Set(), invCount: 0, apCount: 0 };
      const modChips = [...sc.modules].sort().map((m) => `<span class="chip">${esc(m)}</span>`).join(' ');
      const fileTags = [...sc.files].sort().map((fp) => {
        const shortName = fp.split('/').pop();
        return `<code class="mono gc-row-file-jump" data-gc="${r.graph_component_id}" data-file="${esc(shortName)}" title="${esc(fp)}" style="cursor:pointer;color:#1d4ed8;text-decoration:underline;margin:2px 4px 2px 0;display:inline-block;">${esc(shortName)}</code>`;
      }).join('');
      return `<tr>
        <td><button class="exp-btn" data-exp="exp-${r.graph_component_id}">+</button></td>
        <td class="nowrap"><span class="pill ${r.eu_risk_tier === 'HIGH' ? 'pill-red' : 'pill-amber'}">P${r.pqfif_priority_rank_1to4} · ${r.eu_risk_tier}</span></td>
        <td><strong>${r.graph_component_id}</strong> ${esc(r.component_name_zh)}<div style="font-size:11.5px;color:#64748b;">${esc(pb.bank_alias || '')}</div></td>
        <td><code class="mono">${esc(r.pqc_target_function)}</code></td>
        <td class="nowrap">${r.hndl_exposed === 'True' ? '<span class="pill pill-red">是 (HNDL)</span>' : '<span class="pill pill-gray">否</span>'}</td>
        <td class="nowrap">${r.finding_count} / <strong style="color:#dc2626">${r.quantum_vulnerable_finding_count}</strong> / <strong style="color:#d97706">${r.antipattern_count}</strong></td>
        <td><code class="mono">${esc(r.affected_l1_domains.replace(/;/g, ', '))}</code></td>
        <td><div><strong>${esc(r.recommended_migration_method)}</strong></div><div style="font-size:11.5px;color:#64748b;">${esc(r.target_deadline_ref)}</div></td>
      </tr>
      <tr class="detail-row" id="exp-${r.graph_component_id}">
        <td colspan="8"><div class="detail-box">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;padding-bottom:8px;margin-bottom:8px;border-bottom:1px dashed #cbd5e1;">
            <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;"><strong>聚合涉及模块/目录 (${sc.modules.size})：</strong>${modChips || '无'}</div>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">
              <button class="btn btn-primary btn-sm gc-row-inv-btn" data-gc="${r.graph_component_id}">查看 ${r.graph_component_id} 源码证据 (${sc.invCount} 条) ↗</button>
              ${sc.apCount > 0 ? `<button class="btn btn-sm gc-row-ap-btn" data-gc="${r.graph_component_id}">查看反模式 (${sc.apCount} 条) ↗</button>` : ''}
            </div>
          </div>
          <div><strong>包含的源码与配置文件 (${sc.files.size} 个，点击文件名直达 05 页行号证据)：</strong><div style="margin-top:4px;">${fileTags || '无'}</div></div>
          <div style="margin-top:8px;"><strong>具体改造动作：</strong>${esc(pb.actions || r.recommended_migration_method)}</div>
          <div style="margin-top:5px;"><strong>数据保质期与外部依赖：</strong>${esc(r.data_shelf_life_note)} ｜ 外部依赖：<code>${esc(r.external_dependencies || '无')}</code></div>
        </div></td>
      </tr>`;
    })
    .join('');

  document.querySelectorAll('.exp-btn').forEach((btn) =>
    btn.addEventListener('click', () => {
      const row = document.getElementById(btn.dataset.exp);
      row.classList.toggle('open');
      btn.textContent = row.classList.contains('open') ? '−' : '+';
    })
  );
  document.querySelectorAll('.gc-row-inv-btn').forEach((b) => b.addEventListener('click', () => jumpToEvidence('', 'v5t1', b.dataset.gc)));
  document.querySelectorAll('.gc-row-ap-btn').forEach((b) => b.addEventListener('click', () => jumpToEvidence(b.dataset.gc, 'v5t2', b.dataset.gc)));
  document.querySelectorAll('.gc-row-file-jump').forEach((el) => el.addEventListener('click', () => jumpToEvidence(el.dataset.file, 'v5t1', el.dataset.gc)));

  // L1 Domain Matrix
  document.getElementById('domainMatrixBody').innerHTML = (risk.l1_domains || [])
    .map(
      (d) => `<tr>
        <td><strong>${d.l1_id}</strong> ${esc(d.l1_name)}<div style="font-size:11.5px;color:#64748b;">${esc(d.bian_reference || '')}</div></td>
        <td class="nowrap"><strong>${d.total_assets}</strong> (${d.prod_java} / ${d.core_non_java})</td>
        <td class="nowrap">${d.subdomain_count}</td>
        <td class="nowrap">${d.direct_findings > 0 ? `<span class="pill pill-blue">${d.direct_findings} 条 (脆弱 ${d.direct_qv})</span>` : `<span class="pill pill-gray">0 (无自研密码)</span>`}</td>
        <td>${(d.linked_gcs || []).map((g) => `<span class="pill ${g.tier === 'HIGH' ? 'pill-red' : 'pill-amber'}" style="margin:2px 4px 2px 0;cursor:pointer;" data-click-gc="${g.gc_id}">${g.gc_id} (${g.priority})</span>`).join('')}</td>
      </tr>`
    )
    .join('');
  document.querySelectorAll('[data-click-gc]').forEach((el) => el.addEventListener('click', () => { renderTopo(el.dataset.clickGc, 'ALL'); document.getElementById('topoSvgContainer').scrollIntoView({ behavior: 'smooth', block: 'center' }); }));

  // Libraries Table
  const libs = evidence.enabling_baseline.crypto_and_transport_libraries || [];
  function renderLibs() {
    const q = document.getElementById('libSearch').value.trim().toLowerCase();
    const sc = document.getElementById('libScopeFilter').value;
    const list = libs.filter((l) => (sc !== 'PROD' || l.used_in_production) && (sc !== 'TEST' || !l.used_in_production) && (!q || l.coordinate.toLowerCase().includes(q) || l.security_role.toLowerCase().includes(q)));
    document.getElementById('libTableBody').innerHTML = list.length
      ? list.map((l) => `<tr><td><code class="mono">${esc(l.coordinate)}</code></td><td class="nowrap"><code class="mono nowrap">${esc(l.version)}</code></td><td>${esc(l.security_role)}</td><td class="nowrap">${l.used_in_production ? '<span class="pill pill-green">生产使用</span>' : '<span class="pill pill-gray">仅测试</span>'}</td><td class="nowrap">${l.module_count}</td></tr>`).join('')
      : '<tr><td colspan="5" style="text-align:center;color:#64748b;padding:18px;">未检出匹配的密码/传输依赖库。</td></tr>';
  }
  document.getElementById('libSearch').oninput = renderLibs;
  document.getElementById('libScopeFilter').onchange = renderLibs;
  renderLibs();
};
