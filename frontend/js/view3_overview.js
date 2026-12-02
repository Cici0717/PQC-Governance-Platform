/**
 * Project View 03: Crypto Assets & Risk Overview (100% Dynamic Conclusions & Metrics)
 */
window.renderView3Overview = function () {
  const { esc, getShards, jumpToGc, jumpToEvidence } = window.PqcApp;
  const { evidence, risk, rules } = getShards();
  const K = risk.summary_kpis;

  document.getElementById('v3HighBadge').textContent = `${K.p1_high_gcs} 个 P1 高风险组件`;

  // Dynamic Formula Strip
  document.getElementById('v3FormulaStrip').innerHTML = `
    <strong>5 大指标关联逻辑：</strong>
    <span class="formula-pill" style="color:#059669;">${K.crypto_libs_total} 个密码/传输依赖库</span><span>+</span>
    <span class="formula-pill" style="color:#2563eb;">${K.total_findings} 条源码/配置/JKS 证据</span><span>+</span>
    <span class="formula-pill" style="color:#d97706;">${K.total_antipatterns} 条反模式与列宽约束</span>
    <span>⟹ 按 ETSI 依赖边界聚合为</span>
    <span class="formula-pill" style="color:#dc2626;">${K.graph_components} 个独立改造单元</span><span>+</span>
    <span class="formula-pill" style="color:#7c3aed;">${K.blind_spots_count} 类扫描盲区</span>
  `;

  document.getElementById('v3Kpis').innerHTML = [
    { label: '独立密码图组件 (ETSI)', val: K.graph_components, sub: `${K.p1_high_gcs} 个 P1 高风险 · ${K.graph_cycles} 个循环依赖`, color: '#dc2626' },
    { label: '生产级密码发现证据', val: K.total_findings, sub: `量子脆弱 ${K.quantum_vulnerable_findings} 条 · 经典 ${K.total_findings - K.quantum_vulnerable_findings} 条`, color: '#2563eb' },
    { label: '敏捷性反模式与列宽约束', val: K.total_antipatterns, sub: `含 ${K.critical_antipatterns} 条 CRITICAL (TLS 绕过)`, color: '#d97706' },
    { label: '密码与传输依赖库', val: K.crypto_libs_total, sub: `生产使用 ${K.crypto_libs_prod} 个 · 仅测试 ${K.crypto_libs_total - K.crypto_libs_prod} 个`, color: '#059669' },
    { label: '静态扫描盲区核查项', val: K.blind_spots_count, sub: `显式标为 UNKNOWN_STATIC 待运维确认`, color: '#7c3aed' },
  ]
    .map((c) => `<div class="kpi-card" style="--kpi-accent:${c.color}"><div class="kpi-label">${c.label}</div><div class="kpi-val" style="color:${c.color}">${c.val}</div><div class="kpi-sub">${c.sub}</div></div>`)
    .join('');

  // Dynamic Executive Conclusions (Executive white card + 4px accent bar + numbered badge)
  const toneColor = { green: '#065f46', blue: '#1e40af', amber: '#92400e', red: '#991b1b' };
  const conclusions = risk.executive_conclusions || [];
  document.getElementById('v3ConclusionsGrid').innerHTML = conclusions
    .map(
      (c, idx) => `<div class="exec-card tone-${esc(c.tone || 'blue')}">
        <div>
          <div class="exec-head">
            <div style="display:flex;align-items:flex-start;font-size:13.5px;font-weight:700;color:${toneColor[c.tone] || '#1e40af'};line-height:1.4;">
              <span class="exec-num">0${idx + 1}</span>
              <span>${esc(c.title)}</span>
            </div>
            <span class="pill ${c.generated_by === 'llm' ? 'pill-purple' : 'pill-gray'}" style="font-size:10px;">${c.generated_by === 'llm' ? 'AI 研判' : '规则实证'}</span>
          </div>
          <div class="callout-body">${esc(c.body)}</div>
        </div>
        <div class="evidence-chain"><strong>推导依据：</strong>${esc(c.evidence_chain || '')}</div>
      </div>`
    )
    .join('');

  // 2026-2035 Roadmap (narrow bars automatically place labels outside right edge)
  document.getElementById('roadmapGrid').innerHTML = (rules.roadmap_phases || [])
    .map((p) => {
      const isNarrow = Number(p.width_pct) < 28;
      const extLeft = (Number(p.left_pct) + Number(p.width_pct)).toFixed(1);
      return `<div class="rm-row">
        <div style="font-size:12.5px;font-weight:700;">${esc(p.title)}<br/><span style="font-weight:400;color:#64748b;font-size:11.5px;">${esc(p.subtitle)}</span></div>
        <div class="rm-track" title="${esc(p.bar_label)}">
          <div class="rm-bar" style="left:${p.left_pct}%;width:${p.width_pct}%;background:${esc(p.color)};" title="${esc(p.bar_label)}">${isNarrow ? '' : esc(p.bar_label)}</div>
          ${isNarrow ? `<span class="rm-bar-ext" style="left:calc(${extLeft}% + 8px);color:${esc(p.color)};">${esc(p.bar_label)}</span>` : ''}
        </div>
      </div>`;
    })
    .join('');

  // GC Priority Bars
  document.getElementById('gcPriorityBars').innerHTML = (risk.risk_matrix || []).length
    ? risk.risk_matrix
        .map((r) => {
          const pct = ((parseFloat(r.modified_urgency_index) / 4.0) * 100).toFixed(1);
          const col = r.eu_risk_tier === 'HIGH' ? '#dc2626' : '#d97706';
          const alias = rules.gc_playbooks?.[r.graph_component_id]?.bank_alias || r.component_name_zh;
          return `<div class="bar-row clickable" data-jump-gc="${r.graph_component_id}">
            <div class="bar-name" title="${esc(r.component_name_zh)}"><span class="pill ${r.eu_risk_tier === 'HIGH' ? 'pill-red' : 'pill-amber'}">P${r.pqfif_priority_rank_1to4}</span> <strong>${r.graph_component_id}</strong> ${esc(alias)}</div>
            <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${col};"></div></div>
            <div class="bar-num">${Number(r.modified_urgency_index).toFixed(2)}</div>
          </div>`;
        })
        .join('')
    : '<div style="color:#64748b;">未检出密码图组件。</div>';
  document.querySelectorAll('#gcPriorityBars [data-jump-gc]').forEach((el) => el.addEventListener('click', () => jumpToGc(el.dataset.jumpGc)));

  // Algorithm Family Stacked Bars
  const algos = evidence.algo_family_stats || [];
  const maxAlgo = Math.max(...algos.map((a) => a.total), 1);
  document.getElementById('algoFamilyBars').innerHTML = algos.length
    ? algos
        .slice(0, 10)
        .map(
          (a) => `<div class="bar-row clickable" data-jump-algo="${esc(a.family)}">
            <div class="bar-name">${esc(a.family)} ↗</div>
            <div class="bar-track">
              <div class="bar-fill" style="width:${((a.qv / maxAlgo) * 100).toFixed(1)}%;background:#dc2626;" title="量子脆弱: ${a.qv}"></div>
              <div class="bar-fill" style="width:${((a.classic / maxAlgo) * 100).toFixed(1)}%;background:#0ea5e9;" title="经典: ${a.classic}"></div>
            </div>
            <div class="bar-num">${a.total}</div>
          </div>`
        )
        .join('')
    : '<div style="color:#64748b;">未检出算法发现。</div>';
  document.querySelectorAll('[data-jump-algo]').forEach((el) => el.addEventListener('click', () => jumpToEvidence(el.dataset.jumpAlgo, 'v5t1', 'ALL')));

  // Anti-Pattern Bars
  const aps = evidence.antipattern_stats || [];
  const maxAp = Math.max(...aps.map((a) => a.count), 1);
  document.getElementById('apDistBars').innerHTML = aps.length
    ? aps
        .map((a) => {
          const col = a.code.includes('BYPASS') ? '#dc2626' : (a.code.includes('DB_COLUMN') || a.code.includes('WEAK') || a.code.includes('KEYSTORE') ? '#ea580c' : '#d97706');
          return `<div class="bar-row clickable" data-jump-ap="${esc(a.code)}">
            <div class="bar-name"><code class="mono">${esc(a.code)}</code> ↗</div>
            <div class="bar-track"><div class="bar-fill" style="width:${((a.count / maxAp) * 100).toFixed(1)}%;background:${col};"></div></div>
            <div class="bar-num">${a.count}</div>
          </div>`;
        })
        .join('')
    : '<div style="color:#059669;">未检出敏捷性反模式或列宽约束。</div>';
  document.querySelectorAll('[data-jump-ap]').forEach((el) => el.addEventListener('click', () => jumpToEvidence(el.dataset.jumpAp, 'v5t2', 'ALL')));

  // Source Donut SVG
  const srcColors = { JAVA_SOURCE: '#2563eb', RUNTIME_CONFIG: '#10b981', KEYSTORE_JKS: '#dc2626' };
  const srcLabels = { JAVA_SOURCE: 'Java 生产源码', RUNTIME_CONFIG: '生产运行配置', KEYSTORE_JKS: '内嵌密钥库 (JKS/PEM)' };
  let offset = 0;
  const circ = 2 * Math.PI * 46;
  const totalF = Math.max(K.total_findings, 1);
  const segs = (evidence.source_stats || [])
    .map((s) => {
      const dash = (s.count / totalF) * circ;
      const seg = `<circle cx="60" cy="60" r="46" fill="none" stroke="${srcColors[s.source] || '#64748b'}" stroke-width="18" stroke-dasharray="${dash.toFixed(2)} ${circ.toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 60 60)"/>`;
      offset += dash;
      return seg;
    })
    .join('');
  document.getElementById('sourceDonutWrap').innerHTML = `
    <svg width="120" height="120" viewBox="0 0 120 120">
      ${segs || '<circle cx="60" cy="60" r="46" fill="none" stroke="#e2e8f0" stroke-width="18"/>'}
      <text x="60" y="56" text-anchor="middle" font-size="22" font-weight="800" fill="#0f172a">${K.total_findings}</text>
      <text x="60" y="73" text-anchor="middle" font-size="11" fill="#64748b">条实证发现</text>
    </svg>
    <div class="legend-list">
      ${(evidence.source_stats || []).map((s) => `<div class="legend-item"><span><span class="dot" style="background:${srcColors[s.source] || '#64748b'}"></span>${srcLabels[s.source] || s.source}</span><strong>${s.count} 条</strong></div>`).join('') || '<div style="color:#64748b;">暂无来源数据</div>'}
    </div>`;

  // Keystore Audit Box
  const jksKeys = Object.keys(evidence.keystore_summary || {});
  const box = document.getElementById('keystoreAuditBox');
  if (jksKeys.length > 0) {
    const k0 = jksKeys[0];
    const jksObj = evidence.keystore_summary[k0];
    const jksCert = jksObj?.entries?.[0]?.certificate_chain?.[0];
    if (jksCert) {
      box.className = 'callout callout-amber';
      box.innerHTML = `<div class="callout-title" style="color:#92400e;">内嵌密钥库只读元数据实测（${esc(k0.split('/').pop())}）</div>
        <div class="callout-body">
          别名：<code>${esc(jksObj.entries[0].alias)}</code> ｜ 公钥：<strong>${esc(jksCert.public_key_family)}-${esc(jksCert.key_bits)}</strong> (OID <code>${esc(jksCert.public_key_oid)}</code>) ｜ 有效期至 <strong style="color:#dc2626;">${esc(jksCert.not_after)}</strong>
        </div>`;
    } else {
      box.className = 'callout callout-amber';
      box.innerHTML = `<div class="callout-title" style="color:#92400e;">检出 ${jksKeys.length} 个内嵌密钥库文件（只读审计）</div>
        <div class="callout-body">文件：<code>${esc(k0)}</code>（条目数：${jksObj.entry_count || 1}，别名：<code>${esc(jksObj.entries?.[0]?.alias || 'N/A')}</code>）</div>`;
    }
  } else {
    box.className = 'callout callout-green';
    box.innerHTML = '<div class="callout-title" style="color:#065f46;">内嵌密钥库只读审计</div><div class="callout-body">未在仓库中发现明文内嵌的 <code>.jks</code> 密钥库制品。</div>';
  }
};
