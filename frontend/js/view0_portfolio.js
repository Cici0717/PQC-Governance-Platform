/**
 * Platform View 00-A: Global Portfolio Overview (Cross-Project PQC Posture)
 */
window.initView0Portfolio = function () {
  const { esc, hooks, openProject, switchView } = window.PqcApp;

  const statusPill = (st) => {
    if (st === 'COMPLETED') return '<span class="pill pill-green"><span class="status-dot"></span>已完成</span>';
    if (st === 'SCANNING') return '<span class="pill pill-blue"><span class="status-dot pulsing"></span>扫描中</span>';
    if (st === 'AI_REVIEWING') return '<span class="pill pill-purple"><span class="status-dot pulsing"></span>AI 复核中</span>';
    if (st === 'FAILED') return '<span class="pill pill-red"><span class="status-dot"></span>失败</span>';
    return '<span class="pill pill-gray">待扫描</span>';
  };

  async function refreshPortfolio() {
    try {
      const data = await window.PqcApi.getPortfolio();

      document.getElementById('pfKpis').innerHTML = [
        { label: '已纳管项目 / JDK 就绪', val: `${data.total_projects} / ${data.jdk_ready_projects}`, sub: `已完成 ${data.completed_projects} · JDK 24/25 原生就绪 ${data.jdk_ready_projects} 个`, color: '#2563eb' },
        { label: '2030 密钥建立线 (HNDL)', val: `${data.total_kem_2030_gcs} 个密码模块`, sub: `需 2030 前改造的密码模块 (ETSI GC) · P1 高风险 ${data.total_p1_components} 个`, color: '#dc2626' },
        { label: '2031 数字签名线 (Sig)', val: `${data.total_sig_2031_gcs} 个密码模块`, sub: `需 2031 前改造的密码模块 (ETSI GC) · 脆弱发现 ${data.total_quantum_vulnerable} 条`, color: '#7c3aed' },
        { label: '累计密码发现证据', val: data.total_findings, sub: `入图资产 ${data.total_in_graph_assets.toLocaleString()} · 经典 ${data.total_findings - data.total_quantum_vulnerable} 条`, color: '#059669' },
        { label: '敏捷性反模式与列宽', val: data.total_antipatterns, sub: `含 ${data.total_critical_antipatterns} 处 CRITICAL 绕过`, color: '#d97706' },
      ]
        .map((c) => `<div class="kpi-card" style="--kpi-accent:${c.color}"><div class="kpi-label">${c.label}</div><div class="kpi-val" style="color:${c.color}">${c.val}</div><div class="kpi-sub">${c.sub}</div></div>`)
        .join('');

      // Global Quantum-Vulnerable vs Classic Posture Strip
      const postureEl = document.getElementById('pfPostureStrip');
      if (postureEl && data.total_findings > 0) {
        const qvPct = ((data.total_quantum_vulnerable / data.total_findings) * 100).toFixed(1);
        const clCnt = data.total_findings - data.total_quantum_vulnerable;
        const clPct = (100 - parseFloat(qvPct)).toFixed(1);
        postureEl.style.display = 'block';
        postureEl.innerHTML = `
          <div class="posture-head">
            <strong>全行量子脆弱态势总占比（跨 ${data.completed_projects} 个已完成项目，共 ${data.total_findings} 条实证发现）</strong>
            <div style="display:flex;gap:14px;flex-wrap:wrap;font-size:12px;">
              <span><span class="dot" style="background:#dc2626;"></span>量子脆弱（须替换 PQC）：<strong style="color:#b91c1c;">${data.total_quantum_vulnerable} 条 (${qvPct}%)</strong></span>
              <span><span class="dot" style="background:#0ea5e9;"></span>经典抗量子（核查强度/模式）：<strong style="color:#0369a1;">${clCnt} 条 (${clPct}%)</strong></span>
            </div>
          </div>
          <div class="posture-track">
            <div class="posture-seg-qv" style="width:${qvPct}%;" title="量子脆弱: ${data.total_quantum_vulnerable} (${qvPct}%)"></div>
            <div class="posture-seg-cl" style="width:${clPct}%;" title="经典抗量子: ${clCnt} (${clPct}%)"></div>
          </div>`;
      } else if (postureEl) {
        postureEl.style.display = 'none';
      }

      // Project Comparison Table (EU Tier + JDK Enabling Readiness + 2030/2031 Deadlines)
      const tbody = document.getElementById('pfProjectTableBody');
      if (!data.projects.length) {
        tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:#64748b;padding:24px;">暂无项目，请前往“项目管理与扫描”导入本机目录或上传 ZIP 源码包。</td></tr>';
      } else {
        tbody.innerHTML = data.projects
          .map((p) => {
            const jdkBadge = p.jdk_ready
              ? `<span class="pill pill-green">Java ${esc(p.jdk_version)} · 原生就绪</span>`
              : `<span class="pill pill-amber">Java ${esc(p.jdk_version)} · 需升 JDK</span>`;
            const tierPill =
              p.eu_highest_tier === 'HIGH'
                ? `<span class="pill pill-red" title="P1 高风险密码模块数 (ETSI GC)">HIGH (${p.p1_high_gcs} P1)</span>`
                : p.eu_highest_tier === 'MEDIUM'
                ? `<span class="pill pill-amber">MEDIUM (${p.graph_components} 模块)</span>`
                : `<span class="pill pill-green">LOW</span>`;
            return `<tr>
              <td><strong>${esc(p.name)}</strong><div style="font-size:11px;color:#64748b;">${esc(p.source_type)} · ${esc(p.updated_at)}</div></td>
              <td class="nowrap">${statusPill(p.status)}</td>
              <td class="nowrap">${p.status === 'COMPLETED' ? jdkBadge : '<span class="pill pill-gray">待评估</span>'}</td>
              <td class="nowrap">${p.in_graph_assets.toLocaleString()}</td>
              <td class="nowrap"><strong>${p.total_findings}</strong> / <strong style="color:#dc2626;">${p.quantum_vulnerable_findings}</strong></td>
              <td class="nowrap"><span class="pill pill-blue" title="2030 密钥建立死线涉及的密码模块数 (ETSI GC)">2030: ${p.kem_2030_gcs} 模块</span> <span class="pill pill-purple" title="2031 数字签名死线涉及的密码模块数 (ETSI GC)">2031: ${p.sig_2031_gcs} 模块</span></td>
              <td class="nowrap">${p.status === 'COMPLETED' ? tierPill : '<span class="pill pill-gray">-</span>'}</td>
              <td class="nowrap">
                ${p.status === 'COMPLETED' ? `<button class="btn btn-primary btn-sm pf-enter-btn" data-pid="${esc(p.id)}">进入看板 ↗</button>` : `<button class="btn btn-sm pf-manage-btn">查看进度</button>`}
              </td>
            </tr>`;
          })
          .join('');
        tbody.querySelectorAll('.pf-enter-btn').forEach((b) => b.addEventListener('click', () => openProject(b.dataset.pid, 'v1')));
        tbody.querySelectorAll('.pf-manage-btn').forEach((b) => b.addEventListener('click', () => switchView('v0_projects')));
      }

      // Global Algorithm Distribution Bars (5 Standard Primitives with percentage)
      const algos = data.global_algo_stats || [];
      const maxA = Math.max(...algos.map((a) => a.total), 1);
      const sumA = Math.max(algos.reduce((s, a) => s + a.total, 0), 1);
      document.getElementById('pfAlgoBars').innerHTML = algos.length
        ? algos
            .map((a) => {
              const pct = ((a.total / sumA) * 100).toFixed(0);
              return `<div class="bar-row bar-row-wide" title="${esc(a.family)}：共 ${a.total} 条（量子脆弱 ${a.qv} / 经典 ${a.classic}，占比 ${pct}%）">
                <div class="bar-name">${esc(a.family)}</div>
                <div class="bar-track">
                  <div class="bar-fill" style="width:${((a.qv / maxA) * 100).toFixed(1)}%;background:#dc2626;" title="量子脆弱: ${a.qv}"></div>
                  <div class="bar-fill" style="width:${((a.classic / maxA) * 100).toFixed(1)}%;background:#0ea5e9;" title="经典: ${a.classic}"></div>
                </div>
                <div class="bar-num">${a.total} <span style="font-weight:500;color:#64748b;font-size:11px;">(${pct}%)</span></div>
              </div>`;
            })
            .join('')
        : '<div style="color:#64748b;font-size:12.5px;">暂无已完成的扫描算法统计。</div>';

      // Recent Activities
      document.getElementById('pfRecentList').innerHTML = (data.recent_activities || [])
        .map(
          (a) => `<div style="display:flex;justify-content:space-between;align-items:center;padding:8px 0;border-bottom:1px solid #f1f5f9;gap:10px;">
            <div>
              <div style="font-weight:700;font-size:12.5px;">${esc(a.project_name)}</div>
              <div style="font-size:11.5px;color:#64748b;">${esc(a.stage)} (${a.progress_pct}%)</div>
            </div>
            <div style="text-align:right;">
              ${statusPill(a.status)}
              <div style="font-size:11px;color:#94a3b8;margin-top:2px;">${esc(a.updated_at)}</div>
            </div>
          </div>`
        )
        .join('') || '<div style="color:#64748b;">暂无任务记录。</div>';
    } catch (err) {
      document.getElementById('pfKpis').innerHTML = `<div class="callout callout-red">加载全局总览失败：${esc(err.message)}</div>`;
    }
  }

  document.getElementById('pfGoNewProjectBtn').addEventListener('click', () => switchView('v0_projects'));
  document.getElementById('pfRefreshBtn').addEventListener('click', refreshPortfolio);
  hooks.refreshPortfolio = refreshPortfolio;
};
