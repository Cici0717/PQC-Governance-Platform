/**
 * Project View 05: SARIF/CBOM Evidence Ledger, Anti-Patterns & Scan Blind Spots
 */
window.renderView5Evidence = function () {
  const { esc, getShards, hooks } = window.PqcApp;
  const { evidence, risk, rules } = getShards();

  // Reset GC filter cleanly on project switch
  const gcSel = document.getElementById('invGcFilter');
  gcSel.innerHTML = '<option value="ALL">全部图组件</option>';
  (risk.risk_matrix || []).forEach((r) => {
    const opt = document.createElement('option');
    opt.value = r.graph_component_id;
    opt.textContent = `${r.graph_component_id} (${r.component_name_zh.slice(0, 12)})`;
    gcSel.appendChild(opt);
  });

  function renderInventory() {
    const q = document.getElementById('invSearch').value.trim().toLowerCase();
    const gc = document.getElementById('invGcFilter').value;
    const qv = document.getElementById('invQvFilter').value;
    const src = document.getElementById('invSrcFilter').value;
    const inv = evidence.inventory || [];
    const list = inv.filter(
      (f) =>
        (gc === 'ALL' || f.gc_id === gc) &&
        (qv === 'ALL' || f.is_quantum_vulnerable === qv) &&
        (src === 'ALL' || f.source_type === src) &&
        (!q || (f.finding_id || '').toLowerCase().includes(q) || (f.gc_id || '').toLowerCase().includes(q) || (f.l1_id || '').toLowerCase().includes(q) || (f.file_path || '').toLowerCase().includes(q) || (f.algorithm_name || '').toLowerCase().includes(q) || (f.algorithm_family || '').toLowerCase().includes(q) || (f.code_snippet || '').toLowerCase().includes(q) || (f.oid || '').includes(q))
    );
    document.getElementById('invCountBadge').textContent = `显示 ${list.length} / ${inv.length} 条`;
    document.getElementById('invTableBody').innerHTML = list.length
      ? list
          .map(
            (f) => `<tr>
              <td class="nowrap"><div><strong>${esc(f.finding_id)}</strong></div><span class="pill pill-gray">${esc(f.gc_id)}</span></td>
              <td><div><strong>${esc(f.algorithm_family)}</strong> (${esc(f.algorithm_name)})</div>${f.oid ? `<code class="mono">OID: ${esc(f.oid)}</code>` : ''}</td>
              <td class="nowrap">${f.is_quantum_vulnerable === 'True' ? '<span class="pill pill-red">量子脆弱</span>' : '<span class="pill pill-blue">经典</span>'}</td>
              <td><div class="nowrap">${esc(f.l1_id)} / ${esc(f.l2_id)}</div><div style="font-size:11.5px;color:#64748b;">${esc(f.attribution_layer)}</div></td>
              <td><div class="path-compact">${esc(f.file_path)}:<strong style="color:#2563eb;">${esc(f.line_number)}</strong></div></td>
              <td><code class="mono snippet-clamp" title="点击展开/收起完整片段">${esc(f.code_snippet)}</code></td>
            </tr>`
          )
          .join('')
      : '<tr><td colspan="6" style="text-align:center;color:#64748b;padding:20px;">无匹配证据记录。</td></tr>';
    document.querySelectorAll('#invTableBody .snippet-clamp').forEach((el) =>
      el.addEventListener('click', () => el.classList.toggle('expanded'))
    );
  }

  function renderAPs() {
    const q = document.getElementById('apSearch').value.trim().toLowerCase();
    const sev = document.getElementById('apSevFilter').value;
    const aps = evidence.antipatterns || [];
    const list = aps.filter(
      (a) =>
        (sev === 'ALL' || a.severity === sev) &&
        (!q || (a.finding_id || '').toLowerCase().includes(q) || (a.gc_id || '').toLowerCase().includes(q) || (a.antipattern_code || '').toLowerCase().includes(q) || (a.file_path || '').toLowerCase().includes(q) || (a.detail || '').toLowerCase().includes(q) || (a.evidence || '').toLowerCase().includes(q))
    );
    document.getElementById('apCountBadge').textContent = `显示 ${list.length} / ${aps.length} 条`;
    document.getElementById('apTableBody').innerHTML = list.length
      ? list
          .map(
            (a) => `<tr>
              <td class="nowrap"><span class="pill ${a.severity === 'CRITICAL' ? 'pill-red' : (a.severity === 'HIGH' ? 'pill-amber' : 'pill-blue')}">${esc(a.severity)}</span><div style="font-size:11.5px;margin-top:3px;">${esc(a.finding_id)}</div></td>
              <td class="nowrap"><span class="pill pill-gray">${esc(a.gc_id)}</span></td>
              <td><code class="mono" style="word-break:break-word;">${esc(a.antipattern_code)}</code></td>
              <td><div class="path-compact">${esc(a.file_path)}${a.line_number && a.line_number !== '0' ? `:<strong style="color:#2563eb;">${esc(a.line_number)}</strong>` : ''}</div></td>
              <td><div style="margin-bottom:4px;">${esc(a.detail)}</div><code class="mono snippet-clamp" title="点击展开/收起完整证据">${esc(a.evidence)}</code></td>
            </tr>`
          )
          .join('')
      : '<tr><td colspan="5" style="text-align:center;color:#64748b;padding:20px;">无匹配反模式记录。</td></tr>';
    document.querySelectorAll('#apTableBody .snippet-clamp').forEach((el) =>
      el.addEventListener('click', () => el.classList.toggle('expanded'))
    );
  }

  hooks.filterEvidence = (searchText, tabId, gcId) => {
    if (tabId === 'v5t2') {
      document.getElementById('apSearch').value = searchText || (gcId && gcId !== 'ALL' ? gcId : '');
      document.getElementById('apSevFilter').value = 'ALL';
      renderAPs();
    } else {
      document.getElementById('invSearch').value = searchText || '';
      document.getElementById('invGcFilter').value = gcId || 'ALL';
      document.getElementById('invQvFilter').value = 'ALL';
      document.getElementById('invSrcFilter').value = 'ALL';
      renderInventory();
    }
  };

  document.getElementById('invSearch').oninput = renderInventory;
  document.getElementById('invGcFilter').onchange = renderInventory;
  document.getElementById('invQvFilter').onchange = renderInventory;
  document.getElementById('invSrcFilter').onchange = renderInventory;
  document.getElementById('apSearch').oninput = renderAPs;
  document.getElementById('apSevFilter').onchange = renderAPs;

  renderInventory();
  renderAPs();

  document.getElementById('blindSpotTableBody').innerHTML = (rules.blind_spots || [])
    .map(
      (b) => `<tr>
        <td class="nowrap"><strong>${esc(b.id)}</strong></td>
        <td><strong>${esc(b.category)}</strong></td>
        <td>${esc(b.question)}</td>
        <td class="nowrap"><code class="mono">${esc(b.gcs)}</code></td>
        <td>${esc(b.owner)}</td>
        <td><span class="pill pill-purple" style="white-space:normal;">${esc(b.alert_interface)}</span></td>
      </tr>`
    )
    .join('');
};
