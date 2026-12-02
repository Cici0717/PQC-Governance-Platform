/**
 * Platform View 00-B: Project Management, Local/ZIP Import, Live Scan Progress & Report Export
 */
window.initView0Projects = function () {
  const { esc, hooks, openProject, syncSidebarProjects, showToast } = window.PqcApp;
  let pollTimer = null;
  let openLogIds = new Set();

  const statusPill = (st) => {
    if (st === 'COMPLETED') return '<span class="pill pill-green"><span class="status-dot"></span>已完成</span>';
    if (st === 'SCANNING') return '<span class="pill pill-blue"><span class="status-dot pulsing"></span>静态扫描中...</span>';
    if (st === 'AI_REVIEWING') return '<span class="pill pill-purple"><span class="status-dot pulsing"></span>AI 复核中...</span>';
    if (st === 'FAILED') return '<span class="pill pill-red"><span class="status-dot"></span>扫描失败</span>';
    return '<span class="pill pill-gray">待扫描</span>';
  };

  async function refreshProjects() {
    try {
      const list = await window.PqcApi.listProjects();
      const wrap = document.getElementById('projListWrap');
      if (!list.length) {
        wrap.innerHTML = '<div style="padding:28px;text-align:center;color:#64748b;">暂无项目，请在上方导入本机源码目录或上传 .zip 压缩包。</div>';
        return;
      }

      const hasRunning = list.some((p) => p.status === 'SCANNING' || p.status === 'AI_REVIEWING');

      wrap.innerHTML = `<table>
        <thead><tr>
          <th>项目名称与来源</th>
          <th>状态与进度</th>
          <th>资产 / 证据 / 脆弱</th>
          <th>图组件 / 反模式</th>
          <th>操作与报告导出</th>
        </tr></thead>
        <tbody>${list
          .map((p) => {
            const k = p.kpis || {};
            const isRun = p.status === 'SCANNING' || p.status === 'AI_REVIEWING';
            const fillCls = p.status === 'COMPLETED' ? 'done' : (p.status === 'FAILED' ? 'fail' : '');
            const logOpen = openLogIds.has(p.id);
            return `<tr>
              <td>
                <div style="font-weight:700;font-size:13px;">${esc(p.name)} ${p.ai_used ? `<span class="pill pill-purple" style="font-size:10.5px;">AI: ${esc(p.ai_model || '')}</span>` : ''}</div>
                <div style="font-size:11.5px;color:#64748b;margin-top:2px;">${esc(p.description || p.source_path)}</div>
                <div style="font-size:11px;color:#94a3b8;margin-top:2px;">来源：<code>${esc(p.source_type)}</code> ｜ 更新：${esc(p.updated_at)}</div>
              </td>
              <td style="min-width:190px;">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
                  ${statusPill(p.status)}
                  <strong style="font-size:11.5px;">${p.progress_pct}%</strong>
                </div>
                <div class="progress-track"><div class="progress-fill ${fillCls}" style="width:${p.progress_pct}%;"></div></div>
                <div style="font-size:11px;color:${p.status === 'FAILED' ? '#dc2626' : '#64748b'};margin-top:3px;">${esc(p.error_message || p.current_stage)}</div>
              </td>
              <td class="nowrap">
                <div>入图：<strong>${(k.in_graph_assets || 0).toLocaleString()}</strong></div>
                <div>发现：<strong>${k.total_findings || 0}</strong> / 脆弱：<strong style="color:#dc2626;">${k.quantum_vulnerable_findings || 0}</strong></div>
              </td>
              <td class="nowrap">
                <div><span class="pill ${(k.p1_high_gcs || 0) > 0 ? 'pill-red' : 'pill-green'}">${k.p1_high_gcs || 0} P1 / ${k.graph_components || 0} GC</span></div>
                <div style="margin-top:4px;font-size:11.5px;color:#64748b;">反模式：<strong>${k.total_antipatterns || 0}</strong></div>
              </td>
              <td>
                <div style="display:flex;gap:5px;flex-wrap:wrap;">
                  ${p.status === 'COMPLETED' ? `<button class="btn btn-primary btn-sm proj-open-btn" data-id="${esc(p.id)}">进入看板 ↗</button>` : ''}
                  ${p.status === 'COMPLETED' ? `<button class="btn btn-sm proj-md-btn" data-id="${esc(p.id)}">导出 MD</button>` : ''}
                  ${p.status === 'COMPLETED' ? `<button class="btn btn-sm proj-html-btn" data-id="${esc(p.id)}">单文件 HTML</button>` : ''}
                  ${!isRun ? `<button class="btn btn-sm proj-scan-btn" data-id="${esc(p.id)}">${p.status === 'COMPLETED' ? '重新扫描' : '开始扫描'}</button>` : ''}
                  <button class="btn btn-sm proj-log-btn" data-id="${esc(p.id)}">${logOpen ? '收起日志' : '日志'}</button>
                  <button class="btn btn-danger btn-sm proj-del-btn" data-id="${esc(p.id)}" data-name="${esc(p.name)}">删除</button>
                </div>
                <div id="logBox-${esc(p.id)}" style="display:${logOpen ? 'block' : 'none'};"></div>
              </td>
            </tr>`;
          })
          .join('')}</tbody>
      </table>`;

      wrap.querySelectorAll('.proj-open-btn').forEach((b) => b.addEventListener('click', () => openProject(b.dataset.id, 'v1')));
      wrap.querySelectorAll('.proj-md-btn').forEach((b) => b.addEventListener('click', () => window.open(window.PqcApi.markdownReportUrl(b.dataset.id), '_blank')));
      wrap.querySelectorAll('.proj-html-btn').forEach((b) => b.addEventListener('click', () => window.open(window.PqcApi.htmlReportUrl(b.dataset.id), '_blank')));
      wrap.querySelectorAll('.proj-scan-btn').forEach((b) =>
        b.addEventListener('click', async () => {
          try {
            await window.PqcApi.triggerScan(b.dataset.id, true);
            showToast('已启动后台扫描任务');
            refreshProjects();
          } catch (e) {
            showToast('启动失败：' + e.message);
          }
        })
      );
      wrap.querySelectorAll('.proj-del-btn').forEach((b) =>
        b.addEventListener('click', async () => {
          if (!confirm(`确定删除项目「${b.dataset.name}」及其所有扫描产物吗？`)) return;
          try {
            await window.PqcApi.deleteProject(b.dataset.id);
            showToast('项目已删除');
            await syncSidebarProjects();
            refreshProjects();
          } catch (e) {
            showToast('删除失败：' + e.message);
          }
        })
      );
      wrap.querySelectorAll('.proj-log-btn').forEach((b) =>
        b.addEventListener('click', async () => {
          const pid = b.dataset.id;
          if (openLogIds.has(pid)) {
            openLogIds.delete(pid);
            refreshProjects();
            return;
          }
          openLogIds.add(pid);
          const st = await window.PqcApi.getProjectStatus(pid);
          const box = document.getElementById(`logBox-${pid}`);
          if (box) {
            box.style.display = 'block';
            box.innerHTML = `<div class="log-box">${esc((st.logs || []).join('\n') || '暂无日志')}</div>`;
          }
          b.textContent = '收起日志';
        })
      );

      // Re-fetch logs for any open log panels
      for (const pid of openLogIds) {
        try {
          const st = await window.PqcApi.getProjectStatus(pid);
          const box = document.getElementById(`logBox-${pid}`);
          if (box) box.innerHTML = `<div class="log-box">${esc((st.logs || []).join('\n') || '暂无日志')}</div>`;
        } catch (_) {}
      }

      clearTimeout(pollTimer);
      if (hasRunning) {
        pollTimer = setTimeout(async () => {
          await refreshProjects();
          await syncSidebarProjects();
        }, 1600);
      } else {
        await syncSidebarProjects();
      }
    } catch (err) {
      document.getElementById('projListWrap').innerHTML = `<div class="callout callout-red">加载项目列表失败：${esc(err.message)}</div>`;
    }
  }

  // Form 1: Local Directory Import
  document.getElementById('localProjectForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const name = document.getElementById('localProjName').value.trim();
    const source_path = document.getElementById('localProjPath').value.trim();
    const description = document.getElementById('localProjDesc').value.trim();
    const use_ai = document.getElementById('localProjUseAi').checked;
    if (!name || !source_path) return;
    try {
      await window.PqcApi.createLocalProject({ name, source_path, description, auto_scan: true, use_ai });
      document.getElementById('localProjectForm').reset();
      document.getElementById('localProjUseAi').checked = true;
      showToast(`已创建并开始扫描：${name}`);
      refreshProjects();
    } catch (err) {
      showToast(`创建失败：${err.message}`);
    }
  });

  // Form 2: ZIP Upload Import
  document.getElementById('zipProjectForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const name = document.getElementById('zipProjName').value.trim();
    const fileInput = document.getElementById('zipProjFile');
    const description = document.getElementById('zipProjDesc').value.trim();
    const use_ai = document.getElementById('zipProjUseAi').checked;
    if (!name || !fileInput.files.length) return;
    const fd = new FormData();
    fd.append('name', name);
    fd.append('description', description);
    fd.append('auto_scan', 'true');
    fd.append('use_ai', use_ai ? 'true' : 'false');
    fd.append('file', fileInput.files[0]);
    try {
      showToast('正在上传并解压源码包...');
      await window.PqcApi.uploadZipProject(fd);
      document.getElementById('zipProjectForm').reset();
      document.getElementById('zipProjUseAi').checked = true;
      showToast(`上传成功，已开始后台扫描：${name}`);
      refreshProjects();
    } catch (err) {
      showToast(`上传失败：${err.message}`);
    }
  });

  document.getElementById('projRefreshBtn').addEventListener('click', refreshProjects);
  hooks.refreshProjects = refreshProjects;
};
