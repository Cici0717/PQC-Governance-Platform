/**
 * Unified Platform Controller & Data Adapter (v3.0).
 * Supports BOTH:
 *   - Online Platform Mode (FastAPI REST API + Multi-Project Switching)
 *   - Offline Export Mode (`window.PQC_OFFLINE_BUNDLE` single-file HTML)
 */
window.PqcApp = (function () {
  const esc = (s) =>
    String(s ?? '').replace(/[&<>"']/g, (m) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m]));

  let activeProject = null;
  let activeShards = { system: null, evidence: null, risk: null, rules: null };
  let isOfflineMode = false;

  const hooks = {
    highlightTopo: () => {},
    filterEvidence: () => {},
    refreshPortfolio: async () => {},
    refreshProjects: async () => {},
    refreshSettings: async () => {},
  };

  function showToast(msg) {
    const el = document.getElementById('appToast');
    if (!el) return;
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(el._timer);
    el._timer = setTimeout(() => el.classList.remove('show'), 2800);
  }

  function getShards() {
    return activeShards;
  }

  function getActiveProject() {
    return activeProject;
  }

  let currentViewId = 'v0_portfolio';

  function switchView(viewId) {
    currentViewId = viewId;
    document.querySelectorAll('.nav-item').forEach((el) => el.classList.toggle('active', el.dataset.view === viewId));
    document.querySelectorAll('.view').forEach((el) => el.classList.toggle('active', el.id === viewId));
    updateProjectHeaderUI();
    window.scrollTo({ top: 0, behavior: 'smooth' });
    if (viewId === 'v0_portfolio') hooks.refreshPortfolio();
    if (viewId === 'v0_projects') hooks.refreshProjects();
    if (viewId === 'v0_settings') hooks.refreshSettings();
  }

  function activateTab(tabGroupName, targetId) {
    const group = document.querySelector(`.tabs[data-tabgroup="${tabGroupName}"]`);
    if (!group) return;
    group.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t.dataset.target === targetId));
    const parent = group.parentElement;
    parent.querySelectorAll(':scope > .tab-pane').forEach((p) => p.classList.toggle('active', p.id === targetId));
  }

  function jumpToGc(gcId) {
    switchView('v4');
    hooks.highlightTopo(gcId);
  }

  function jumpToEvidence(searchText, tabId, gcId) {
    switchView('v5');
    activateTab('v5Tabs', tabId || 'v5t1');
    hooks.filterEvidence(searchText, tabId || 'v5t1', gcId || 'ALL');
  }

  function updateProjectHeaderUI() {
    const hasProj = Boolean(activeProject && activeShards.risk);
    document.querySelectorAll('.project-nav-item').forEach((el) => el.classList.toggle('disabled', !hasProj));

    const bcName = document.getElementById('topbarProjectName');
    const bcBadges = document.getElementById('topbarBadges');
    const expBtns = document.getElementById('topbarExportGroup');
    const isPlatformView = currentViewId.startsWith('v0_');

    if (isPlatformView) {
      const titles = {
        v0_portfolio: '全局态势总览',
        v0_projects: '项目管理与扫描',
        v0_settings: 'AI 模型与接口配置',
      };
      if (bcName) bcName.textContent = titles[currentViewId] || '平台总控中心';
      if (bcBadges) bcBadges.innerHTML = '';
      if (expBtns) expBtns.style.display = 'none';
      return;
    }

    if (!hasProj) {
      if (bcName) bcName.textContent = '未选择项目';
      if (bcBadges) bcBadges.innerHTML = '';
      if (expBtns) expBtns.style.display = 'none';
      return;
    }
    const K = activeShards.risk.summary_kpis;
    const jdk = activeShards.evidence.enabling_baseline.runtime_baseline.jdk_toolchain_version || 'Unknown';
    if (bcName) bcName.textContent = activeProject.name;
    if (bcBadges) {
      bcBadges.innerHTML = `
        <span class="pill pill-green">${K.total_repo_files.toLocaleString()} 文件对账</span>
        <span class="pill pill-purple">Java ${esc(jdk)}</span>
        ${activeProject.ai_used ? `<span class="pill pill-blue">AI: ${esc(activeProject.ai_model || 'LLM')}</span>` : ''}
      `;
    }
    if (expBtns && !isOfflineMode) {
      expBtns.style.display = 'flex';
      document.getElementById('topExportMdBtn').onclick = () => window.open(window.PqcApi.markdownReportUrl(activeProject.id), '_blank');
      document.getElementById('topExportHtmlBtn').onclick = () => window.open(window.PqcApi.htmlReportUrl(activeProject.id), '_blank');
    }
  }

  function renderActiveProjectViews() {
    if (!activeShards.risk) return;
    window.renderView1System();
    window.renderView2Rules();
    window.renderView3Overview();
    window.renderView4Graph();
    window.renderView5Evidence();
  }

  async function openProject(projectId, targetView = 'v1') {
    try {
      const data = await window.PqcApi.getProjectShards(projectId);
      activeProject = data.project;
      activeShards = {
        system: data.system_profile,
        evidence: data.crypto_evidence,
        risk: data.dependency_risk,
        rules: data.rules_config,
      };
      const sel = document.getElementById('sidebarProjectSelect');
      if (sel) sel.value = projectId;
      updateProjectHeaderUI();
      renderActiveProjectViews();
      switchView(targetView);
      showToast(`已载入项目：${activeProject.name}`);
    } catch (err) {
      showToast(`加载项目失败：${err.message}`);
    }
  }

  async function syncSidebarProjects() {
    if (isOfflineMode) return;
    try {
      const list = await window.PqcApi.listProjects();
      const completed = list.filter((p) => p.status === 'COMPLETED');
      const sel = document.getElementById('sidebarProjectSelect');
      if (!sel) return;
      if (!completed.length) {
        sel.innerHTML = '<option value="">暂无已完成扫描的项目</option>';
        return;
      }
      sel.innerHTML = completed
        .map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`)
        .join('');
      if (activeProject && completed.some((p) => p.id === activeProject.id)) {
        sel.value = activeProject.id;
      } else if (!activeProject && completed.length > 0) {
        // Preload first completed project shards in background so 01..05 are immediately clickable
        const first = completed[0];
        const data = await window.PqcApi.getProjectShards(first.id);
        activeProject = data.project;
        activeShards = {
          system: data.system_profile,
          evidence: data.crypto_evidence,
          risk: data.dependency_risk,
          rules: data.rules_config,
        };
        sel.value = first.id;
        updateProjectHeaderUI();
        renderActiveProjectViews();
      }
    } catch (_) {}
  }

  async function initApp() {
    // Bind navigation
    document.querySelectorAll('.nav-item').forEach((el) =>
      el.addEventListener('click', () => {
        if (!el.classList.contains('disabled')) switchView(el.dataset.view);
      })
    );

    // Bind tabs
    document.querySelectorAll('.tabs').forEach((group) => {
      group.querySelectorAll('.tab').forEach((tab) => {
        tab.addEventListener('click', () => activateTab(group.dataset.tabgroup, tab.dataset.target));
      });
    });

    // Sidebar collapse/expand toggle (anchored to top-left next to sidebar edge)
    const sbBtn = document.getElementById('toggleSidebarBtn');
    if (sbBtn) {
      sbBtn.addEventListener('click', function () {
        const collapsed = document.body.classList.toggle('sidebar-collapsed');
        this.textContent = collapsed ? '»' : '«';
        this.title = collapsed ? '展开侧栏' : '收起侧栏';
      });
    }

    // Check if running as exported standalone offline HTML
    if (window.PQC_OFFLINE_BUNDLE) {
      isOfflineMode = true;
      document.body.classList.add('offline-mode');
      activeProject = window.PQC_OFFLINE_BUNDLE.project;
      const sh = window.PQC_OFFLINE_BUNDLE.shards;
      activeShards = {
        system: sh.system_profile,
        evidence: sh.crypto_evidence,
        risk: sh.dependency_risk,
        rules: sh.rules_config,
      };
      updateProjectHeaderUI();
      renderActiveProjectViews();
      switchView('v1');
      return;
    }

    // Online platform mode
    const sel = document.getElementById('sidebarProjectSelect');
    if (sel) {
      sel.addEventListener('change', () => {
        if (sel.value) openProject(sel.value, 'v1');
      });
    }

    window.initView0Portfolio();
    window.initView0Projects();
    window.initView0Settings();

    // Render portfolio immediately, then preload sidebar project list in background
    switchView('v0_portfolio');
    syncSidebarProjects();
  }

  return {
    esc,
    getShards,
    getActiveProject,
    switchView,
    activateTab,
    jumpToGc,
    jumpToEvidence,
    openProject,
    syncSidebarProjects,
    showToast,
    hooks,
    initApp,
  };
})();
