/**
 * Thin REST API Client for PQC Governance Platform Backend.
 */
window.PqcApi = (function () {
  async function request(url, opts = {}) {
    const res = await fetch(url, opts);
    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try {
        const j = await res.json();
        if (j.detail) msg = typeof j.detail === 'string' ? j.detail : JSON.stringify(j.detail);
      } catch (_) {}
      throw new Error(msg);
    }
    return res.json();
  }

  return {
    getPortfolio: () => request('/api/portfolio'),
    listProjects: () => request('/api/projects'),
    createLocalProject: (payload) =>
      request('/api/projects/local', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      }),
    uploadZipProject: (formData) =>
      request('/api/projects/upload', {
        method: 'POST',
        body: formData,
      }),
    triggerScan: (projectId, useAi = true) =>
      request(`/api/projects/${encodeURIComponent(projectId)}/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ use_ai: useAi }),
      }),
    getProjectStatus: (projectId) => request(`/api/projects/${encodeURIComponent(projectId)}/status`),
    getProjectShards: (projectId) => request(`/api/projects/${encodeURIComponent(projectId)}/shards`),
    deleteProject: (projectId) => request(`/api/projects/${encodeURIComponent(projectId)}`, { method: 'DELETE' }),
    getLlmPresets: () => request('/api/settings/presets'),
    getLlmConfig: () => request('/api/settings/llm'),
    saveLlmConfig: (payload) =>
      request('/api/settings/llm', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      }),
    testLlmConfig: (payload) =>
      request('/api/settings/llm/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      }),
    markdownReportUrl: (projectId) => `/api/projects/${encodeURIComponent(projectId)}/report/markdown`,
    htmlReportUrl: (projectId) => `/api/projects/${encodeURIComponent(projectId)}/report/html`,
  };
})();
