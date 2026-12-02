/**
 * Platform View 00-C: Open-Source LLM Configuration (DeepSeek / Qwen / Ollama / Custom)
 */
window.initView0Settings = function () {
  const { esc, hooks, showToast } = window.PqcApp;
  let presets = {};

  function applyPreset(key) {
    const p = presets[key];
    if (!p) return;
    document.getElementById('llmProvider').value = key;
    document.getElementById('llmBaseUrl').value = p.base_url;
    document.getElementById('llmModelName').value = p.model_name;
    document.querySelectorAll('.preset-card').forEach((el) => el.classList.toggle('active', el.dataset.preset === key));
  }

  async function refreshSettings() {
    try {
      const [pRes, cfg] = await Promise.all([window.PqcApi.getLlmPresets(), window.PqcApi.getLlmConfig()]);
      presets = pRes.presets || {};

      document.getElementById('llmPresetGrid').innerHTML = Object.entries(presets)
        .map(
          ([k, v]) => `<div class="preset-card ${cfg.provider === k ? 'active' : ''}" data-preset="${esc(k)}">
            <div style="font-weight:700;font-size:13px;">${esc(v.label)}</div>
            <div style="font-size:11px;color:#64748b;margin-top:3px;"><code>${esc(v.model_name)}</code></div>
          </div>`
        )
        .join('');
      document.querySelectorAll('.preset-card').forEach((el) => el.addEventListener('click', () => applyPreset(el.dataset.preset)));

      document.getElementById('llmProvider').value = cfg.provider;
      document.getElementById('llmBaseUrl').value = cfg.base_url;
      document.getElementById('llmModelName').value = cfg.model_name;
      document.getElementById('llmApiKey').value = '';
      document.getElementById('llmApiKey').placeholder = cfg.has_api_key ? `已保存密钥：${cfg.api_key_masked}（留空则保持原密钥不变）` : '请输入 API Key（本地 Ollama 可留空）';
      document.getElementById('llmEnabled').checked = Boolean(cfg.enabled);
      document.getElementById('llmTemp').value = cfg.temperature;
      document.getElementById('llmTimeout').value = cfg.timeout_sec;

      const badge = document.getElementById('llmStatusBadge');
      if (cfg.enabled) {
        badge.className = 'pill pill-green';
        badge.textContent = `AI 增强已启用 (${cfg.provider} / ${cfg.model_name})`;
      } else {
        badge.className = 'pill pill-gray';
        badge.textContent = '当前为纯静态规则兜底模式（未启用大模型）';
      }
    } catch (err) {
      showToast('读取模型配置失败：' + err.message);
    }
  }

  document.getElementById('llmConfigForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const payload = {
      provider: document.getElementById('llmProvider').value,
      base_url: document.getElementById('llmBaseUrl').value.trim(),
      api_key: document.getElementById('llmApiKey').value.trim(),
      model_name: document.getElementById('llmModelName').value.trim(),
      enabled: document.getElementById('llmEnabled').checked,
      temperature: parseFloat(document.getElementById('llmTemp').value || '0.2'),
      timeout_sec: parseInt(document.getElementById('llmTimeout').value || '30', 10),
    };
    try {
      await window.PqcApi.saveLlmConfig(payload);
      showToast('AI 接口配置已保存');
      refreshSettings();
    } catch (err) {
      showToast('保存失败：' + err.message);
    }
  });

  document.getElementById('llmTestBtn').addEventListener('click', async () => {
    const out = document.getElementById('llmTestResult');
    out.style.display = 'block';
    out.className = 'callout callout-blue';
    out.innerHTML = '<div class="callout-body">正在测试与大模型接口的连通性，请稍候...</div>';
    try {
      const res = await window.PqcApi.testLlmConfig({
        provider: document.getElementById('llmProvider').value,
        base_url: document.getElementById('llmBaseUrl').value.trim(),
        api_key: document.getElementById('llmApiKey').value.trim(),
        model_name: document.getElementById('llmModelName').value.trim(),
        timeout_sec: parseInt(document.getElementById('llmTimeout').value || '20', 10),
      });
      if (res.ok) {
        document.getElementById('llmEnabled').checked = true;
        out.className = 'callout callout-green';
        out.innerHTML = `<div class="callout-title" style="color:#065f46;">连通成功（延迟 ${res.latency_ms} ms）</div><div class="callout-body">模型返回：<code>${esc(res.reply_preview)}</code><br/>已自动勾选「启用 AI 大模型」开关，请点击右侧<strong>「保存配置」</strong>使扫描生效。</div>`;
      } else {
        out.className = 'callout callout-red';
        out.innerHTML = `<div class="callout-title" style="color:#991b1b;">连通失败（${res.latency_ms} ms）</div><div class="callout-body">${esc(res.error || '未知错误')}</div>`;
      }
    } catch (err) {
      out.className = 'callout callout-red';
      out.innerHTML = `<div class="callout-body">请求异常：${esc(err.message)}</div>`;
    }
  });

  hooks.refreshSettings = refreshSettings;
};
