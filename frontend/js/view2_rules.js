/**
 * Project View 02: Methodology, Rules Configuration & Glossary
 */
window.renderView2Rules = function () {
  const { esc, getShards } = window.PqcApp;
  const { rules } = getShards();
  const rc = rules.rules_config;

  const renderRows = (arr) =>
    (arr || [])
      .map(
        (r) =>
          `<tr><td><strong>${esc(r.rule)}</strong></td><td>${esc(r.logic)}</td><td><span class="pill pill-blue">${esc(r.source)}</span></td><td>${esc(r.usage)}</td></tr>`
      )
      .join('');

  document.getElementById('rulesDiscoveryBody').innerHTML = renderRows(rc.discovery_rules);
  document.getElementById('rulesRiskBody').innerHTML = renderRows(rc.risk_rules);
  document.getElementById('rulesAgilityBody').innerHTML = renderRows(rc.agility_rules);

  document.getElementById('glossaryGrid').innerHTML = (rc.glossary || [])
    .map((g) => `<div class="gloss-card"><div class="gloss-term">${esc(g.term)}</div><div class="gloss-desc">${esc(g.desc)}</div></div>`)
    .join('');
};
