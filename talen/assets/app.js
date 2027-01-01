// Generic renderer for the management UI. Views are declared in views.js
// (window.TALEN_VIEWS); this file only handles routing, polling, helpers and
// error reporting so adding a view does not touch the shell or the server.
(() => {
  const token = new URLSearchParams(location.search).get('token') || '';
  const state = { selectedPeer: null, selectedInstance: null };

  const esc = (v) => String(v ?? '').replace(/[&<>"]/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;',
  }[c]));

  const bytes = (n) => {
    if (!n) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0, v = n;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return v.toFixed(v >= 10 || i === 0 ? 0 : 1) + ' ' + units[i];
  };

  const fmtMs = (v) => (v != null && v > 0)
    ? (v < 10 ? v.toFixed(2) : v.toFixed(1)) + ' ms'
    : '-';

  const fmtUs = (us) => (us == null ? '-' : (us / 1000).toFixed(2) + ' ms');

  function withToken(path) {
    if (!token) return path;
    return path + (path.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(token);
  }

  async function getJSON(path) {
    const resp = await fetch(withToken(path), { cache: 'no-store', credentials: 'same-origin' });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || ('HTTP ' + resp.status));
    return data;
  }

  async function postJSON(path, body) {
    const resp = await fetch(withToken(path), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify(body),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || ('HTTP ' + resp.status));
    return data;
  }

  // Rows/columns helper shared by read-only views. A column is
  // { title, cell(row, data) } and returns an HTML string.
  function table(columns, rows, emptyText) {
    const head = columns.map((c) => `<th>${esc(c.title)}</th>`).join('');
    const body = rows.map((row) => `<tr>${columns.map((c) => `<td>${c.cell(row)}</td>`).join('')}</tr>`).join('');
    return `<div class="table-wrap"><table><thead><tr>${head}</tr></thead><tbody>${body ||
      `<tr><td colspan="${columns.length}" class="muted">${esc(emptyText || '暂无数据')}</td></tr>`}</tbody></table></div>`;
  }

  const ctx = {
    state, esc, bytes, fmtMs, fmtUs, getJSON, postJSON, withToken, table,
    token, query: token ? '?token=' + encodeURIComponent(token) : '',
  };
  window.TalenApp = ctx;

  const views = (window.TALEN_VIEWS || []).filter(Boolean);
  const navEl = document.getElementById('nav');
  const viewEl = document.getElementById('view');
  const metaEl = document.getElementById('meta');
  let active = null;

  function renderNav(activeId) {
    navEl.innerHTML = views.map((view) =>
      `<button type="button" data-view="${esc(view.id)}" class="${view.id === activeId ? 'active' : ''}">${esc(view.title)}</button>`
    ).join('');
  }

  async function fetchData(names) {
    const data = {};
    await Promise.all((names || []).map(async (name) => {
      data[name] = await getJSON('/api/' + name);
    }));
    return data;
  }

  function updateMeta(status) {
    if (!status || !Array.isArray(status.instances)) return;
    const time = new Date(status.updated_unix * 1000).toLocaleTimeString();
    metaEl.textContent = `pid ${status.pid} · 更新 ${time} · 实例 ${status.instances.length}`;
  }

  async function activate(view) {
    if (active) {
      clearInterval(active.timer);
      if (active.mounted && typeof active.mounted.destroy === 'function') {
        try { active.mounted.destroy(); } catch (_) { /* ignore */ }
      }
    }
    const url = new URL(location.href);
    if (view.id === views[0].id) url.searchParams.delete('view');
    else url.searchParams.set('view', view.id);
    history.replaceState(null, '', url);

    renderNav(view.id);
    viewEl.innerHTML = '';
    metaEl.textContent = '加载中…';

    let mounted = null;
    if (typeof view.mount === 'function') mounted = view.mount(viewEl, ctx);
    active = { view, mounted, timer: null };

    const refresh = async () => {
      if (document.hidden || active?.view !== view) return;
      try {
        const data = await fetchData(view.data);
        if (active?.view !== view) return;
        if (data.status) updateMeta(data.status);
        if (mounted) {
          if (typeof mounted.update === 'function') mounted.update(data, ctx);
        } else if (typeof view.update === 'function') {
          viewEl.innerHTML = view.update(data, ctx);
        }
      } catch (error) {
        if (active?.view === view) metaEl.textContent = '读取失败：' + error.message;
      }
    };

    await refresh();
    if (active?.view === view) active.timer = setInterval(refresh, view.poll || 2000);
  }

  navEl.addEventListener('click', (event) => {
    const button = event.target.closest('button[data-view]');
    if (!button) return;
    const view = views.find((v) => v.id === button.getAttribute('data-view'));
    if (view && view !== active?.view) activate(view);
  });

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && active?.view) {
      const view = active.view;
      const mounted = active.mounted;
      (async () => {
        try {
          const data = await fetchData(view.data);
          if (active?.view !== view) return;
          if (data.status) updateMeta(data.status);
          if (mounted) { if (typeof mounted.update === 'function') mounted.update(data, ctx); }
          else if (typeof view.update === 'function') viewEl.innerHTML = view.update(data, ctx);
        } catch (_) { /* keep last rendering */ }
      })();
    }
  });

  if (!views.length) {
    metaEl.textContent = '未加载任何视图';
    return;
  }
  const requested = new URLSearchParams(location.search).get('view');
  const initial = views.find((v) => v.id === requested) || views[0];
  activate(initial);
})();
