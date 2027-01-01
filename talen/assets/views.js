// View descriptors for the management UI.
//
// Each view is a plain object:
//   { id, title, data: ['status', ...], poll, update(data, ctx) -> html }
// or, when it owns form state or incremental widgets:
//   { id, title, data: [...], poll, mount(root, ctx) -> { update(data, ctx) } }
// Adding a read-only view that reuses existing data only needs a new entry
// here — the shell, renderer and routing stay untouched.
(() => {
  // ---------------------------------------------------------------------------
  // Diagnostics: topology graph + event timeline (shared selection state)
  // ---------------------------------------------------------------------------
  function diagnosticsView() {
    return {
      id: 'diagnostics',
      title: '诊断',
      data: ['topology', 'events'],
      poll: 2000,
      mount(root, ctx) {
        root.innerHTML = `
          <div class="diag">
            <div class="card">
              <div class="card-head">
                <span class="card-title">拓扑</span>
                <span class="muted" id="topoStatus"></span>
              </div>
              <div class="tabs" id="topoTabs" hidden></div>
              <div class="alerts" id="topoAlerts"></div>
              <div class="topo-wrap">
                <svg id="topoSvg" class="topo-svg" viewBox="0 0 720 440" role="img" aria-label="网络拓扑"></svg>
              </div>
              <div class="legend">
                <span><i class="local"></i>本机</span>
                <span><i class="direct"></i>直连</span>
                <span><i class="relay"></i>中继</span>
                <span><i class="island"></i>孤岛</span>
                <span><i class="badge"></i>公 / 禁转 徽标</span>
                <span>点击节点定位路径</span>
              </div>
            </div>
            <div class="card">
              <div class="card-head">
                <span class="card-title">事件时间线</span>
                <span class="muted" id="eventStatus"></span>
              </div>
              <div class="chips" id="eventChips"></div>
              <div class="timeline" id="timeline"><div class="empty">加载中…</div></div>
            </div>
          </div>`;

        const el = (id) => root.querySelector('#' + id);
        const diag = {
          topology: [],
          events: [],
          selectedInstance: null,
          filter: 'all',
          topoKey: '',
          timelineKey: '',
          lastRenderedSeq: 0,
          eventsLoaded: false,
        };
        const selectedPeer = () => ctx.state.selectedPeer;
        const setSelectedPeer = (value) => { ctx.state.selectedPeer = value; };

        const FILTERS = [
          ['all', '全部'],
          ['conn', '连接'],
          ['peer', '节点'],
          ['listener', '监听'],
          ['error', '错误'],
          ['address', '地址'],
          ['other', '其它'],
        ];
        const isIslandNode = (n) => n.path === null;

        function currentView() {
          if (!diag.topology.length) return null;
          let view = diag.topology.find((v) => v.instance === diag.selectedInstance);
          if (!view) {
            view = diag.topology[0];
            diag.selectedInstance = view.instance;
          }
          return view;
        }

        function renderTabs() {
          const tabs = el('topoTabs');
          if (diag.topology.length <= 1) {
            tabs.hidden = true;
            tabs.innerHTML = '';
            return;
          }
          tabs.hidden = false;
          tabs.innerHTML = diag.topology.map((v) => `
            <button type="button" data-instance="${ctx.esc(v.instance)}" class="${v.instance === diag.selectedInstance ? 'active' : ''}">${ctx.esc(v.instance)}</button>`).join('');
        }

        function renderAlerts(view) {
          const alerts = [];
          if (view) {
            if (!view.global_map) alerts.push(['全局拓扑未同步，仅显示本地直连与路由下一跳', 'alert']);
            if (view.stale_self_report) alerts.push(['全局视角略有滞后，本机直连以实时路由为准', 'alert']);
            if (view.islands && view.islands.length) alerts.push([`${view.islands.length} 个节点未与本地连通`, 'alert']);
            if (selectedPeer() != null && !view.nodes.some((n) => n.peer_id === selectedPeer())) {
              alerts.push([`已选节点 #${selectedPeer()} 不在当前视图中（仅按事件筛选）`, 'alert info']);
            }
          }
          el('topoAlerts').innerHTML = alerts.map(([text, cls]) =>
            `<span class="${cls}">${ctx.esc(text)}</span>`).join('');
        }

        function edgeKey(a, b) {
          return a <= b ? `${a}-${b}` : `${b}-${a}`;
        }

        // Deterministic layout: BFS distance from local gives the ring, nodes in
        // a ring are ordered by (parent angle, peer id) so polling redraws at
        // the same coordinates. Unreachable nodes sit in a band at the bottom.
        function computeLayout(view) {
          const cx = 360, cy = 185, maxR = 150;
          const adj = new Map();
          for (const e of view.edges) {
            if (!adj.has(e.a)) adj.set(e.a, []);
            if (!adj.has(e.b)) adj.set(e.b, []);
            adj.get(e.a).push(e.b);
            adj.get(e.b).push(e.a);
          }
          const dist = new Map([[view.local_peer_id, 0]]);
          const queue = [view.local_peer_id];
          while (queue.length) {
            const cur = queue.shift();
            for (const next of adj.get(cur) || []) {
              if (!dist.has(next)) {
                dist.set(next, dist.get(cur) + 1);
                queue.push(next);
              }
            }
          }

          const pos = new Map();
          const angleOf = new Map();
          pos.set(view.local_peer_id, { x: cx, y: cy });
          angleOf.set(view.local_peer_id, -Math.PI / 2);

          // A crowded graph only draws this node, one-hop and two-hop rings;
          // otherwise up to five rings fit (radii scale with sqrt(layer)).
          let maxDist = 0;
          for (const n of view.nodes) {
            const d = dist.get(n.peer_id);
            if (d !== undefined && d > maxDist) maxDist = d;
          }
          const maxLayerShown = view.nodes.length > 40 ? 2 : Math.min(maxDist, 5);

          const layers = new Map();
          const islands = [];
          let folded = 0;
          for (const n of view.nodes) {
            if (n.peer_id === view.local_peer_id) continue;
            if (isIslandNode(n) || !dist.has(n.peer_id)) {
              islands.push(n);
              continue;
            }
            const d = dist.get(n.peer_id);
            if (d > maxLayerShown) {
              folded++;
              continue;
            }
            if (!layers.has(d)) layers.set(d, []);
            layers.get(d).push(n);
          }
          const maxLayer = Math.max(0, ...layers.keys());
          for (let layer = 1; layer <= maxLayer; layer++) {
            const list = layers.get(layer);
            const parentAngle = (n) => {
              const cands = (adj.get(n.peer_id) || []).filter((id) => dist.get(id) === layer - 1);
              let best = null;
              for (const id of cands) {
                const angle = angleOf.get(id);
                if (angle !== undefined && (best === null || angle < best)) best = angle;
              }
              if (best === null && n.next_hop != null && angleOf.has(n.next_hop)) best = angleOf.get(n.next_hop);
              return best === null ? 0 : best;
            };
            list.sort((a, b) => (parentAngle(a) - parentAngle(b)) || (a.peer_id - b.peer_id));
            const radius = maxLayer === 0 ? 0 : maxR * Math.sqrt(layer / maxLayer);
            const count = list.length;
            list.forEach((n, index) => {
              const angle = -Math.PI / 2 + (2 * Math.PI * index) / count;
              angleOf.set(n.peer_id, angle);
              pos.set(n.peer_id, { x: cx + radius * Math.cos(angle), y: cy + radius * Math.sin(angle) });
            });
          }

          // Unreachable (and, in the degraded no-global-map view, relayed) nodes.
          const shownIslands = islands.slice(0, 12);
          const step = shownIslands.length > 1 ? Math.min(74, 600 / (shownIslands.length - 1)) : 0;
          const startX = 360 - (step * (shownIslands.length - 1)) / 2;
          shownIslands.forEach((n, index) => {
            pos.set(n.peer_id, { x: startX + step * index, y: 396 });
          });
          return { pos, islands: shownIslands, hiddenIslands: islands.length - shownIslands.length, folded, maxLayerShown };
        }

        function nodeTitle(n, view) {
          const lines = [];
          lines.push(n.local ? `本机 ${n.hostname || ''} (#${n.peer_id})` : `${n.hostname || '节点'} (#${n.peer_id})`);
          if (n.ipv4) lines.push(`地址 ${n.ipv4}`);
          if (n.local) {
            lines.push('跳数 0');
          } else {
            const kind = n.direct ? '直连' : '中继/远端';
            lines.push(`${kind} · 下一跳 ${n.next_hop ?? '-'}`);
            lines.push(`路由 cost ${n.cost ?? '-'} · 路径延迟 ${n.path_latency_ms != null ? n.path_latency_ms.toFixed(1) + ' ms' : '-'}`);
            lines.push(n.path ? `路径 ${[view.local_peer_id, ...n.path].join(' → ')}` : '未与本地连通（孤岛）');
          }
          if (n.public_server) lines.push('公共服务器');
          if (n.avoid_relay) lines.push('拒绝中继数据');
          return lines.join(' · ');
        }

        function drawTopology(view) {
          const svg = el('topoSvg');
          if (!view) {
            svg.innerHTML = '<text x="360" y="220" text-anchor="middle" class="band-label">暂无拓扑数据</text>';
            return;
          }
          const { pos, islands, hiddenIslands, folded, maxLayerShown } = computeLayout(view);
          const byId = new Map(view.nodes.map((n) => [n.peer_id, n]));

          const selected = selectedPeer() != null ? byId.get(selectedPeer()) : null;
          const selectedPath = selected && selected.peer_id !== view.local_peer_id && selected.path
            ? [view.local_peer_id, ...selected.path]
            : null;
          const pathEdgeKeys = new Set();
          if (selectedPath) {
            for (let i = 1; i < selectedPath.length; i++) pathEdgeKeys.add(edgeKey(selectedPath[i - 1], selectedPath[i]));
          }
          const onPath = new Set(selectedPath || (selected ? [view.local_peer_id, selected.peer_id] : []));

          const parts = [];

          // Real edges (from the projection).
          for (const e of view.edges) {
            const pa = pos.get(e.a), pb = pos.get(e.b);
            if (!pa || !pb) continue;
            const key = edgeKey(e.a, e.b);
            let cls = e.source === 'local' ? 'edge local' : 'edge';
            if (selectedPeer() != null) {
              if (pathEdgeKeys.has(key)) cls += ' hot';
              else cls += ' dim';
            }
            const latency = e.latency_ms != null ? `${e.latency_ms} ms` : '未测延迟';
            const src = e.source === 'local' ? '本机直连' : '全局拓扑';
            parts.push(`<line class="${cls}" x1="${pa.x.toFixed(1)}" y1="${pa.y.toFixed(1)}" x2="${pb.x.toFixed(1)}" y2="${pb.y.toFixed(1)}"><title>#${e.a} ↔ #${e.b} · ${latency}（${src}）</title></line>`);
          }

          // Degraded view: relayed nodes without a graph path still know their
          // next hop; show it as a dashed hint instead of pretending a link.
          const nextHopEdges = [];
          for (const n of islands) {
            if (n.local || n.next_hop == null || n.next_hop === n.peer_id) continue;
            const from = pos.get(n.peer_id), to = pos.get(n.next_hop);
            if (!from || !to) continue;
            const hot = selectedPeer() === n.peer_id;
            const cls = 'edge next-hop' + (hot ? ' hot' : (selectedPeer() != null && !hot ? ' dim' : ''));
            parts.push(`<line class="${cls}" x1="${from.x.toFixed(1)}" y1="${from.y.toFixed(1)}" x2="${to.x.toFixed(1)}" y2="${to.y.toFixed(1)}"><title>#${n.peer_id} 下一跳 #${n.next_hop}（来自路由表）</title></line>`);
            nextHopEdges.push({ from, to, hot });
          }

          // Band separator for unreachable nodes.
          if (islands.length) {
            parts.push('<line class="band-line" x1="36" y1="352" x2="684" y2="352"></line>');
            parts.push(`<text class="band-label" x="40" y="369">未与本地连通 ${islands.length + hiddenIslands}</text>`);
          }

          // Latency labels on the highlighted path.
          for (const e of view.edges) {
            if (!pathEdgeKeys.has(edgeKey(e.a, e.b))) continue;
            const pa = pos.get(e.a), pb = pos.get(e.b);
            if (!pa || !pb || e.latency_ms == null) continue;
            parts.push(`<text class="edge-label" x="${((pa.x + pb.x) / 2).toFixed(1)}" y="${((pa.y + pb.y) / 2 - 5).toFixed(1)}">${e.latency_ms} ms</text>`);
          }
          if (nextHopEdges.length) {
            for (const item of nextHopEdges) {
              if (selectedPeer() != null && !item.hot) continue;
              const mx = item.from.x + (item.to.x - item.from.x) * 0.62;
              const my = item.from.y + (item.to.y - item.from.y) * 0.62;
              parts.push(`<text class="next-label" x="${mx.toFixed(1)}" y="${(my - 4).toFixed(1)}">下一跳</text>`);
            }
          }
          if (folded > 0) {
            parts.push(`<text class="band-label" x="684" y="432" text-anchor="end">+${folded} 个更远节点（超过 ${maxLayerShown} 跳）</text>`);
          }
          if (hiddenIslands > 0) {
            parts.push(`<text class="band-label" x="684" y="350" text-anchor="end">+${hiddenIslands} 个孤岛未画出</text>`);
          }

          // Nodes.
          for (const n of view.nodes) {
            const p = pos.get(n.peer_id);
            if (!p) continue;
            const island = isIslandNode(n) || !n.direct && !n.path;
            const r = n.local ? 19 : 14;
            let cls = 'node';
            if (n.local) cls += ' local';
            else if (island) cls += ' island';
            else if (n.direct) cls += ' direct';
            else cls += ' relay';
            if (selectedPeer() === n.peer_id) cls += ' selected';
            if (selectedPeer() != null) {
              if (onPath.has(n.peer_id)) cls += ' on-path';
              else cls += ' dim';
            }
            const badges = [];
            if (n.public_server) badges.push('公');
            if (n.avoid_relay) badges.push('禁转');
            const name = n.hostname || `#${n.peer_id}`;
            const sub = n.local ? `本机 #${n.peer_id}` : `#${n.peer_id} · ${n.direct ? '直连' : (n.routed ? '中继' : '未路由')}`;
            parts.push(`<g class="${cls}" data-peer="${n.peer_id}">`);
            parts.push(`<title>${ctx.esc(nodeTitle(n, view))}</title>`);
            parts.push(`<circle class="body" cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${r}"></circle>`);
            if (badges.length) {
              parts.push(`<text class="badge" x="${p.x.toFixed(1)}" y="${(p.y - r - 5).toFixed(1)}">${badges.join('·')}</text>`);
            }
            parts.push(`<text x="${p.x.toFixed(1)}" y="${(p.y + r + 13).toFixed(1)}">${ctx.esc(name)}</text>`);
            parts.push(`<text class="sub" x="${p.x.toFixed(1)}" y="${(p.y + r + 25).toFixed(1)}">${ctx.esc(sub)}</text>`);
            parts.push('</g>');
          }

          svg.innerHTML = parts.join('');
        }

        function renderTopologyPanel() {
          const view = currentView();
          renderTabs();
          renderAlerts(view);
          const key = view ? JSON.stringify(view) + '|' + selectedPeer() : 'none|' + selectedPeer();
          if (key === diag.topoKey) return;
          diag.topoKey = key;
          drawTopology(view);
        }

        function filterPredicate() {
          switch (diag.filter) {
            case 'conn': return (e) => e.category === 'conn';
            case 'peer': return (e) => e.category === 'peer';
            case 'listener': return (e) => e.category === 'listener';
            case 'error': return (e) => !!e.error;
            case 'address': return (e) => e.category === 'address';
            case 'other': return (e) => ['outbound', 'misc', 'internal'].includes(e.category);
            default: return () => true;
          }
        }

        function renderTimeline(force) {
          const chips = el('eventChips');
          chips.innerHTML = FILTERS.map(([value, label]) =>
            `<button type="button" data-filter="${value}" class="${diag.filter === value ? 'active' : ''}">${label}</button>`).join('');

          const timeline = el('timeline');
          const status = el('eventStatus');
          let events = diag.events.filter((e) => diag.selectedInstance == null || e.instance === diag.selectedInstance);
          events.sort((a, b) => b.seq - a.seq);
          const pred = filterPredicate();
          const shown = events.filter(pred).slice(0, 100);
          const maxSeq = events.length ? events[0].seq : 0;
          const minSeq = events.length ? events[events.length - 1].seq : 0;
          status.textContent = `${events.length} 条 · 显示 ${shown.length}`;
          const key = [diag.filter, diag.selectedInstance, selectedPeer(), events.length, maxSeq, minSeq].join('|');
          if (!force && key === diag.timelineKey) return;
          diag.timelineKey = key;

          if (!events.length) {
            timeline.innerHTML = '<div class="empty">暂无事件（实例重启后重新记录）</div>';
            return;
          }
          if (!shown.length) {
            timeline.innerHTML = '<div class="empty">当前筛选无事件</div>';
            return;
          }

          const freshAfter = diag.lastRenderedSeq;
          const parts = [];
          const seenInstanceId = new Map();
          for (const e of shown) {
            const previousId = seenInstanceId.get(e.instance);
            if (previousId !== undefined && previousId !== e.instance_id) {
              parts.push('<div class="ev-sep">实例已重启（以下为重启前事件）</div>');
            }
            seenInstanceId.set(e.instance, e.instance_id);
            const time = new Date(e.unix_ms).toLocaleTimeString();
            let cls = 'ev ' + ctx.esc(e.category);
            if (e.error) cls += ' error';
            if (selectedPeer() != null) {
              cls += e.peer_id === selectedPeer() ? ' related' : ' faded';
            }
            if (freshAfter > 0 && e.seq > freshAfter) cls += ' fresh';
            const title = [
              `${e.kind} · ${new Date(e.unix_ms).toLocaleString()}`,
              e.error ? `错误：${e.error}` : '',
              e.detail ? JSON.stringify(e.detail) : '',
              e.peer_id != null ? '点击筛选该节点' : '',
            ].filter(Boolean).join(' · ');
            parts.push(`<div class="${cls}" ${e.peer_id != null ? `data-peer="${e.peer_id}"` : ''} title="${ctx.esc(title)}">` +
              `<span class="t">${ctx.esc(time)}</span><span class="dot"></span><span class="txt">${ctx.esc(e.summary)}</span></div>`);
          }
          timeline.innerHTML = parts.join('');
          diag.lastRenderedSeq = Math.max(diag.lastRenderedSeq, maxSeq);
        }

        el('topoTabs').addEventListener('click', (event) => {
          const button = event.target.closest('button[data-instance]');
          if (!button) return;
          diag.selectedInstance = button.getAttribute('data-instance');
          setSelectedPeer(null);
          diag.topoKey = '';
          diag.timelineKey = '';
          renderTopologyPanel();
          renderTimeline(true);
        });

        el('eventChips').addEventListener('click', (event) => {
          const button = event.target.closest('button[data-filter]');
          if (!button) return;
          diag.filter = button.getAttribute('data-filter');
          renderTimeline(false);
        });

        el('timeline').addEventListener('click', (event) => {
          const row = event.target.closest('.ev[data-peer]');
          if (!row) return;
          const peerId = Number(row.getAttribute('data-peer'));
          setSelectedPeer(selectedPeer() === peerId ? null : peerId);
          diag.topoKey = '';
          renderTopologyPanel();
          renderTimeline(true);
        });

        el('topoSvg').addEventListener('click', (event) => {
          const node = event.target.closest('[data-peer]');
          const peerId = node ? Number(node.getAttribute('data-peer')) : null;
          setSelectedPeer(peerId !== null && selectedPeer() === peerId ? null : peerId);
          renderTopologyPanel();
          renderTimeline(true);
        });

        return {
          update(data) {
            if (Array.isArray(data.topology)) {
              diag.topology = data.topology;
              renderTopologyPanel();
            }
            if (Array.isArray(data.events)) {
              diag.events = data.events;
              diag.eventsLoaded = true;
              renderTimeline(false);
            }
          },
        };
      },
    };
  }

  // ---------------------------------------------------------------------------
  // Path tracing
  // ---------------------------------------------------------------------------
  function traceView() {
    return {
      id: 'trace',
      title: '路径追踪',
      data: ['routes', 'peers'],
      poll: 5000,
      mount(root, ctx) {
        root.innerHTML = `
          <div class="group">
            <h3>路径追踪</h3>
            <p class="muted">输入或选择目标（主机名 / IPv4 / peer id），查看从本机出发的路由路径。勾选“同时探测 RTT”会对每一跳发起探测（受 6 秒总预算限制）。</p>
            <form id="traceForm" class="row" autocomplete="off">
              <input id="traceTarget" list="traceTargets" placeholder="目标主机名 / IPv4 / peer id" />
              <datalist id="traceTargets"></datalist>
              <label class="muted"><input type="checkbox" id="traceProbe" /> 同时探测 RTT</label>
              <button type="submit">追踪路径</button>
              <span class="msg" id="traceStatus"></span>
            </form>
          </div>
          <div id="traceResult"></div>`;
        const el = (id) => root.querySelector('#' + id);
        const form = el('traceForm');
        const targetEl = el('traceTarget');
        const probeEl = el('traceProbe');
        const statusEl = el('traceStatus');
        const resultEl = el('traceResult');
        let targetsLoaded = false;

        function renderReport(report) {
          const from = report.from || {};
          const target = report.target || {};
          const hops = report.hops || [];
          const warnings = [];
          if (report.advertised_cost != null && report.advertised_cost !== hops.length) {
            warnings.push(`路由表开销为 ${report.advertised_cost}，与拓扑跳数 ${hops.length} 不一致（缓存拓扑可能滞后）`);
          }
          if (report.kernel_next_hop != null && hops.length && report.kernel_next_hop !== hops[0].peer_id) {
            warnings.push(`内核下一跳为 #${report.kernel_next_hop}，与拓扑首跳 #${hops[0].peer_id} 不一致，路径仅供参考`);
          }
          const sourceLabel = report.source === 'topology' ? '完整拓扑路径' : '仅首跳（全局拓扑不可用）';
          const hopRow = (hop, index) => {
            const rtt = hop.rtt || {};
            let rttHtml = '-';
            if (hop.skipped) rttHtml = '<span class="idle">预算用尽</span>';
            else if (rtt.sent) {
              rttHtml = `平均 ${ctx.fmtUs(rtt.avg_us)}<br><span class="muted">min ${ctx.fmtUs(rtt.min_us)} · max ${ctx.fmtUs(rtt.max_us)} · ${rtt.replies}/${rtt.sent}</span>`;
              if (rtt.replies < rtt.sent) rttHtml += `<br><span class="idle">丢 ${rtt.sent - rtt.replies}</span>`;
            }
            const node = `<strong>${ctx.esc(hop.hostname || '未知')}</strong><br><span class="muted mono">#${hop.peer_id}${hop.ipv4 ? ' · ' + ctx.esc(hop.ipv4) : ''}</span>`;
            const link = hop.direct ? '<span class="ok">直连</span>' : `经 #${hop.next_hop}`;
            return {
              hop,
              index,
              node,
              link,
              rttHtml,
            };
          };
          const rows = hops.map((hop, index) => {
            const r = hopRow(hop, index);
            return `<tr>
              <td>${index + 1}</td>
              <td>${r.node}</td>
              <td>${r.link}</td>
              <td>${hop.cost}</td>
              <td>${r.rttHtml}</td>
            </tr>`;
          }).join('');
          resultEl.innerHTML = `
            <div class="group">
              <div class="row" style="justify-content:space-between">
                <div><strong>${ctx.esc(from.hostname || '本机')}</strong> <span class="muted">#${from.peer_id}${from.ipv4 ? ' · ' + ctx.esc(from.ipv4) : ''}</span>
                  &nbsp;→&nbsp; <strong>${ctx.esc(target.hostname || '目标')}</strong> <span class="muted">#${target.peer_id}${target.ipv4 ? ' · ' + ctx.esc(target.ipv4) : ''}</span></div>
                <span class="pill">${ctx.esc(sourceLabel)}</span>
              </div>
              ${warnings.map((w) => `<div class="note">${ctx.esc(w)}</div>`).join('')}
              <div class="table-wrap"><table>
                <thead><tr><th>跳</th><th>节点</th><th>链路</th><th>路由开销</th><th>RTT${probeEl.checked ? '（3 次探测）' : ''}</th></tr></thead>
                <tbody>${rows || '<tr><td colspan="5" class="muted">无路径信息</td></tr>'}</tbody>
              </table></div>
            </div>`;
        }

        async function run() {
          const target = targetEl.value.trim();
          if (!target) {
            statusEl.className = 'msg err';
            statusEl.textContent = '请输入或选择目标';
            return;
          }
          const probe = probeEl.checked;
          statusEl.className = 'msg';
          statusEl.textContent = probe ? '追踪并探测 RTT 中（最多约 6 秒）…' : '追踪中…';
          resultEl.innerHTML = '';
          try {
            const report = await ctx.getJSON(`/api/trace?target=${encodeURIComponent(target)}&probe=${probe ? 3 : 0}`);
            statusEl.textContent = '';
            renderReport(report);
          } catch (error) {
            statusEl.className = 'msg err';
            statusEl.textContent = '失败：' + error.message;
          }
        }

        form.addEventListener('submit', (event) => {
          event.preventDefault();
          run();
        });

        return {
          update(data) {
            if (!targetsLoaded) {
              const seen = new Set();
              const options = [];
              for (const route of data.routes || []) {
                if (route.cost === 0) continue;
                for (const value of [route.hostname, route.ipv4, String(route.peer_id)]) {
                  if (!value || seen.has(value)) continue;
                  seen.add(value);
                  options.push(`<option value="${ctx.esc(value)}"></option>`);
                }
              }
              el('traceTargets').innerHTML = options.join('');
              targetsLoaded = true;
              if (!targetEl.value && ctx.state.selectedPeer != null) {
                targetEl.value = String(ctx.state.selectedPeer);
              }
            }
          },
        };
      },
    };
  }

  // ---------------------------------------------------------------------------
  // Read-only table views
  // ---------------------------------------------------------------------------
  function statusInstances(data) {
    return (data.status && data.status.instances) || [];
  }

  function overviewView() {
    return {
      id: 'overview',
      title: '概览',
      data: ['status', 'peers', 'routes', 'events'],
      poll: 2000,
      update(data, ctx) {
        const instances = statusInstances(data);
        const routes = data.routes || [];
        const events = data.events || [];
        const running = instances.filter((i) => i.running).length;
        const peers = instances.reduce((sum, i) => sum + (i.peer_count || 0), 0);
        const direct = instances.reduce((sum, i) => sum + (i.direct_peer_count || 0), 0);
        const remoteRoutes = routes.filter((r) => r.cost > 0).length;
        const errors = events.filter((e) => !!e.error).length;
        const card = (label, value, hint) => `
          <div class="kpi"><div class="label">${ctx.esc(label)}</div><div class="value">${value}</div><div class="hint">${ctx.esc(hint || '')}</div></div>`;
        const kpis = [
          card('实例（运行中 / 总数）', `${running} / ${instances.length}`, `进程 pid ${data.status?.pid ?? '-'}`),
          card('在线节点', String(peers), '按实例合计（含中继远端）'),
          card('直连节点', String(direct), '一跳可达，含打洞成功'),
          card('路由条目', String(remoteRoutes), '不含本机行'),
          card('近期事件', String(events.length), errors ? `其中错误 ${errors} 条` : '无错误事件'),
        ].join('');
        const columns = [
          { title: '实例', cell: (i) => `${ctx.esc(i.instance_name)}<br><span class="muted mono">${ctx.esc(i.instance_id)}</span>` },
          { title: '状态', cell: (i) => `<span class="${i.running ? 'ok' : 'idle'}">${i.running ? '运行中' : '未就绪'}</span>${i.error ? '<br><span class="muted">' + ctx.esc(i.error) + '</span>' : ''}` },
          { title: '本机地址', cell: (i) => ctx.esc(i.ipv4 || '-') },
          { title: '节点（在线 / 直连）', cell: (i) => `${i.peer_count} / ${i.direct_peer_count || 0}` },
          { title: '监听', cell: (i) => (i.listeners && i.listeners.length) ? i.listeners.map(ctx.esc).join('<br>') : '-' },
        ];
        return `<div class="kpis">${kpis}</div><h2>实例概览</h2>${ctx.table(columns, instances, '无实例')}`;
      },
    };
  }

  function instancesView() {
    return {
      id: 'instances',
      title: '实例',
      data: ['status'],
      poll: 2000,
      update(data, ctx) {
        const instances = statusInstances(data);
        const columns = [
          { title: '实例', cell: (i) => `${ctx.esc(i.instance_name)}<br><span class="muted mono">${ctx.esc(i.instance_id)}</span>` },
          { title: '状态', cell: (i) => `<span class="${i.running ? 'ok' : 'idle'}">${i.running ? '运行中' : '未就绪'}</span>${i.error ? '<br><span class="muted">' + ctx.esc(i.error) + '</span>' : ''}` },
          { title: 'peer id', cell: (i) => `#${i.peer_id}` },
          { title: '主机名', cell: (i) => ctx.esc(i.hostname || '-') },
          { title: '本机地址', cell: (i) => ctx.esc(i.ipv4 || '-') },
          { title: '节点（在线 / 直连）', cell: (i) => `${i.peer_count} / ${i.direct_peer_count || 0}` },
          { title: '监听', cell: (i) => (i.listeners && i.listeners.length) ? i.listeners.map(ctx.esc).join('<br>') : '-' },
        ];
        return ctx.table(columns, instances, '无实例');
      },
    };
  }

  function nodesView() {
    return {
      id: 'nodes',
      title: '节点',
      data: ['peers'],
      poll: 2000,
      update(data, ctx) {
        const peers = (data.peers || []).slice().sort((a, b) =>
          String(a.instance).localeCompare(String(b.instance)) || (a.peer_id - b.peer_id));
        const columns = [
          { title: '实例', cell: (p) => ctx.esc(p.instance) },
          { title: '节点', cell: (p) => `${ctx.esc(p.hostname || '-')}<br><span class="muted mono">#${p.peer_id}</span>` },
          { title: '地址', cell: (p) => ctx.esc(p.ipv4 || '-') },
          {
            title: '可达', cell: (p) => p.directly_connected
              ? '<span class="ok">直连</span>'
              : (p.next_hop != null ? `中继<br><span class="muted">下一跳 #${p.next_hop}</span>` : '<span class="muted">未路由</span>'),
          },
          {
            title: '隧道 / P2P', cell: (p) => `${ctx.esc(p.tunnel || '-')}${p.p2p ? `<br><span class="pill">${ctx.esc(p.p2p)}</span>` : ''}`,
          },
          { title: '延迟', cell: (p) => ctx.fmtMs(p.latency_ms) },
          { title: '丢包', cell: (p) => ((p.loss_rate || 0) * 100).toFixed(2) + '%' },
          { title: '接收 / 发送', cell: (p) => `${ctx.bytes(p.rx_bytes)} / ${ctx.bytes(p.tx_bytes)}` },
          { title: '版本', cell: (p) => ctx.esc(p.version || '-') },
        ];
        return ctx.table(columns, peers, '无节点');
      },
    };
  }

  function connsView() {
    return {
      id: 'conns',
      title: '连接',
      data: ['peers'],
      poll: 2000,
      update(data, ctx) {
        const peers = data.peers || [];
        const rows = [];
        for (const p of peers) {
          for (const c of p.conns || []) {
            rows.push({ peer: p, conn: c });
          }
        }
        rows.sort((a, b) => String(a.peer.instance).localeCompare(String(b.peer.instance))
          || (a.peer.peer_id - b.peer.peer_id) || String(a.conn.conn_id).localeCompare(String(b.conn.conn_id)));
        const columns = [
          { title: '实例', cell: (r) => ctx.esc(r.peer.instance) },
          { title: '节点', cell: (r) => `${ctx.esc(r.peer.hostname || '-')} <span class="muted">#${r.peer.peer_id}</span>` },
          { title: '连接 ID', cell: (r) => `<span class="mono muted">${ctx.esc(r.conn.conn_id)}</span>` },
          { title: '网络', cell: (r) => ctx.esc(r.conn.network_name || '-') },
          { title: '隧道', cell: (r) => ctx.esc(r.conn.tunnel || '-') },
          { title: '方向', cell: (r) => r.conn.is_client ? '主动' : '被动' },
          { title: '状态', cell: (r) => r.conn.is_closed ? '<span class="idle">已关闭</span>' : '<span class="ok">正常</span>' },
          { title: '延迟', cell: (r) => ctx.fmtMs(r.conn.latency_ms) },
          { title: '丢包', cell: (r) => ((r.conn.loss_rate || 0) * 100).toFixed(2) + '%' },
          { title: '收包 / 发包', cell: (r) => `${r.conn.rx_packets} / ${r.conn.tx_packets}` },
          { title: '接收 / 发送', cell: (r) => `${ctx.bytes(r.conn.rx_bytes)} / ${ctx.bytes(r.conn.tx_bytes)}` },
        ];
        return ctx.table(columns, rows, '无连接');
      },
    };
  }

  function routesView() {
    return {
      id: 'routes',
      title: '路由',
      data: ['routes'],
      poll: 2000,
      update(data, ctx) {
        const routes = data.routes || [];
        const columns = [
          { title: '实例', cell: (r) => ctx.esc(r.instance) },
          { title: '节点', cell: (r) => `${ctx.esc(r.hostname || '-')}<br><span class="muted mono">#${r.peer_id}</span>` },
          { title: '地址', cell: (r) => ctx.esc(r.ipv4 || '-') },
          { title: '开销', cell: (r) => r.cost === 0 ? '<span class="muted">本机</span>' : String(r.cost) },
          { title: '下一跳', cell: (r) => r.cost === 0 ? '-' : `#${r.next_hop_peer_id}` },
          { title: '路径延迟', cell: (r) => ctx.fmtMs(r.path_latency_ms) },
          { title: '代理网段', cell: (r) => (r.proxy_cidrs && r.proxy_cidrs.length) ? r.proxy_cidrs.map(ctx.esc).join('<br>') : '-' },
          { title: '版本', cell: (r) => ctx.esc(r.version || '-') },
        ];
        return ctx.table(columns, routes, '无路由');
      },
    };
  }

  // ---------------------------------------------------------------------------
  // Configuration: grouped form + raw TOML editor
  // ---------------------------------------------------------------------------
  function configView() {
    return {
      id: 'config',
      title: '配置',
      data: ['status', 'routes'],
      poll: 3000,
      mount(root, ctx) {
        root.innerHTML = `
          <div class="group">
            <h3>网络与地址（需重启）</h3>
            <p class="note">保存将重建实例，短暂断线；编辑保留原文件注释与键序，启动失败会自动恢复上一份配置。</p>
            <form id="configForm" autocomplete="off">
              <table>
                <tbody>
                  <tr><th style="width:180px">网络名称</th><td><input id="cfgNetworkName" required /></td></tr>
                  <tr><th>网络密钥</th><td><input id="cfgNetworkSecret" type="password" placeholder="留空表示不修改" /></td></tr>
                  <tr><th>本机地址</th><td><input id="cfgIpv4" placeholder="10.144.144.1/24" /></td></tr>
                  <tr><th>监听</th><td><input id="cfgListeners" placeholder="tcp://0.0.0.0:11010, udp://0.0.0.0:11010" /></td></tr>
                  <tr><th>主机名</th><td><input id="cfgHostname" /></td></tr>
                  <tr><th>MTU</th><td><input id="cfgMtu" type="number" min="576" max="65535" placeholder="1380" /></td></tr>
                </tbody>
              </table>
              <p class="row"><button type="submit">保存并重启实例</button> <span class="msg" id="cfgStatus"></span></p>
            </form>
          </div>

          <div class="group">
            <h3>运行信息（只读）</h3>
            <div class="table-wrap"><table>
              <thead><tr><th>实例</th><th>实例 ID</th><th>peer id / 主机名</th><th>版本</th><th>本机地址</th><th>运行监听</th><th>节点（在线 / 直连）</th></tr></thead>
              <tbody id="cfgReadonly"><tr><td colspan="7" class="muted">加载中…</td></tr></tbody>
            </table></div>
          </div>

          <div class="group">
            <h3>原始 TOML</h3>
            <p class="muted">高级项（ACL、端口转发、加密、日志等）可在原文中编辑；默认脱敏显示网络密钥，显式显示原文后才可编辑。</p>
            <div class="row">
              <button type="button" class="secondary" id="rawReveal">显示原文并编辑</button>
              <button type="button" id="rawSave" disabled>保存原文并重启</button>
              <span class="msg" id="rawStatus"></span>
            </div>
            <textarea id="rawText" readonly spellcheck="false"></textarea>
          </div>`;

        const el = (id) => root.querySelector('#' + id);
        const form = el('configForm');
        const statusEl = el('cfgStatus');
        const rawText = el('rawText');
        const rawReveal = el('rawReveal');
        const rawSave = el('rawSave');
        const rawStatus = el('rawStatus');
        let editable = true;

        function setFormEnabled(enabled) {
          form.querySelectorAll('input, button').forEach((node) => { node.disabled = !enabled; });
        }

        async function loadConfig() {
          try {
            const cfg = await ctx.getJSON('/api/config');
            editable = cfg.editable !== false;
            if (!editable) {
              setFormEnabled(false);
              const list = (cfg.instances || []).join(', ');
              statusEl.className = 'msg err';
              statusEl.textContent = '多实例模式：配置页只读，请直接编辑 config.toml 与实例文件' + (list ? '（实例：' + list + '）' : '');
              return;
            }
            editable = true;
            setFormEnabled(true);
            statusEl.className = 'msg';
            statusEl.textContent = '';
            el('cfgNetworkName').value = cfg.network_name || '';
            el('cfgIpv4').value = cfg.ipv4 || '';
            el('cfgListeners').value = (cfg.listeners || []).join(', ');
            el('cfgHostname').value = cfg.hostname || '';
            el('cfgMtu').value = cfg.mtu ?? '';
            el('cfgNetworkSecret').value = '';
            el('cfgNetworkSecret').placeholder = cfg.has_secret ? '已设置，留空表示不修改' : '未设置';
          } catch (error) {
            statusEl.className = 'msg err';
            statusEl.textContent = '读取配置失败：' + error.message;
          }
        }

        async function loadRaw(reveal) {
          try {
            const view = await ctx.getJSON('/api/raw' + (reveal ? '?reveal=1' : ''));
            rawText.value = view.text || '';
            if (!view.editable) {
              rawText.readOnly = true;
              rawReveal.disabled = true;
              rawSave.disabled = true;
              rawStatus.className = 'msg err';
              rawStatus.textContent = '多实例模式：配置页只读，请直接编辑 config.toml 与实例文件';
              return;
            }
            if (view.redacted) {
              rawText.readOnly = true;
              rawReveal.disabled = false;
              rawSave.disabled = true;
              rawStatus.className = 'msg';
              rawStatus.textContent = '已脱敏（网络密钥已隐藏）；点击“显示原文并编辑”后可修改';
            } else {
              rawText.readOnly = false;
              rawReveal.disabled = true;
              rawSave.disabled = false;
              rawStatus.className = 'msg';
              rawStatus.textContent = '可编辑；保存会校验并重启实例，失败自动回滚';
            }
          } catch (error) {
            rawStatus.className = 'msg err';
            rawStatus.textContent = '读取原文失败：' + error.message;
          }
        }

        form.addEventListener('submit', async (event) => {
          event.preventDefault();
          if (!editable) return;
          const patch = {
            network_name: el('cfgNetworkName').value.trim(),
            ipv4: el('cfgIpv4').value.trim(),
            listeners: el('cfgListeners').value.split(',').map((s) => s.trim()).filter(Boolean),
            hostname: el('cfgHostname').value.trim(),
          };
          const secret = el('cfgNetworkSecret').value;
          if (secret) patch.network_secret = secret;
          const mtu = el('cfgMtu').value;
          if (mtu) patch.mtu = Number(mtu);

          const button = form.querySelector('button[type="submit"]');
          button.disabled = true;
          statusEl.className = 'msg';
          statusEl.textContent = '保存并重启中…';
          try {
            await ctx.postJSON('/api/config', patch);
            statusEl.className = 'msg ok';
            statusEl.textContent = '已保存并重启';
            await loadConfig();
            await loadRaw(false);
          } catch (error) {
            statusEl.className = 'msg err';
            statusEl.textContent = '失败：' + error.message;
          } finally {
            button.disabled = !editable;
          }
        });

        rawReveal.addEventListener('click', () => loadRaw(true));
        rawSave.addEventListener('click', async () => {
          rawSave.disabled = true;
          rawStatus.className = 'msg';
          rawStatus.textContent = '保存并重启中…';
          try {
            await ctx.postJSON('/api/raw', { text: rawText.value });
            rawStatus.className = 'msg ok';
            rawStatus.textContent = '已保存并重启';
            await loadConfig();
            // Re-fetch the masked view so the secret is hidden again.
            await loadRaw(false);
          } catch (error) {
            rawStatus.className = 'msg err';
            rawStatus.textContent = '失败：' + error.message;
          } finally {
            rawSave.disabled = rawText.readOnly;
          }
        });

        loadConfig();
        loadRaw(false);

        return {
          update(data) {
            const instances = statusInstances(data);
            const routes = data.routes || [];
            const tbody = el('cfgReadonly');
            tbody.innerHTML = instances.map((inst) => {
              const local = routes.find((r) => r.instance === inst.instance_name && r.cost === 0) || {};
              return `<tr>
                <td>${ctx.esc(inst.instance_name)}</td>
                <td class="mono muted">${ctx.esc(inst.instance_id)}</td>
                <td>#${inst.peer_id} <span class="muted">${ctx.esc(inst.hostname || '')}</span></td>
                <td>${ctx.esc(local.version || '-')}</td>
                <td>${ctx.esc(inst.ipv4 || '-')}</td>
                <td>${(inst.listeners || []).map(ctx.esc).join('<br>') || '-'}</td>
                <td>${inst.peer_count} / ${inst.direct_peer_count || 0}</td>
              </tr>`;
            }).join('') || '<tr><td colspan="7" class="muted">无实例</td></tr>';
          },
        };
      },
    };
  }

  window.TALEN_VIEWS = [
    diagnosticsView(),
    traceView(),
    overviewView(),
    instancesView(),
    nodesView(),
    connsView(),
    routesView(),
    configView(),
  ];
})();
