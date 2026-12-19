'use strict';
'require view';
'require form';
'require rpc';
'require ui';
'require poll';

var callStats = rpc.declare({ object: 'luci.campusqos', method: 'stats', expect: {} });
var callSetClient = rpc.declare({
	object: 'luci.campusqos',
	method: 'set_client',
	params: [ 'ip', 'dl_kbps', 'ul_kbps', 'priority' ],
	expect: {}
});

function fmtRate(bps) {
	bps = Number(bps) || 0;
	var mbps = (bps * 8) / 1e6;
	if (mbps >= 100) return mbps.toFixed(1) + ' Mbps';
	if (mbps >= 1) return mbps.toFixed(2) + ' Mbps';
	return ((bps * 8) / 1e3).toFixed(0) + ' Kbps';
}

function fmtBytes(b) {
	b = Number(b) || 0;
	if (b >= 1073741824) return (b / 1073741824).toFixed(2) + ' GB';
	if (b >= 1048576) return (b / 1048576).toFixed(1) + ' MB';
	if (b >= 1024) return (b / 1024).toFixed(0) + ' KB';
	return Math.round(b) + ' B';
}

function fmtCap(bps) {
	bps = Number(bps) || 0;
	if (bps <= 0) return '不限速';
	var mb = bps / 1e6;
	return mb >= 1 ? (mb.toFixed(1) + ' MB/s') : (Math.round(bps / 1e3) + ' KB/s');
}

return view.extend({
	load: function() {
		return callStats().catch(function() { return {}; });
	},

	_injectCss: function() {
		if (document.getElementById('cq-css')) return;
		var s = document.createElement('style');
		s.id = 'cq-css';
		s.textContent = [
			'.cq-wrap{--cq-bd:rgba(128,128,128,.2);--cq-bg:rgba(128,128,128,.045);font-variant-numeric:tabular-nums;}',
			'.cq-hero{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;padding:16px 18px;border:1px solid var(--cq-bd);border-radius:12px;background:var(--cq-bg);margin-bottom:14px;}',
			'.cq-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-bottom:14px;}',
			'.cq-card{padding:14px 16px;border:1px solid var(--cq-bd);border-radius:12px;background:var(--cq-bg);margin-bottom:14px;}',
			'.cq-kpi-l{font-size:12px;opacity:.75;margin-bottom:4px;}',
			'.cq-kpi-v{font-size:24px;font-weight:700;line-height:1.2;}',
			'.cq-kpi-s{font-size:11.5px;opacity:.72;margin-top:6px;}',
			'.cq-pill{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--cq-bd);}',
			'.cq-pill.ok{color:#10b981;border-color:rgba(16,185,129,.35);background:rgba(16,185,129,.1);}',
			'.cq-pill.warn{color:#f59e0b;border-color:rgba(245,158,11,.35);background:rgba(245,158,11,.1);}',
			'.cq-pill.game{color:#8b5cf6;border-color:rgba(139,92,246,.35);background:rgba(139,92,246,.1);}',
			'.cq-pill.bulk{color:#ef4444;border-color:rgba(239,68,68,.35);background:rgba(239,68,68,.1);}',
			'.cq-tbl{width:100%;border-collapse:collapse;font-size:12.5px;}',
			'.cq-tbl th,.cq-tbl td{padding:8px 9px;border-bottom:1px solid var(--cq-bd);text-align:left;vertical-align:middle;}',
			'.cq-tbl th{font-size:11.5px;opacity:.72;font-weight:600;}',
			'.cq-mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;}',
			'.cq-btns{display:inline-flex;gap:5px;flex-wrap:wrap;}',
			'.cq-bxs{padding:3px 8px!important;font-size:11.5px!important;height:auto!important;border-radius:6px!important;}'
		].join('\n');
		document.head.appendChild(s);
	},

	render: function(initial) {
		this._injectCss();
		var liveHost = E('div', { 'class': 'cq-wrap' });

		var applyQuick = function(ip, dlK, ulK, prio, label) {
			callSetClient(ip, dlK, ulK, prio).then(function(r) {
				ui.addNotification(null, E('p', r.ok ? ('已热更新 ' + ip + ' → ' + label + '（BPF Map 秒级生效）') : '更新失败'), r.ok ? 'info' : 'error');
			});
		};

		var renderLive = function(d) {
			d = d || {};
			var g = d.global || {};
			var clients = d.clients || [];
			var rows = [];
			if (!clients.length) {
				rows.push(E('tr', {}, [E('td', { 'colspan': '6', 'style': 'text-align:center;padding:18px;opacity:.65;' }, '暂无活跃局域网流量记录')]));
			} else {
				clients.forEach(function(c) {
					var pPill = c.prio === 'gaming'
						? E('span', { 'class': 'cq-pill game' }, '电竞 VIP')
						: (c.prio === 'bulk' ? E('span', { 'class': 'cq-pill bulk' }, '下载限权') : E('span', { 'class': 'cq-pill' }, '标准'));
					rows.push(E('tr', {}, [
						E('td', {}, [
							E('div', { 'style': 'font-weight:600;' }, c.host || '未命名终端'),
							E('div', { 'class': 'cq-mono', 'style': 'opacity:.72;font-size:11.5px;' }, c.ip)
						]),
						E('td', { 'class': 'cq-mono', 'style': 'font-weight:600;color:#10b981;' }, '↓ ' + fmtRate(c.rx_bps) + ' / ↑ ' + fmtRate(c.tx_bps)),
						E('td', { 'class': 'cq-mono' }, fmtBytes(c.rx_bytes) + ' / ' + fmtBytes(c.tx_bytes)),
						E('td', { 'class': 'cq-mono' }, (c.game_pps || 0) + ' pps (' + (c.game_pkts || 0) + ')'),
						E('td', {}, [pPill, E('div', { 'class': 'cq-mono', 'style': 'font-size:11px;opacity:.72;margin-top:3px;' }, '限速: ' + fmtCap(c.dl_cap_bps) + ' | 丢包 ' + ((c.dl_dropped || 0) + (c.ul_dropped || 0)))]),
						E('td', { 'style': 'text-align:right;' }, E('div', { 'class': 'cq-btns' }, [
							E('button', { 'class': 'cbi-button cbi-button-apply cq-bxs', 'click': function() { applyQuick(c.ip, 0, 0, 'gaming', '电竞 VIP 零延迟'); } }, '设为电竞VIP'),
							E('button', { 'class': 'cbi-button cbi-button-action cq-bxs', 'click': function() { applyQuick(c.ip, 10000, 2000, 'bulk', '限速 10MB/s'); } }, '限10MB/s'),
							E('button', { 'class': 'cbi-button cbi-button-reset cq-bxs', 'click': function() { applyQuick(c.ip, 0, 0, 'normal', '恢复不限速'); } }, '恢复默认')
						]))
					]));
				});
			}

			liveHost.innerHTML = '';
			liveHost.appendChild(E('div', {}, [
				E('div', { 'class': 'cq-hero' }, [
					E('div', {}, [
						E('div', { 'style': 'font-size:18px;font-weight:700;margin-bottom:4px;' }, 'CampusQoS · Rust + Aya eBPF 电竞智能流控'),
						E('div', { 'style': 'font-size:12.5px;opacity:.75;' }, '零 IFB 折返 · 挂载 br-lan 双向 TCX · 游戏小包/无畏契约/Deadlock 自动 P0 零延迟通道 + 动态带宽预留 · 与 CampusGuard 防检测零冲突。')
					]),
					E('span', { 'class': 'cq-pill ' + (d.running ? 'ok' : 'warn') }, d.running ? ('eBPF TCX 运行中 · ' + (d.iface || 'br-lan')) : '引擎未运行')
				]),
				E('div', { 'class': 'cq-grid' }, [
					E('div', { 'class': 'cq-card', 'style': 'margin:0;' }, [
						E('div', { 'class': 'cq-kpi-l' }, '实时总下行 / 上行'),
						E('div', { 'class': 'cq-kpi-v', 'style': 'color:#10b981;' }, '↓ ' + fmtRate(g.dl_bps)),
						E('div', { 'class': 'cq-kpi-s' }, '↑ ' + fmtRate(g.ul_bps) + ' · 累计 ' + fmtBytes(g.rx_bytes))
					]),
					E('div', { 'class': 'cq-card', 'style': 'margin:0;' }, [
						E('div', { 'class': 'cq-kpi-l' }, 'P0 电竞高优通道'),
						E('div', { 'class': 'cq-kpi-v', 'style': 'color:#8b5cf6;' }, (g.game_pps || 0) + ' pps'),
						E('div', { 'class': 'cq-kpi-s' }, '累计加速 ' + (g.game_pkts || 0) + ' 个游戏/语音包')
					]),
					E('div', { 'class': 'cq-card', 'style': 'margin:0;' }, [
						E('div', { 'class': 'cq-kpi-l' }, 'EDT 队列整形丢包'),
						E('div', { 'class': 'cq-kpi-v', 'style': 'color:#f59e0b;' }, String((g.dl_dropped || 0) + (g.ul_dropped || 0))),
						E('div', { 'class': 'cq-kpi-s' }, '下行 ' + (g.dl_dropped || 0) + ' · 上行 ' + (g.ul_dropped || 0) + '（抗 Bufferbloat）')
					]),
					E('div', { 'class': 'cq-card', 'style': 'margin:0;' }, [
						E('div', { 'class': 'cq-kpi-l' }, '活跃局域网终端'),
						E('div', { 'class': 'cq-kpi-v', 'style': 'color:#3b82f6;' }, String(clients.length)),
						E('div', { 'class': 'cq-kpi-s' }, 'BPF Map 秒级热改限速，无需重启')
					])
				]),
				E('div', { 'class': 'cq-card' }, [
					E('div', { 'style': 'font-size:14px;font-weight:700;margin-bottom:10px;' }, '实时终端网速与一键流控（点击按钮 5ms 热生效）'),
					E('div', { 'style': 'overflow-x:auto;' }, [
						E('table', { 'class': 'cq-tbl' }, [
							E('thead', {}, E('tr', {}, [
								E('th', {}, '终端 / IP'),
								E('th', {}, '实时网速'),
								E('th', {}, '累计流量 (下/上)'),
								E('th', {}, '游戏高优包'),
								E('th', {}, '策略 / 丢包'),
								E('th', { 'style': 'text-align:right;' }, '热控操作')
							])),
							E('tbody', {}, rows)
						])
					])
				])
			]));
		};

		renderLive(initial);
		poll.add(function() {
			if (document.hidden) return Promise.resolve();
			return callStats().then(renderLive).catch(function() {});
		}, 2);

		var m = new form.Map('campusqos');
		var s = m.section(form.NamedSection, 'main', '_live');
		s.anonymous = true;
		s.render = function() { return liveHost; };

		s = m.section(form.NamedSection, 'main', 'main', _('全局带宽与电竞防跳 Ping 参数'));
		var o = s.option(form.Flag, 'enabled', _('启用 CampusQoS eBPF 引擎')); o.rmempty = false;
		o = s.option(form.Value, 'iface', _('挂载网桥接口')); o.default = 'br-lan';
		o = s.option(form.Value, 'dl_mbps', _('总下行带宽上限 (Mbps，0=仅监控不限速)'),
			_('建议设为实测宽带下行的 92%–95%（例如千兆设 900，百兆设 95）以彻底消除 Bufferbloat。'));
		o.datatype = 'ufloat'; o.default = '0';
		o = s.option(form.Value, 'ul_mbps', _('总上行带宽上限 (Mbps，0=不限速)'),
			_('建议设为实测上行的 90%–95%，防止满载上传把游戏 Ping 顶爆。'));
		o.datatype = 'ufloat'; o.default = '0';
		o = s.option(form.Flag, 'game_prio', _('启用 P0 电竞极速通道（无畏契约 / Deadlock / Steam / Vivox / ACK）')); o.rmempty = false;
		o = s.option(form.Value, 'game_reserve_pct', _('检测到游戏流量时为大象流动态预留余量 (%)'),
			_('有游戏活跃时自动把大下载上限下调该比例，游戏结束 3 秒后自动恢复 100% 满速。'));
		o.datatype = 'range(0,50)'; o.default = '15';
		o = s.option(form.Value, 'burst_ms', _('EDT 最大突发窗口 (毫秒)'));
		o.datatype = 'range(5,200)'; o.default = '30';

		s = m.section(form.GridSection, 'client', _('按设备精细流控规则（热更新 BPF Map，不断网）'));
		s.addremove = true;
		s.anonymous = true;
		o = s.option(form.Flag, 'enabled', _('启用')); o.default = '1'; o.rmempty = false;
		o = s.option(form.Value, 'ip', _('内网 IP 地址')); o.datatype = 'ip4addr';
		o = s.option(form.ListValue, 'priority', _('优先级'));
		o.value('normal', _('标准'));
		o.value('gaming', _('电竞 VIP（全流量 P0 免排队）'));
		o.value('bulk', _('下载限权（游戏活跃时额外压低带宽）'));
		o.default = 'normal';
		o = s.option(form.Value, 'dl_kbps', _('下行限速 (KB/s，0=不限)')); o.datatype = 'uinteger'; o.default = '0';
		o = s.option(form.Value, 'ul_kbps', _('上行限速 (KB/s，0=不限)')); o.datatype = 'uinteger'; o.default = '0';

		return m.render();
	}
});
