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
var callSpeedtest = rpc.declare({
	object: 'luci.campusqos',
	method: 'speedtest',
	params: [ 'url' ],
	expect: {}
});
var callApplyCaps = rpc.declare({
	object: 'luci.campusqos',
	method: 'apply_caps',
	params: [ 'dl_mbps', 'ul_mbps', 'mwan_sync', 'mwan_flow_cap' ],
	expect: {}
});

function fmtRate(bps) {
	bps = Number(bps) || 0;
	var mbps = (bps * 8) / 1e6;
	if (mbps >= 100) return mbps.toFixed(1) + ' Mbps';
	if (mbps >= 1) return mbps.toFixed(2) + ' Mbps';
	return ((bps * 8) / 1e3).toFixed(0) + ' Kbps';
}

function fmtKbps(kbps) {
	kbps = Number(kbps) || 0;
	if (kbps >= 100000) return (kbps / 1000).toFixed(1) + ' Mbps';
	if (kbps >= 1000) return (kbps / 1000).toFixed(2) + ' Mbps';
	return Math.round(kbps) + ' Kbps';
}

function fmtBytes(b) {
	b = Number(b) || 0;
	if (b >= 1099511627776) return (b / 1099511627776).toFixed(2) + ' TB';
	if (b >= 1073741824) return (b / 1073741824).toFixed(2) + ' GB';
	if (b >= 1048576) return (b / 1048576).toFixed(1) + ' MB';
	if (b >= 1024) return (b / 1024).toFixed(0) + ' KB';
	return Math.round(b) + ' B';
}

function fmtNum(n) {
	n = Number(n) || 0;
	if (n >= 1e9) return (n / 1e9).toFixed(2) + 'B';
	if (n >= 1e6) return (n / 1e6).toFixed(2) + 'M';
	if (n >= 1e4) return (n / 1e3).toFixed(1) + 'K';
	return Math.round(n).toLocaleString();
}

function fmtCap(bps) {
	bps = Number(bps) || 0;
	if (bps <= 0) return '不限速';
	var mb = bps / 1e6;
	return mb >= 1 ? (mb.toFixed(1) + ' MB/s') : (Math.round(bps / 1e3) + ' KB/s');
}

function fmtDuration(sec) {
	sec = Math.max(0, Math.floor(Number(sec) || 0));
	var h = Math.floor(sec / 3600);
	var m = Math.floor((sec % 3600) / 60);
	var s = sec % 60;
	if (h > 0) return h + 'h ' + m + 'm';
	if (m > 0) return m + 'm ' + s + 's';
	return s + 's';
}

function createSvg(tag, attrs) {
	var el = document.createElementNS('http://www.w3.org/2000/svg', tag);
	if (attrs) {
		for (var k in attrs) el.setAttribute(k, attrs[k]);
	}
	return el;
}

function svgLinePts(arr, maxV, w, h, pad) {
	var n = arr.length;
	if (!n) return '';
	var uw = w - pad * 2, uh = h - pad * 2;
	var denom = maxV > 0 ? maxV : 1;
	var step = n > 1 ? uw / (n - 1) : 0;
	var pts = new Array(n);
	for (var i = 0; i < n; i++) {
		var x = pad + i * step;
		var y = pad + uh - (Math.min(arr[i], denom) / denom) * uh;
		pts[i] = x.toFixed(1) + ',' + y.toFixed(1);
	}
	return pts.join(' ');
}

function svgAreaPts(linePts, h, pad) {
	if (!linePts) return '';
	var parts = linePts.split(' ');
	var x0 = parts[0].split(',')[0];
	var x1 = parts[parts.length - 1].split(',')[0];
	var yBot = (h - pad).toFixed(1);
	return x0 + ',' + yBot + ' ' + linePts + ' ' + x1 + ',' + yBot;
}

return view.extend({
	_paused: false,
	_interval: 2,
	_filter: '',
	_sortBy: 'rate',
	_pollFn: null,
	_lastData: null,

	load: function() {
		var t0 = performance.now();
		return callStats().then(function(d) {
			return { data: d || {}, rtt: performance.now() - t0 };
		}).catch(function() {
			return { data: {}, rtt: 0 };
		});
	},

	_injectCss: function() {
		if (document.getElementById('cq-css')) return;
		var s = document.createElement('style');
		s.id = 'cq-css';
		s.textContent = [
			'.cq-wrap{--cq-bd:rgba(128,128,128,.2);--cq-bg:rgba(128,128,128,.045);font-variant-numeric:tabular-nums;}',
			'.cq-hero{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;padding:16px 18px;border:1px solid var(--cq-bd);border-radius:12px;background:var(--cq-bg);margin-bottom:12px;}',
			'.cq-bar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;padding:10px 14px;border:1px solid var(--cq-bd);border-radius:10px;background:var(--cq-bg);margin-bottom:14px;}',
			'.cq-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(195px,1fr));gap:12px;margin-bottom:14px;}',
			'.cq-grid-2{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:12px;margin-bottom:14px;}',
			'.cq-card{padding:14px 16px;border:1px solid var(--cq-bd);border-radius:12px;background:var(--cq-bg);}',
			'.cq-kpi-top{display:flex;justify-content:space-between;align-items:center;font-size:12px;opacity:.76;margin-bottom:4px;gap:6px;}',
			'.cq-kpi-v{font-size:23px;font-weight:700;line-height:1.18;letter-spacing:-.3px;}',
			'.cq-kpi-s{font-size:11.5px;opacity:.72;margin-top:6px;line-height:1.4;}',
			'.cq-pill{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--cq-bd);white-space:nowrap;}',
			'.cq-pill.ok{color:#10b981;border-color:rgba(16,185,129,.35);background:rgba(16,185,129,.1);}',
			'.cq-pill.warn{color:#f59e0b;border-color:rgba(245,158,11,.35);background:rgba(245,158,11,.1);}',
			'.cq-pill.info{color:#3b82f6;border-color:rgba(59,130,246,.35);background:rgba(59,130,246,.1);}',
			'.cq-pill.game{color:#8b5cf6;border-color:rgba(139,92,246,.35);background:rgba(139,92,246,.12);}',
			'.cq-pill.bulk{color:#ef4444;border-color:rgba(239,68,68,.35);background:rgba(239,68,68,.1);}',
			'.cq-dot{width:7px;height:7px;border-radius:50%;background:currentColor;display:inline-block;}',
			'.cq-svg{width:100%;height:112px;display:block;}',
			'.cq-stack{display:flex;height:13px;border-radius:8px;overflow:hidden;background:rgba(128,128,128,.16);margin:10px 0 8px;}',
			'.cq-seg{height:100%;transition:width .3s ease;}',
			'.cq-leg{display:flex;flex-wrap:wrap;gap:12px;font-size:11.5px;opacity:.88;}',
			'.cq-leg-i{display:inline-flex;align-items:center;gap:5px;}',
			'.cq-sw{width:9px;height:9px;border-radius:3px;display:inline-block;}',
			'.cq-share{height:5px;border-radius:4px;background:rgba(128,128,128,.18);overflow:hidden;margin-top:4px;width:110px;}',
			'.cq-share-f{height:100%;background:linear-gradient(90deg,#10b981,#3b82f6);}',
			'.cq-tbl{width:100%;border-collapse:collapse;font-size:12.5px;}',
			'.cq-tbl th,.cq-tbl td{padding:8px 9px;border-bottom:1px solid var(--cq-bd);text-align:left;vertical-align:middle;}',
			'.cq-tbl th{font-size:11.5px;opacity:.72;font-weight:600;white-space:nowrap;}',
			'.cq-mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;}',
			'.cq-btns{display:inline-flex;gap:5px;flex-wrap:wrap;align-items:center;}',
			'.cq-bxs{padding:3px 8px!important;font-size:11.5px!important;height:auto!important;border-radius:6px!important;}',
			'.cq-ctrls{display:flex;flex-wrap:wrap;gap:6px;align-items:center;}',
			'.cq-ctrls select,.cq-ctrls input,.cq-ctrls button{height:30px;font-size:12px;border-radius:6px;}'
		].join('\n');
		document.head.appendChild(s);
	},

	_openSpeedtestModal: function(onDone) {
		var urlInp = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'style': 'width:100%;box-sizing:border-box;',
			'placeholder': '留空自动使用内置测速源（Cloudflare / 阿里 / 腾讯镜像）'
		});
		var statusBox = E('div', { 'style': 'padding:10px 12px;border-radius:8px;border:1px solid rgba(128,128,128,.25);background:rgba(128,128,128,.05);font-size:12.5px;line-height:1.6;' },
			'点击「开始 6 秒测速」，自动测量当前带宽（检测到 CampusMWAN 加权多线时自动多口并发实测并汇总聚合总速）。');
		var dlLbl = E('div', { 'style': 'font-size:12px;margin-bottom:4px;font-weight:600;' }, '推荐下行上限 (Mbps)');
		var ulLbl = E('div', { 'style': 'font-size:12px;margin-bottom:4px;font-weight:600;' }, '推荐上行上限 (Mbps，可按实测微调)');
		var dlInp = E('input', { 'type': 'number', 'step': '0.5', 'min': '0', 'max': '10000', 'class': 'cbi-input-text', 'placeholder': '下行 Mbps' });
		var ulInp = E('input', { 'type': 'number', 'step': '0.5', 'min': '0', 'max': '10000', 'class': 'cbi-input-text', 'placeholder': '上行 Mbps' });
		var lastStRes = null;
		var mwanSyncCb = E('input', {
			'type': 'checkbox',
			'checked': 'checked',
			'change': function() {
				if (!lastStRes || !lastStRes.mwan_multi) return;
				if (mwanSyncCb.checked) {
					dlLbl.textContent = '单线基准下行上限 (Mbps，MWAN 将自动 × ' + lastStRes.healthy_wans + ' 线)';
					ulLbl.textContent = '单线基准上行上限 (Mbps，MWAN 将自动 × ' + lastStRes.healthy_wans + ' 线)';
					dlInp.value = String(lastStRes.rec_per_wan_dl_mbps);
					ulInp.value = String(lastStRes.rec_per_wan_ul_mbps);
				} else {
					dlLbl.textContent = '静态聚合总下行上限 (Mbps)';
					ulLbl.textContent = '静态聚合总上行上限 (Mbps)';
					dlInp.value = String(lastStRes.rec_agg_dl_mbps);
					ulInp.value = String(lastStRes.rec_agg_ul_mbps);
				}
			}
		});
		var mwanSyncWrap = E('label', { 'style': 'display:none;align-items:center;gap:8px;font-size:12.5px;cursor:pointer;padding:8px 10px;border-radius:8px;border:1px solid rgba(59,130,246,.32);background:rgba(59,130,246,.08);' }, [
			mwanSyncCb,
			E('span', {}, '启用 CampusMWAN 动态联动（填单线带宽，随在线线路数自动伸缩 + 单流防爆保护）')
		]);
		var applyBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-apply',
			'disabled': 'disabled',
			'click': function() {
				var d = Math.max(0, parseFloat(dlInp.value) || 0);
				var u = Math.max(0, parseFloat(ulInp.value) || 0);
				var ms = (lastStRes && lastStRes.mwan_multi) ? (mwanSyncCb.checked ? 1 : 0) : -1;
				var mf = (ms === 1) ? 1 : -1;
				applyBtn.disabled = true;
				callApplyCaps(d, u, ms, mf).then(function(r) {
					ui.hideModal();
					var extra = (r && r.mwan_sync) ? '（已开启 MWAN 动态伸缩 + 单流防爆）' : '';
					ui.addNotification(null, E('p', r && r.ok
						? ('已写入并 5ms 热生效：下行 ' + r.dl_mbps + ' Mbps / 上行 ' + r.ul_mbps + ' Mbps' + extra)
						: ('写入失败：' + ((r && r.error) || '未知错误'))), r && r.ok ? 'info' : 'error');
					if (onDone) onDone();
				});
			}
		}, '写入并 5ms 热生效');

		var runBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-positive',
			'click': function() {
				runBtn.disabled = true;
				runBtn.textContent = '正在测速 (~6s)...';
				statusBox.textContent = '正在并发下载采样测速，请稍候 3–6 秒...';
				callSpeedtest(urlInp.value || '').then(function(res) {
					runBtn.disabled = false;
					runBtn.textContent = '重新测速';
					if (res && res.ok) {
						lastStRes = res;
						statusBox.innerHTML = '';
						if (res.mwan_multi) {
							statusBox.appendChild(E('div', {}, [
								E('strong', { 'style': 'color:#10b981;' }, '多线并发测速完成 · ' + res.source),
								'（', res.ok_wans + '/' + res.healthy_wans + ' 条线有效）：聚合实测 ',
								E('strong', { 'style': 'color:#3b82f6;' }, Number(res.dl_mbps).toFixed(1) + ' Mbps'),
								' · 单线均值 ', E('strong', {}, Number(res.per_wan_dl_mbps).toFixed(1) + ' Mbps')
							]));
							var pills = (res.wans || []).map(function(w) {
								return E('span', {
									'class': 'cq-pill ' + (w.ok ? 'ok' : 'bulk'),
									'style': 'margin-top:6px;font-size:11.5px;'
								}, w.name + ' (' + w.dev + '): ' + (w.ok ? (Number(w.dl_mbps).toFixed(1) + ' Mbps') : '超时/无速'));
							});
							statusBox.appendChild(E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:6px;margin-top:4px;' }, pills));
							mwanSyncWrap.style.display = 'flex';
							mwanSyncCb.checked = true;
							dlLbl.textContent = '单线基准下行上限 (Mbps，MWAN 将自动 × ' + res.healthy_wans + ' 线)';
							ulLbl.textContent = '单线基准上行上限 (Mbps，MWAN 将自动 × ' + res.healthy_wans + ' 线)';
							dlInp.value = String(res.rec_per_wan_dl_mbps);
							ulInp.value = String(res.rec_per_wan_ul_mbps);
						} else {
							mwanSyncWrap.style.display = 'none';
							dlLbl.textContent = '推荐下行上限 (Mbps)';
							ulLbl.textContent = '推荐上行上限 (Mbps，可按实测微调)';
							statusBox.appendChild(E('div', {}, [
								E('strong', { 'style': 'color:#10b981;' }, '测速完成 · ' + res.source),
								'：实测下行 ', E('strong', {}, Number(res.dl_mbps).toFixed(1) + ' Mbps'),
								'（建连 ' + Number(res.connect_ms).toFixed(1) + ' ms）→ 推荐 92% 整形值：',
								E('strong', { 'style': 'color:#3b82f6;' }, res.rec_dl_mbps + ' Mbps')
							]));
							dlInp.value = String(res.rec_dl_mbps);
							ulInp.value = String(res.rec_ul_mbps);
						}
						applyBtn.disabled = false;
					} else {
						statusBox.textContent = '测速失败：' + ((res && res.error) || '请检查外网连接');
					}
				}).catch(function(err) {
					runBtn.disabled = false;
					runBtn.textContent = '重新测速';
					statusBox.textContent = '测速 RPC 失败：' + String(err);
				});
			}
		}, '开始 6 秒测速');

		ui.showModal('⚡ 一键测速校准 CampusQoS 整形带宽', [
			E('div', { 'style': 'display:grid;gap:10px;margin:8px 0 14px;' }, [
				E('label', {}, [E('div', { 'style': 'font-size:12px;margin-bottom:4px;font-weight:600;' }, '测速下载源（可选，支持校内高速镜像 URL）'), urlInp]),
				statusBox,
				mwanSyncWrap,
				E('div', { 'style': 'display:grid;grid-template-columns:1fr 1fr;gap:10px;' }, [
					E('label', {}, [dlLbl, dlInp]),
					E('label', {}, [ulLbl, ulInp])
				])
			]),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'cbi-button cbi-button-neutral', 'click': ui.hideModal }, '关闭'),
				' ',
				runBtn,
				' ',
				applyBtn
			])
		]);
	},

	_openCustomCapModal: function(c, onDone) {
		var dlCur = Math.round((Number(c.dl_cap_bps) || 0) / 1000);
		var ulCur = Math.round((Number(c.ul_cap_bps) || 0) / 1000);
		var dlInp = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': String(dlCur), 'min': '0', 'placeholder': 'KB/s (0=不限)' });
		var ulInp = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': String(ulCur), 'min': '0', 'placeholder': 'KB/s (0=不限)' });
		var prSel = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'normal', 'selected': c.prio === 'normal' ? 'selected' : null }, '标准优先级'),
			E('option', { 'value': 'gaming', 'selected': c.prio === 'gaming' ? 'selected' : null }, '电竞 VIP（P0 全流量免排队）'),
			E('option', { 'value': 'bulk',   'selected': c.prio === 'bulk'   ? 'selected' : null }, '下载限权（游戏活跃时额外压低）')
		]);
		ui.showModal('精确热控 · ' + (c.host ? (c.host + ' (' + c.ip + ')') : c.ip), [
			E('div', { 'style': 'display:grid;gap:10px;margin:8px 0 14px;' }, [
				E('label', {}, [E('div', { 'style': 'font-size:12px;margin-bottom:4px;font-weight:600;' }, '下行限速（KB/s，如 12500 = 100 Mbps，0 = 不限）'), dlInp]),
				E('label', {}, [E('div', { 'style': 'font-size:12px;margin-bottom:4px;font-weight:600;' }, '上行限速（KB/s，如 2500 = 20 Mbps，0 = 不限）'), ulInp]),
				E('label', {}, [E('div', { 'style': 'font-size:12px;margin-bottom:4px;font-weight:600;' }, '流控优先级'), prSel])
			]),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'cbi-button cbi-button-neutral', 'click': ui.hideModal }, '取消'),
				' ',
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': function() {
						var dVal = Math.max(0, parseInt(dlInp.value, 10) || 0);
						var uVal = Math.max(0, parseInt(ulInp.value, 10) || 0);
						ui.hideModal();
						callSetClient(c.ip, dVal, uVal, prSel.value).then(function(r) {
							ui.addNotification(null, E('p', r.ok ? ('已热生效 ' + c.ip + ' (下=' + dVal + ' KB/s, 上=' + uVal + ' KB/s, ' + prSel.value + ')') : '更新失败'), r.ok ? 'info' : 'error');
							if (onDone) onDone();
						});
					}
				}, '立即写入 BPF Map')
			])
		]);
	},

	_makeChart: function(title, leg1, col1, leg2, col2) {
		var svg = createSvg('svg', { 'class': 'cq-svg', 'viewBox': '0 0 400 112', 'preserveAspectRatio': 'none' });
		for (var g = 1; g <= 3; g++) {
			var y = (g * 28).toFixed(1);
			svg.appendChild(createSvg('line', { x1: '0', y1: y, x2: '400', y2: y, stroke: 'rgba(128,128,128,.16)', 'stroke-width': '1', 'stroke-dasharray': '3,3' }));
		}
		var a1 = createSvg('polygon', { fill: col1, 'fill-opacity': '0.15', points: '' });
		var a2 = createSvg('polygon', { fill: col2, 'fill-opacity': '0.12', points: '' });
		var l1 = createSvg('polyline', { fill: 'none', stroke: col1, 'stroke-width': '2', 'stroke-linejoin': 'round', points: '' });
		var l2 = createSvg('polyline', { fill: 'none', stroke: col2, 'stroke-width': '2', 'stroke-linejoin': 'round', points: '' });
		svg.appendChild(a1); svg.appendChild(a2); svg.appendChild(l1); svg.appendChild(l2);
		var peakEl = E('span', { 'style': 'font-size:11.5px;opacity:.72;' }, '峰值: -');
		return {
			node: E('div', { 'class': 'cq-card' }, [
				E('div', { 'style': 'display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;font-size:13px;font-weight:700;' }, [E('span', {}, title), peakEl]),
				svg,
				E('div', { 'class': 'cq-leg', 'style': 'margin-top:6px;' }, [
					E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:' + col1 }), leg1]),
					E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:' + col2 }), leg2])
				])
			]),
			a1: a1, a2: a2, l1: l1, l2: l2, peak: peakEl
		};
	},

	_schedulePoll: function(refreshFn) {
		if (this._pollFn) poll.remove(this._pollFn);
		var self = this;
		this._pollFn = function() {
			if (self._paused || document.hidden) return Promise.resolve();
			return refreshFn();
		};
		poll.add(this._pollFn, this._interval);
	},

	render: function(initial) {
		this._injectCss();
		var self = this;

		var statusPill = E('span', { 'class': 'cq-pill ok' }, [E('span', { 'class': 'cq-dot' }), E('span', {}, '加载中...')]);
		var gradePill = E('span', { 'class': 'cq-pill ok' }, '评级 -');
		var latPill = E('span', { 'class': 'cq-pill info' }, 'RTT - ms');
		var gamePill = E('span', { 'class': 'cq-pill info' }, '电竞通道就绪');
		var mwanPill = E('span', { 'class': 'cq-pill ok', 'style': 'display:none;' }, 'MWAN 联动');
		var capPill = E('span', { 'class': 'cq-pill' }, '全局上限: 不限速');
		var rttPill = E('span', { 'class': 'cq-pill info' }, 'RPC - ms');

		var pauseBtn = E('button', {
			'class': 'cbi-button cbi-button-neutral',
			'click': function() {
				self._paused = !self._paused;
				pauseBtn.textContent = self._paused ? '继续刷新' : '暂停';
			}
		}, '暂停');

		var intSel = E('select', {
			'change': function(ev) {
				self._interval = Math.max(1, parseInt(ev.target.value, 10) || 2);
				self._schedulePoll(doRefresh);
			}
		}, [
			E('option', { 'value': '1' }, '1s 刷新'),
			E('option', { 'value': '2', 'selected': 'selected' }, '2s 刷新'),
			E('option', { 'value': '5' }, '5s 刷新')
		]);

		var mkKpi = function(title, color) {
			var v = E('div', { 'class': 'cq-kpi-v', 'style': 'color:' + color }, '0');
			var r = E('span', { 'style': 'font-size:11px;font-weight:600;opacity:.85;' }, '-');
			var s = E('div', { 'class': 'cq-kpi-s' }, '-');
			return {
				node: E('div', { 'class': 'cq-card' }, [
					E('div', { 'class': 'cq-kpi-top' }, [E('span', {}, title), r]),
					v, s
				]),
				v: v, r: r, s: s
			};
		};

		var kDl = mkKpi('实时总下行速率', '#10b981');
		var kUl = mkKpi('实时总上行速率', '#3b82f6');
		var kGm = mkKpi('P0 电竞极速通道', '#8b5cf6');
		var kDr = mkKpi('EDT 整形丢包', '#f59e0b');
		var kPr = mkKpi('协议分布 (TCP / UDP)', '#06b6d4');
		var kCl = mkKpi('活跃局域网终端', '#ec4899');

		var chBw = this._makeChart('60 秒实时总带宽趋势 (下行 vs 上行)', '下行 ↓', '#10b981', '上行 ↑', '#3b82f6');
		var chLat = this._makeChart('60 秒链路排队延迟趋势 (+ΔRTT ms)', '排队膨胀 +ΔRTT (ms)', '#06b6d4', '拥塞阈值线 (ms)', '#f59e0b');
		var chGm = this._makeChart('60 秒电竞高优包 vs EDT 丢包趋势 (pps)', 'P0 游戏/语音 pps', '#8b5cf6', 'EDT 整形丢包 pps', '#ef4444');

		// Priority tier stacked bar (P0 gaming/ACK, P1-Media live stream, P1 normal, P2 bulk)
		var tSeg0 = E('div', { 'class': 'cq-seg', 'style': 'background:#8b5cf6;width:0%' });
		var tSegM = E('div', { 'class': 'cq-seg', 'style': 'background:#14b8a6;width:0%' });
		var tSeg1 = E('div', { 'class': 'cq-seg', 'style': 'background:#3b82f6;width:0%' });
		var tSeg2 = E('div', { 'class': 'cq-seg', 'style': 'background:#f59e0b;width:0%' });
		var tLeg0 = E('span', {}, 'P0 电竞/ACK 0%');
		var tLegM = E('span', {}, 'P1-Media 直播护航 0%');
		var tLeg1 = E('span', {}, 'P1 标准交互 0%');
		var tLeg2 = E('span', {}, 'P2 限权大象流 0%');

		// Packet size histogram bar
		var sSeg0 = E('div', { 'class': 'cq-seg', 'style': 'background:#10b981;width:0%' });
		var sSeg1 = E('div', { 'class': 'cq-seg', 'style': 'background:#8b5cf6;width:0%' });
		var sSeg2 = E('div', { 'class': 'cq-seg', 'style': 'background:#3b82f6;width:0%' });
		var sSeg3 = E('div', { 'class': 'cq-seg', 'style': 'background:#f59e0b;width:0%' });
		var sLeg0 = E('span', {}, '≤128B (ACK/Tick) 0%');
		var sLeg1 = E('span', {}, '129-512B (游戏/语音) 0%');
		var sLeg2 = E('span', {}, '513-1024B (交互) 0%');
		var sLeg3 = E('span', {}, '>1024B (大包下载) 0%');

		// Client table controls
		var searchInp = E('input', {
			'type': 'text',
			'placeholder': '搜索设备名 / IP...',
			'style': 'padding:0 10px;border:1px solid var(--cq-bd);min-width:170px;',
			'input': function(ev) {
				self._filter = (ev.target.value || '').toLowerCase();
				if (self._lastData) renderClients(self._lastData);
			}
		});
		var sortSel = E('select', {
			'change': function(ev) {
				self._sortBy = ev.target.value;
				if (self._lastData) renderClients(self._lastData);
			}
		}, [
			E('option', { 'value': 'rate' }, '按实时网速排序'),
			E('option', { 'value': 'bytes' }, '按累计流量排序'),
			E('option', { 'value': 'game' }, '按游戏高优包排序'),
			E('option', { 'value': 'drop' }, '按限速丢包排序')
		]);
		var tblBody = E('tbody', {});

		var applyQuick = function(ip, dlK, ulK, prio, label) {
			callSetClient(ip, dlK, ulK, prio).then(function(r) {
				ui.addNotification(null, E('p', r.ok ? ('已热更新 ' + ip + ' → ' + label + '（BPF Map 秒级生效）') : '更新失败'), r.ok ? 'info' : 'error');
				doRefresh();
			});
		};

		var renderClients = function(d) {
			var g = d.global || {};
			var totalLive = (Number(g.dl_bps) || 0) + (Number(g.ul_bps) || 0);
			var list = (d.clients || []).slice();
			if (self._filter) {
				list = list.filter(function(c) {
					return (((c.host || '') + ' ' + (c.ip || '')).toLowerCase().indexOf(self._filter) !== -1);
				});
			}
			list.sort(function(a, b) {
				if (self._sortBy === 'bytes') return ((b.rx_bytes + b.tx_bytes) - (a.rx_bytes + a.tx_bytes));
				if (self._sortBy === 'game') return ((b.game_pkts || 0) - (a.game_pkts || 0));
				if (self._sortBy === 'drop') return (((b.dl_dropped || 0) + (b.ul_dropped || 0)) - ((a.dl_dropped || 0) + (a.ul_dropped || 0)));
				return (((b.rx_bps || 0) + (b.tx_bps || 0)) - ((a.rx_bps || 0) + (a.tx_bps || 0)));
			});

			var frag = document.createDocumentFragment();
			if (!list.length) {
				frag.appendChild(E('tr', {}, [E('td', { 'colspan': '7', 'style': 'text-align:center;padding:18px;opacity:.65;' }, '暂无匹配终端流量记录')]));
			} else {
				list.forEach(function(c) {
					var cLive = (Number(c.rx_bps) || 0) + (Number(c.tx_bps) || 0);
					var share = totalLive > 0 ? Math.min(100, (cLive * 100) / totalLive) : 0;
					var cPkts = (Number(c.rx_pkts) || 0) + (Number(c.tx_pkts) || 0);
					var cDrop = (Number(c.dl_dropped) || 0) + (Number(c.ul_dropped) || 0);
					var dropPct = cPkts > 0 ? ((cDrop * 100) / cPkts) : 0;
					var tcpP = Number(c.tcp_pkts) || 0, udpP = Number(c.udp_pkts) || 0;
					var tuTot = tcpP + udpP;
					var udpPct = tuTot > 0 ? Math.round((udpP * 100) / tuTot) : 0;
					var activeTag = (c.ago_s || 0) <= 5
						? E('span', { 'style': 'color:#10b981;font-size:11px;margin-left:5px;' }, '● 活跃')
						: E('span', { 'style': 'opacity:.55;font-size:11px;margin-left:5px;' }, (c.ago_s || 0) + 's前');
					var pPill = c.prio === 'gaming'
						? E('span', { 'class': 'cq-pill game' }, '电竞 VIP')
						: (c.prio === 'bulk' ? E('span', { 'class': 'cq-pill bulk' }, '下载限权') : E('span', { 'class': 'cq-pill' }, '标准'));

					frag.appendChild(E('tr', {}, [
						E('td', {}, [
							E('div', { 'style': 'font-weight:600;' }, [c.host || '未命名终端', activeTag]),
							E('div', { 'class': 'cq-mono', 'style': 'opacity:.72;font-size:11.5px;' }, c.ip)
						]),
						E('td', {}, [
							E('div', { 'class': 'cq-mono', 'style': 'font-weight:600;color:#10b981;' }, '↓ ' + fmtRate(c.rx_bps)),
							E('div', { 'class': 'cq-mono', 'style': 'font-size:11.5px;color:#3b82f6;' }, '↑ ' + fmtRate(c.tx_bps) + ' · ' + share.toFixed(0) + '%'),
							E('div', { 'class': 'cq-share' }, E('div', { 'class': 'cq-share-f', 'style': 'width:' + share.toFixed(1) + '%' }))
						]),
						E('td', { 'class': 'cq-mono' }, [
							E('div', {}, '↓ ' + (c.rx_pps || 0) + ' / ↑ ' + (c.tx_pps || 0) + ' pps'),
							E('div', { 'style': 'font-size:11px;opacity:.72;' }, 'TCP ' + (100 - udpPct) + '% · UDP ' + udpPct + '%')
						]),
						E('td', { 'class': 'cq-mono' }, [
							E('div', {}, '↓ ' + fmtBytes(c.rx_bytes)),
							E('div', { 'style': 'font-size:11.5px;opacity:.76;' }, '↑ ' + fmtBytes(c.tx_bytes))
						]),
						E('td', { 'class': 'cq-mono' }, [
							E('div', { 'style': 'color:#8b5cf6;font-weight:600;' }, (c.game_pps || 0) + ' pps'),
							E('div', { 'style': 'font-size:11px;opacity:.72;' }, fmtNum(c.game_pkts) + ' 包 · ' + fmtBytes(c.game_bytes))
						]),
						E('td', {}, [
							pPill,
							E('div', { 'class': 'cq-mono', 'style': 'font-size:11px;opacity:.75;margin-top:3px;' },
								'限: ' + fmtCap(c.dl_cap_bps) + ' / ' + fmtCap(c.ul_cap_bps)),
							E('div', { 'class': 'cq-mono', 'style': 'font-size:11px;opacity:.72;' },
								'丢包: ' + fmtNum(cDrop) + ' (' + dropPct.toFixed(2) + '%)')
						]),
						E('td', { 'style': 'text-align:right;' }, E('div', { 'class': 'cq-btns', 'style': 'justify-content:flex-end;' }, [
							E('button', { 'class': 'cbi-button cbi-button-apply cq-bxs', 'click': function() { applyQuick(c.ip, 0, 0, 'gaming', '电竞 VIP 零延迟'); } }, '电竞VIP'),
							E('button', { 'class': 'cbi-button cbi-button-action cq-bxs', 'title': '限制为 20 Mbps (2500 KB/s) 下行 + 5 Mbps 上行', 'click': function() { applyQuick(c.ip, 2500, 625, 'bulk', '限速 20 Mbps'); } }, '限20M'),
							E('button', { 'class': 'cbi-button cbi-button-action cq-bxs', 'title': '限制为 50 Mbps (6250 KB/s) 下行 + 10 Mbps 上行', 'click': function() { applyQuick(c.ip, 6250, 1250, 'bulk', '限速 50 Mbps'); } }, '限50M'),
							E('button', { 'class': 'cbi-button cbi-button-neutral cq-bxs', 'click': function() { self._openCustomCapModal(c, doRefresh); } }, '自定义'),
							E('button', { 'class': 'cbi-button cbi-button-reset cq-bxs', 'click': function() { applyQuick(c.ip, 0, 0, 'normal', '恢复默认'); } }, '恢复')
						]))
					]));
				});
			}
			tblBody.innerHTML = '';
			tblBody.appendChild(frag);
		};

		var updateUI = function(d, rtt) {
			d = d || {};
			self._lastData = d;
			var cfg = d.config || {};
			var g = d.global || {};
			var pr = d.proto || {};
			var tr = d.tiers || {};
			var sz = d.pkt_sizes || {};
			var lat = d.latency || {};
			var ar = d.autorate || {};
			var mw = d.mwan || {};
			var cls = d.clients || [];

			// Top status strip
			statusPill.className = 'cq-pill ' + (d.running ? 'ok' : 'warn');
			statusPill.lastChild.textContent = d.running ? ('eBPF clsact/TCX 双向在线 · ' + (d.iface || 'br-lan')) : '引擎未运行';

			var gr = lat.grade || 'N/A';
			gradePill.className = 'cq-pill ' + (gr === 'A+' || gr === 'A' ? 'ok' : (gr === 'B' ? 'warn' : (gr === 'N/A' ? 'info' : 'bulk')));
			gradePill.textContent = gr === 'A+' ? 'A+ 电竞零抖动' : (gr === 'A' ? 'A 流畅' : (gr === 'B' ? 'B 轻度排队' : (gr === 'N/A' ? '延迟探测中' : (gr + ' 链路拥塞'))));
			latPill.textContent = (lat.samples > 0)
				? ('RTT ' + Number(lat.cur_ms || 0).toFixed(1) + 'ms (基线 ' + Number(lat.base_ms || 0).toFixed(1) + ' · +Δ' + Number(lat.delta_ms || 0).toFixed(1) + 'ms · 抖动 ' + Number(lat.jitter_ms || 0).toFixed(1) + 'ms)')
				: 'RTT 采样中...';

			if (cfg.game_active) {
				gamePill.className = 'cq-pill game';
				gamePill.textContent = '电竞护航已激活 · 动态预留 ' + (cfg.game_reserve_pct || 15) + '% 余量';
			} else {
				gamePill.className = 'cq-pill info';
				gamePill.textContent = cfg.game_prio ? '电竞 P0 通道待命中（常规满速）' : '电竞优先已关闭';
			}

			var arTag = ar.enabled
				? ('AutoRate(' + (ar.state === 'backing_off' ? '拥塞降速' : (ar.state === 'probing_up' ? '顺畅提速' : '稳态')) + ', 调速 ' + (ar.adjustments || 0) + '次) ')
				: '';
			var capTxt = (cfg.dl_rate_bps > 0 || cfg.ul_rate_bps > 0)
				? (arTag + '上限: ↓' + fmtRate(cfg.eff_dl_bps || cfg.dl_rate_bps) + ' / ↑' + fmtRate(cfg.eff_ul_bps || cfg.ul_rate_bps))
				: '全局上限: 监控模式（不限速）';
			capPill.textContent = capTxt;

			if (mw.detected) {
				mwanPill.style.display = '';
				if (mw.sync_enabled && mw.scale_factor >= 2) {
					mwanPill.className = 'cq-pill ok';
					var fStr = (mw.flow_dl_bps > 0) ? (' · 单流≤' + fmtRate(mw.flow_dl_bps)) : '';
					mwanPill.textContent = 'MWAN 联动 · ' + mw.healthy_wans + '/' + mw.configured_wans + ' 线聚合 (×' + mw.scale_factor + fStr + ')';
				} else if (mw.sync_enabled) {
					mwanPill.className = 'cq-pill info';
					mwanPill.textContent = 'MWAN 联动待命 (' + mw.healthy_wans + '/' + mw.configured_wans + ' 线 · ' + (mw.mode || '-') + ')';
				} else if (mw.healthy_wans >= 2 && mw.mode === 'weighted') {
					mwanPill.className = 'cq-pill warn';
					mwanPill.textContent = '检测到 MWAN ' + mw.healthy_wans + ' 线均衡 · 可开启下方联动';
				} else {
					mwanPill.style.display = 'none';
				}
			} else {
				mwanPill.style.display = 'none';
			}

			rttPill.textContent = 'RPC ' + (rtt > 0 ? rtt.toFixed(1) : '<1') + ' ms · 运行 ' + fmtDuration(d.uptime_s || 0);

			// 6 KPI Cards
			kDl.v.textContent = fmtRate(g.dl_bps);
			kDl.r.textContent = '峰值 ' + fmtRate(g.peak_dl_bps);
			kDl.s.textContent = '累计 ' + fmtBytes(g.rx_bytes) + ' · ' + (g.rx_pps || 0) + ' pps';

			kUl.v.textContent = fmtRate(g.ul_bps);
			kUl.r.textContent = '峰值 ' + fmtRate(g.peak_ul_bps);
			kUl.s.textContent = '累计 ' + fmtBytes(g.tx_bytes) + ' · ' + (g.tx_pps || 0) + ' pps';

			kGm.v.textContent = (g.game_pps || 0) + ' pps';
			kGm.r.textContent = '峰值 ' + (g.peak_game_pps || 0) + ' pps';
			kGm.s.textContent = '游戏 ' + fmtBytes(g.game_bytes) + ' (' + fmtNum(g.game_pkts) + '包) · ACK加速 ' + fmtNum(g.ack_pkts);

			var totDrop = (Number(g.dl_dropped) || 0) + (Number(g.ul_dropped) || 0);
			var totPkts = (Number(g.rx_pkts) || 0) + (Number(g.tx_pkts) || 0);
			var dropPct = totPkts > 0 ? (totDrop * 100 / totPkts) : 0;
			var ecnCnt = Number(g.ecn_marked) || 0;
			kDr.v.textContent = fmtNum(totDrop);
			kDr.r.textContent = dropPct.toFixed(2) + '% 丢包 · ECN ' + fmtNum(ecnCnt);
			kDr.s.textContent = '单设备 ' + fmtNum((g.per_ip_dl_dropped || 0) + (g.per_ip_ul_dropped || 0)) +
				' · 全局防抖 ' + fmtNum((g.global_dl_dropped || 0) + (g.global_ul_dropped || 0));

			var tcpB = Number(pr.tcp_bytes) || 0, udpB = Number(pr.udp_bytes) || 0, v6B = Number(pr.ipv6_bytes) || 0;
			var protoB = tcpB + udpB;
			var tcpPct = protoB > 0 ? (tcpB * 100 / protoB) : 0;
			var udpPct = protoB > 0 ? (udpB * 100 / protoB) : 0;
			kPr.v.textContent = tcpPct.toFixed(0) + '% / ' + udpPct.toFixed(0) + '%';
			kPr.r.textContent = 'IPv6 ' + fmtBytes(v6B) + ' · ICMP ' + fmtNum(pr.icmp_pkts);
			kPr.s.textContent = 'TCP ' + fmtBytes(tcpB) + ' · UDP ' + fmtBytes(udpB);

			var vipCnt = 0, capCnt = 0;
			for (var i = 0; i < cls.length; i++) {
				if (cls[i].prio === 'gaming') vipCnt++;
				if ((cls[i].dl_cap_bps || 0) > 0 || (cls[i].ul_cap_bps || 0) > 0) capCnt++;
			}
			kCl.v.textContent = String(cls.length);
			kCl.r.textContent = 'VIP ' + vipCnt + ' · 限速 ' + capCnt;
			kCl.s.textContent = '内网/本地管理直通绕过 ' + fmtNum(g.bypassed_local) + ' 包';

			// 60s SVG Charts directly from qos-core backend ring buffer
			var hist = d.history || [];
			var dlArr = [], ulArr = [], gmArr = [], drArr = [], latArr = [], thrArr = [];
			var thrMs = Number(ar.rtt_thresh_ms || 15);
			var maxBw = 1000, maxGm = 10, maxLat = Math.max(20, thrMs * 1.4);
			for (var h = 0; h < hist.length; h++) {
				var pt = hist[h];
				var dv = pt[0] || 0, uv = pt[1] || 0, gv = pt[2] || 0, rv = pt[3] || 0, lv = (pt[4] || 0) / 10.0;
				dlArr.push(dv); ulArr.push(uv); gmArr.push(gv); drArr.push(rv); latArr.push(lv); thrArr.push(thrMs);
				if (dv > maxBw) maxBw = dv;
				if (uv > maxBw) maxBw = uv;
				if (gv > maxGm) maxGm = gv;
				if (rv > maxGm) maxGm = rv;
				if (lv > maxLat) maxLat = lv;
			}
			var pDl = svgLinePts(dlArr, maxBw, 400, 112, 4);
			var pUl = svgLinePts(ulArr, maxBw, 400, 112, 4);
			chBw.l1.setAttribute('points', pDl); chBw.a1.setAttribute('points', svgAreaPts(pDl, 112, 4));
			chBw.l2.setAttribute('points', pUl); chBw.a2.setAttribute('points', svgAreaPts(pUl, 112, 4));
			chBw.peak.textContent = '窗口峰值: ' + fmtKbps(maxBw);

			var pLat = svgLinePts(latArr, maxLat, 400, 112, 4);
			var pThr = svgLinePts(thrArr, maxLat, 400, 112, 4);
			chLat.l1.setAttribute('points', pLat); chLat.a1.setAttribute('points', svgAreaPts(pLat, 112, 4));
			chLat.l2.setAttribute('points', pThr); chLat.a2.setAttribute('points', '');
			chLat.peak.textContent = '当前 +Δ' + Number(lat.delta_ms || 0).toFixed(1) + 'ms · 阈值 ' + thrMs.toFixed(0) + 'ms';

			var pGm = svgLinePts(gmArr, maxGm, 400, 112, 4);
			var pDr = svgLinePts(drArr, maxGm, 400, 112, 4);
			chGm.l1.setAttribute('points', pGm); chGm.a1.setAttribute('points', svgAreaPts(pGm, 112, 4));
			chGm.l2.setAttribute('points', pDr); chGm.a2.setAttribute('points', svgAreaPts(pDr, 112, 4));
			chGm.peak.textContent = '窗口峰值: ' + fmtNum(maxGm) + ' pps';

			// Priority tier distribution bar (by packets; media_pkts is a protected subset of p1_pkts)
			var p0p = Number(tr.p0_pkts) || 0, mp = Number(tr.media_pkts) || 0;
			var p1Raw = Number(tr.p1_pkts) || 0, p1p = Math.max(0, p1Raw - mp), p2p = Number(tr.p2_pkts) || 0;
			var p1BytesRaw = Number(tr.p1_bytes) || 0, mBytes = Number(tr.media_bytes) || 0;
			var p1Bytes = Math.max(0, p1BytesRaw - mBytes);
			var tDen = (p0p + mp + p1p + p2p) || 1;
			var r0 = p0p * 100 / tDen, rm = mp * 100 / tDen, r1 = p1p * 100 / tDen, r2 = p2p * 100 / tDen;
			tSeg0.style.width = r0.toFixed(1) + '%';
			tSegM.style.width = rm.toFixed(1) + '%';
			tSeg1.style.width = r1.toFixed(1) + '%';
			tSeg2.style.width = r2.toFixed(1) + '%';
			tLeg0.textContent = 'P0 电竞/ACK ' + r0.toFixed(1) + '% (' + fmtBytes(tr.p0_bytes) + ')';
			tLegM.textContent = 'P1-Media 直播护航 ' + rm.toFixed(1) + '% (' + fmtBytes(mBytes) + ')';
			tLeg1.textContent = 'P1 标准交互 ' + r1.toFixed(1) + '% (' + fmtBytes(p1Bytes) + ')';
			tLeg2.textContent = 'P2 限权大象流 ' + r2.toFixed(1) + '% (' + fmtBytes(tr.p2_bytes) + ')';

			// Packet size histogram bar
			var z0 = Number(sz.tiny) || 0, z1 = Number(sz.small) || 0, z2 = Number(sz.med) || 0, z3 = Number(sz.large) || 0;
			var zDen = (z0 + z1 + z2 + z3) || 1;
			var zr0 = z0 * 100 / zDen, zr1 = z1 * 100 / zDen, zr2 = z2 * 100 / zDen, zr3 = z3 * 100 / zDen;
			sSeg0.style.width = zr0.toFixed(1) + '%';
			sSeg1.style.width = zr1.toFixed(1) + '%';
			sSeg2.style.width = zr2.toFixed(1) + '%';
			sSeg3.style.width = zr3.toFixed(1) + '%';
			sLeg0.textContent = '≤128B (ACK/Tick) ' + zr0.toFixed(1) + '%';
			sLeg1.textContent = '129-512B (游戏/语音) ' + zr1.toFixed(1) + '%';
			sLeg2.textContent = '513-1024B (交互) ' + zr2.toFixed(1) + '%';
			sLeg3.textContent = '>1024B (大包下载) ' + zr3.toFixed(1) + '%';

			renderClients(d);
		};

		var doRefresh = function() {
			var t0 = performance.now();
			return callStats().then(function(data) {
				updateUI(data || {}, performance.now() - t0);
			}).catch(function() {});
		};

		var dashboardNode = E('div', { 'class': 'cq-wrap' }, [
			E('div', { 'class': 'cq-hero' }, [
				E('div', {}, [
					E('div', { 'style': 'font-size:18px;font-weight:700;margin-bottom:4px;' }, 'CampusQoS · Rust + Aya eBPF 电竞智能流控中心'),
					E('div', { 'style': 'font-size:12.5px;opacity:.75;' }, '双向 br-lan 原生 clsact/TCX 引擎 · 零 IFB 折返 · P0 游戏/语音自动识别与动态余量预留 · 5ms BPF Map 热生效 · 与 CampusGuard 防检测零冲突。')
				]),
				E('div', { 'class': 'cq-ctrls' }, [
					E('button', {
						'type': 'button',
						'class': 'cbi-button cbi-button-apply',
						'click': function() { self._openSpeedtestModal(doRefresh); }
					}, '⚡ 一键测速校准带宽'),
					intSel,
					pauseBtn
				])
			]),
			E('div', { 'class': 'cq-bar' }, [
				E('div', { 'class': 'cq-btns' }, [statusPill, gradePill, latPill, gamePill, mwanPill, capPill]),
				rttPill
			]),
			E('div', { 'class': 'cq-grid' }, [kDl.node, kUl.node, kGm.node, kDr.node, kPr.node, kCl.node]),
			E('div', { 'class': 'cq-grid-2', 'style': 'grid-template-columns:repeat(auto-fit,minmax(280px,1fr));' }, [chBw.node, chLat.node, chGm.node]),
			E('div', { 'class': 'cq-grid-2' }, [
				E('div', { 'class': 'cq-card' }, [
					E('div', { 'style': 'font-size:13px;font-weight:700;' }, '流量优先级分层占比（实时 eBPF 调度）'),
					E('div', { 'class': 'cq-stack' }, [tSeg0, tSegM, tSeg1, tSeg2]),
					E('div', { 'class': 'cq-leg' }, [
						E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:#8b5cf6' }), tLeg0]),
						E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:#14b8a6' }), tLegM]),
						E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:#3b82f6' }), tLeg1]),
						E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:#f59e0b' }), tLeg2])
					])
				]),
				E('div', { 'class': 'cq-card' }, [
					E('div', { 'style': 'font-size:13px;font-weight:700;' }, '报文大小分布直方图（游戏小包 vs 大包下载）'),
					E('div', { 'class': 'cq-stack' }, [sSeg0, sSeg1, sSeg2, sSeg3]),
					E('div', { 'class': 'cq-leg' }, [
						E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:#10b981' }), sLeg0]),
						E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:#8b5cf6' }), sLeg1]),
						E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:#3b82f6' }), sLeg2]),
						E('span', { 'class': 'cq-leg-i' }, [E('span', { 'class': 'cq-sw', 'style': 'background:#f59e0b' }), sLeg3])
					])
				])
			]),
			E('div', { 'class': 'cq-card', 'style': 'margin-bottom:14px;' }, [
				E('div', { 'style': 'display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px;' }, [
					E('span', { 'style': 'font-size:14px;font-weight:700;' }, '局域网终端全维度实时流量与毫秒级热控'),
					E('div', { 'class': 'cq-ctrls' }, [searchInp, sortSel])
				]),
				E('div', { 'style': 'overflow-x:auto;' }, [
					E('table', { 'class': 'cq-tbl' }, [
						E('thead', {}, E('tr', {}, [
							E('th', {}, '终端 / IP / 状态'),
							E('th', {}, '实时速率与占比'),
							E('th', {}, 'PPS / 协议比'),
							E('th', {}, '累计流量'),
							E('th', {}, '游戏高优通道'),
							E('th', {}, '策略 / 限速 / 丢包'),
							E('th', { 'style': 'text-align:right;' }, '5ms 热控')
						])),
						tblBody
					])
				])
			])
		]);

		if (initial && initial.data)
			updateUI(initial.data, initial.rtt || 0);
		this._schedulePoll(doRefresh);

		var m = new form.Map('campusqos');
		var s = m.section(form.NamedSection, 'main', '_dash');
		s.anonymous = true;
		s.render = function() { return dashboardNode; };

		s = m.section(form.NamedSection, 'main', 'main', _('全局带宽上限与电竞护航参数'));
		var o = s.option(form.Flag, 'enabled', _('启用 CampusQoS eBPF 引擎')); o.rmempty = false;
		o = s.option(form.Value, 'iface', _('挂载网桥接口')); o.default = 'br-lan';
		o = s.option(form.Value, 'dl_mbps', _('下行带宽上限 (Mbps，0=仅监控不限速)'),
			_('单线模式填总下行 × 92%；开启下方「CampusMWAN 多线动态联动」后填单条线路下行 × 92%（自动按在线健康线路数动态 × N）。'));
		o.datatype = 'ufloat'; o.default = '0';
		o = s.option(form.Value, 'ul_mbps', _('上行带宽上限 (Mbps，0=不限速)'),
			_('单线模式填总上行 × 92%；开启「CampusMWAN 多线动态联动」后填单条线路上行 × 92%。'));
		o.datatype = 'ufloat'; o.default = '0';
		o = s.option(form.Flag, 'mwan_sync', _('启用 CampusMWAN 多线动态联动（自动按在线线路数伸缩带宽）'),
			_('开启后每秒同步 CampusMWAN 在线健康出口数：加权多线自动将上方单线带宽 × N（例如 3 线 × 46M = 138M），掉线 1 条秒级缩容，恢复秒级回弹。'));
		o.rmempty = false; o.default = '1';
		o = s.option(form.Flag, 'mwan_flow_cap', _('多线单流防爆保护（单条大象流封顶单线带宽）'),
			_('2 线及以上叠加时，通过 eBPF FLOW_CAP 将单条 TCP/UDP 下载流限制在单线带宽内，防止单连接把某一条校园网线路塞满拖慢游戏，同时多线程仍可跑满 N 线总速。'));
		o.rmempty = false; o.default = '1'; o.depends('mwan_sync', '1');
		o = s.option(form.Flag, 'game_prio', _('启用 P0 电竞极速通道（无畏契约 / Deadlock / Steam / Vivox / ACK）')); o.rmempty = false;
		o = s.option(form.Value, 'game_reserve_pct', _('检测到游戏活跃时动态预留带宽余量 (%)'),
			_('游戏活跃期间自动压低大象流上限，游戏结束后 3 秒恢复 100% 满速。'));
		o.datatype = 'range(0,50)'; o.default = '15';
		o = s.option(form.Value, 'burst_ms', _('EDT 最大突发窗口 (毫秒)'));
		o.datatype = 'range(5,200)'; o.default = '30';
		o = s.option(form.Flag, 'ecn', _('启用 ECN 温和拥塞标记（75% 突发水位提前通知降窗）'),
			_('对支持 ECN 的 IPv4/IPv6 大象流在硬丢包前自动写入 CE 标志，让发送端平滑降速、减少 TCP 重传抖动。'));
		o.rmempty = false; o.default = '1';
		o = s.option(form.Value, 'game_ports', _('自定义 P0 游戏加速端口（可选，逗号分隔）'),
			_('已内置无畏契约 / Deadlock / Steam / 王者荣耀常用端口；如需追加可填如 udp:22000,tcp:14000,27015（支持 5ms 热更新 BPF Map）。'));
		o.placeholder = 'udp:22000,tcp:14000';

		o = s.option(form.Flag, 'autorate', _('启用 AutoRate 校园网波动自适应限速（延迟闭环 AIMD）'),
			_('开启后自动根据多节点 RTT 排队膨胀 (+ΔRTT) 动态调整全局上下行上限：高峰拥塞立即退避压平游戏 Ping，空闲时平滑恢复满速。'));
		o.rmempty = false;
		o = s.option(form.Value, 'dl_min_mbps', _('AutoRate 保底最低下行 (Mbps)'));
		o.datatype = 'ufloat'; o.default = '20'; o.depends('autorate', '1');
		o = s.option(form.Value, 'dl_max_mbps', _('AutoRate 最高上限下行 (Mbps)'));
		o.datatype = 'ufloat'; o.default = '500'; o.depends('autorate', '1');
		o = s.option(form.Value, 'ul_min_mbps', _('AutoRate 保底最低上行 (Mbps)'));
		o.datatype = 'ufloat'; o.default = '10'; o.depends('autorate', '1');
		o = s.option(form.Value, 'ul_max_mbps', _('AutoRate 最高上限上行 (Mbps)'));
		o.datatype = 'ufloat'; o.default = '100'; o.depends('autorate', '1');
		o = s.option(form.Value, 'rtt_thresh_ms', _('拥塞判定延迟抬升阈值 (+ΔRTT ms，默认 15)'));
		o.datatype = 'range(5,200)'; o.default = '15'; o.depends('autorate', '1');
		o = s.option(form.Value, 'reflectors', _('延迟探测反射节点 IP（逗号分隔）'));
		o.default = '223.5.5.5,119.29.29.29,114.114.114.114';

		s = m.section(form.GridSection, 'client', _('持久化单设备流控规则（保存即热更新 BPF Map）'));
		s.addremove = true;
		s.anonymous = true;
		o = s.option(form.Flag, 'enabled', _('启用')); o.default = '1'; o.rmempty = false;
		o = s.option(form.Value, 'ip', _('内网 IP 地址')); o.datatype = 'ip4addr';
		o = s.option(form.ListValue, 'priority', _('优先级'));
		o.value('normal', _('标准'));
		o.value('gaming', _('电竞 VIP（全流量 P0 免排队）'));
		o.value('bulk', _('下载限权（游戏活跃时额外压低）'));
		o.default = 'normal';
		o = s.option(form.Value, 'dl_kbps', _('下行限速 (KB/s，0=不限)')); o.datatype = 'uinteger'; o.default = '0';
		o = s.option(form.Value, 'ul_kbps', _('上行限速 (KB/s，0=不限)')); o.datatype = 'uinteger'; o.default = '0';

		return m.render();
	}
});
