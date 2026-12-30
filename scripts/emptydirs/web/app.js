/*
 * 根目录空目录清理 — 本地 Web 界面脚本（纯原生 JS，无外部依赖）。
 *
 * 安全约定：
 * - 所有动态文本都通过 textContent / DOM 节点写入，不拼接 HTML 字符串，不执行 eval。
 * - 所有 POST 都是 JSON，并携带 X-CSRF-Token。
 * - 扫描只读；删除必须逐项确认，前端还会在服务端规则之外再做一层保守校验：
 *   来源置信度不是 high/medium、含 ADS、或存在任何 delete_block_reasons 时，删除按钮保持禁用。
 */
(() => {
  'use strict';

  /* ============================================================
   * 常量
   * ============================================================ */

  const TABS = ['scan', 'history', 'whitelist', 'help'];

  const SCOPE_FIELDS = [
    ['include_hidden', 'opt-hidden'],
    ['include_system', 'opt-system'],
    ['include_removable', 'opt-removable'],
    ['include_network', 'opt-network'],
    ['reconsider', 'opt-reconsider'],
  ];

  const CONFIDENCE = {
    high: { label: '高' },
    medium: { label: '中' },
    low: { label: '低' },
    unknown: { label: '未知' },
  };

  const STATE_LABELS = {
    empty: '空',
    nonempty: '非空',
    missing: '缺失',
    inaccessible: '不可访问',
    reparse: '重解析点',
    not_directory: '非目录',
  };

  const DECISION_LABELS = {
    kept: '保留',
    whitelisted: '白名单',
    deleted: '已删除',
  };

  const STATE_TONES = {
    empty: 'blue',
    nonempty: 'danger',
    missing: 'slate',
    inaccessible: 'amber',
    reparse: 'violet',
    not_directory: 'slate',
  };

  const DECISION_TONES = {
    kept: 'slate',
    whitelisted: 'teal',
    deleted: 'green',
  };

  const SEVERITY = {
    info: { label: '提示', tone: 'info', icon: 'info' },
    notice: { label: '告知', tone: 'info', icon: 'info' },
    warning: { label: '警告', tone: 'warn', icon: 'alert' },
    alert: { label: '严重提醒', tone: 'danger', icon: 'alert' },
  };

  const HISTORY_FILTERS = {
    all: () => true,
    empty: (record) => record.last_state === 'empty',
    deleted: (record) => countOf(record.deletion_count) > 0,
    recreated: (record) => countOf(record.recreation_count) > 0,
    whitelisted: (record) => record.last_decision === 'whitelisted',
    kept: (record) => record.last_decision === 'kept',
  };

  const MODAL_LAYERS = {
    annotation: 'modal-annotation',
    delete: 'modal-delete',
    exit: 'modal-exit',
  };

  const TOAST_ICONS = {
    success: 'checkCircle',
    error: 'xCircle',
    warning: 'alert',
    info: 'info',
  };

  const SVG_NS = 'http://www.w3.org/2000/svg';

  const ICONS = {
    folder: [['path', { d: 'M3 7.5A2 2 0 0 1 5 5.5h4.2l2 2H19a2 2 0 0 1 2 2v7.5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7.5Z' }]],
    scan: [
      ['path', { d: 'M21 12a9 9 0 0 1-15.5 6.2L3 16' }],
      ['path', { d: 'M3 21v-5h5' }],
      ['path', { d: 'M3 12a9 9 0 0 1 15.5-6.2L21 8' }],
      ['path', { d: 'M21 3v5h-5' }],
    ],
    clock: [
      ['circle', { cx: '12', cy: '12', r: '9' }],
      ['path', { d: 'M12 7v5l3 2' }],
    ],
    shield: [
      ['path', { d: 'M12 3 4.5 6v6.1c0 4.4 3.1 7.8 7.5 9.1 4.4-1.3 7.5-4.7 7.5-9.1V6L12 3Z' }],
      ['path', { d: 'm8.8 12.1 2.2 2.2 4.3-4.4' }],
    ],
    help: [
      ['circle', { cx: '12', cy: '12', r: '9' }],
      ['path', { d: 'M9.6 9.2a2.5 2.5 0 1 1 4.3 1.7c-.8.7-1.9 1.2-1.9 2.4' }],
      ['circle', { cx: '12', cy: '17', r: '1', fill: 'currentColor', stroke: 'none' }],
    ],
    power: [
      ['path', { d: 'M12 3v9' }],
      ['path', { d: 'M6.3 6.8a8 8 0 1 0 11.4 0' }],
    ],
    lock: [
      ['rect', { x: '4.5', y: '10.5', width: '15', height: '10', rx: '2' }],
      ['path', { d: 'M8 10.5V8a4 4 0 0 1 8 0v2.5' }],
    ],
    search: [
      ['circle', { cx: '11', cy: '11', r: '7' }],
      ['path', { d: 'm20 20-3.6-3.6' }],
    ],
    x: [['path', { d: 'M6 6l12 12M18 6 6 18' }]],
    plus: [['path', { d: 'M12 5v14M5 12h14' }]],
    trash: [
      ['path', { d: 'M4 7h16' }],
      ['path', { d: 'M9 7V4.5h6V7' }],
      ['path', { d: 'm6.5 7 .9 12.5h9.2L17.5 7' }],
      ['path', { d: 'M10 11v5.5M14 11v5.5' }],
    ],
    pencil: [
      ['path', { d: 'M12 20h9' }],
      ['path', { d: 'M16.6 3.4a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4L16.6 3.4Z' }],
    ],
    copy: [
      ['rect', { x: '9', y: '9', width: '11', height: '11', rx: '2' }],
      ['path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' }],
    ],
    alert: [
      ['path', { d: 'M10.3 4.2 2.9 17a2 2 0 0 0 1.7 3h14.8a2 2 0 0 0 1.7-3L13.7 4.2a2 2 0 0 0-3.4 0Z' }],
      ['path', { d: 'M12 9v4' }],
      ['circle', { cx: '12', cy: '17', r: '1', fill: 'currentColor', stroke: 'none' }],
    ],
    info: [
      ['circle', { cx: '12', cy: '12', r: '9' }],
      ['path', { d: 'M12 11v5' }],
      ['circle', { cx: '12', cy: '8', r: '1', fill: 'currentColor', stroke: 'none' }],
    ],
    check: [['path', { d: 'm5 12.5 4.5 4.5L19 7.5' }]],
    checkCircle: [
      ['circle', { cx: '12', cy: '12', r: '9' }],
      ['path', { d: 'm8.5 12.3 2.3 2.3 4.7-4.8' }],
    ],
    xCircle: [
      ['circle', { cx: '12', cy: '12', r: '9' }],
      ['path', { d: 'm9 9 6 6M15 9l-6 6' }],
    ],
    ban: [
      ['circle', { cx: '12', cy: '12', r: '9' }],
      ['path', { d: 'm5.7 5.7 12.6 12.6' }],
    ],
    list: [
      ['path', { d: 'M8 6h13M8 12h13M8 18h13' }],
      ['circle', { cx: '3.5', cy: '6', r: '1', fill: 'currentColor', stroke: 'none' }],
      ['circle', { cx: '3.5', cy: '12', r: '1', fill: 'currentColor', stroke: 'none' }],
      ['circle', { cx: '3.5', cy: '18', r: '1', fill: 'currentColor', stroke: 'none' }],
    ],
    database: [
      ['ellipse', { cx: '12', cy: '5', rx: '8', ry: '3' }],
      ['path', { d: 'M4 5v6c0 1.7 3.6 3 8 3s8-1.3 8-3V5' }],
      ['path', { d: 'M4 11v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6' }],
    ],
    hash: [
      ['path', { d: 'M9 3 7 21M17 3l-2 18M4 8h17M3 16h17' }],
    ],
  };
  ICONS.refresh = ICONS.scan;

  /* ============================================================
   * 状态
   * ============================================================ */

  const state = {
    info: null,
    csrf: '',
    options: null,
    optionsReady: false,
    history: [],
    historyLoading: true,
    whitelist: [],
    whitelistPath: '',
    whitelistLoading: true,
    scan: null,
    activeTab: 'scan',
    booting: false,
    scanning: false,
    acting: null, // { type: 'keep' | 'whitelist', id }
    deleteBusy: false,
    deleteTarget: null,
    exitBusy: false,
    annotating: false,
    annotationTarget: null,
    whitelistBusy: null, // { type: 'add' | 'remove', value }
    exited: false,
    errors: { init: '', scan: '', history: '', whitelist: '' },
    historySearch: '',
    historyFilter: 'all',
    modal: null,
    lastFocus: null,
    reqCount: 0,
  };

  let uidSeq = 0;

  /* ============================================================
   * 通用小工具
   * ============================================================ */

  function $(id) {
    return document.getElementById(id);
  }

  function str(value) {
    return value === null || value === undefined ? '' : String(value);
  }

  function countOf(value) {
    const n = Number(value);
    return Number.isFinite(n) && n > 0 ? n : 0;
  }

  function sameId(a, b) {
    return str(a) !== '' && str(a) === str(b);
  }

  function hasText(value) {
    return typeof value === 'string' && value.trim() !== '';
  }

  function isObj(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
  }

  function uid(prefix) {
    uidSeq += 1;
    return `${prefix}-${uidSeq}`;
  }

  function clear(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function append(parent, children) {
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) {
        append(parent, child);
      } else if (child instanceof Node) {
        parent.appendChild(child);
      } else {
        parent.appendChild(document.createTextNode(String(child)));
      }
    }
  }

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [key, value] of Object.entries(attrs)) {
        if (value === null || value === undefined || value === false) continue;
        if (key === 'class') node.className = value;
        else if (key === 'text') node.textContent = String(value);
        else if (key === 'dataset') {
          for (const [dk, dv] of Object.entries(value)) {
            if (dv === null || dv === undefined) continue;
            node.dataset[dk] = String(dv);
          }
        } else if (value === true) {
          node.setAttribute(key, '');
        } else {
          node.setAttribute(key, String(value));
        }
      }
    }
    append(node, children);
    return node;
  }

  function icon(name, cls = 'ico') {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    svg.setAttribute('class', cls);
    for (const shape of ICONS[name] || []) {
      const node = document.createElementNS(SVG_NS, shape[0]);
      for (const [key, value] of Object.entries(shape[1])) {
        node.setAttribute(key, value);
      }
      svg.appendChild(node);
    }
    return svg;
  }

  function pad2(n) {
    return String(n).padStart(2, '0');
  }

  function formatEpoch(value) {
    const n = Number(value);
    if (!Number.isFinite(n)) return '—';
    const ms = n > 1e12 ? n : n * 1000;
    const date = new Date(ms);
    if (Number.isNaN(date.getTime())) return '—';
    return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
  }

  function formatWhen(value) {
    if (value === null || value === undefined || value === '') return '—';
    if (typeof value === 'number') return formatEpoch(value);
    const s = String(value).trim();
    const match = s.match(/^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2})(?::(\d{2}))?/);
    if (match) return `${match[1]} ${match[2]}:${match[3] || '00'}`;
    return s;
  }

  function displayTime(localValue, rawValue) {
    return hasText(localValue) ? String(localValue) : formatWhen(rawValue);
  }

  function formatBytes(value) {
    const n = Number(value);
    if (!Number.isFinite(n) || n < 0) return '大小未知';
    if (n < 1024) return `${n} 字节`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
    return `${(n / (1024 * 1024 * 1024)).toFixed(1)} GB`;
  }

  function normalizeConfidence(value) {
    const key = str(value).toLowerCase();
    return Object.prototype.hasOwnProperty.call(CONFIDENCE, key) ? key : 'unknown';
  }

  function confidenceInfo(source) {
    const src = isObj(source) ? source : {};
    const key = normalizeConfidence(src.confidence);
    return {
      key,
      label: hasText(src.confidence_label) ? String(src.confidence_label) : CONFIDENCE[key].label,
      cls: `conf-${key}`,
    };
  }

  function confidenceBadge(source) {
    const info = confidenceInfo(source);
    return el(
      'span',
      { class: `badge confidence ${info.cls}`, title: `来源置信度：${info.label}` },
      el('span', { class: 'badge-dot', 'aria-hidden': 'true' }),
      info.label
    );
  }

  function severityInfo(value) {
    const key = Object.prototype.hasOwnProperty.call(SEVERITY, value) ? value : 'info';
    return { key, ...SEVERITY[key] };
  }

  function alertItem(alert) {
    const data = isObj(alert) ? alert : { message: str(alert) };
    const sev = severityInfo(data.severity);
    const label = hasText(data.severity_label) ? String(data.severity_label) : sev.label;
    return el(
      'div',
      { class: `alert-row tone-${sev.tone}` },
      el('span', { class: 'severity-chip' }, icon(sev.icon, 'ico ico-sm'), label),
      el(
        'div',
        { class: 'alert-row-body' },
        el('p', { class: 'alert-message', text: hasText(data.message) ? String(data.message) : '（无说明）' }),
        hasText(data.path) ? el('p', { class: 'alert-path mono', text: String(data.path) }) : null
      )
    );
  }

  function normalizeScopeOptions(source) {
    const src = isObj(source) ? source : {};
    return {
      include_hidden: src.include_hidden === true,
      include_system: src.include_system === true,
      include_removable: src.include_removable === true,
      include_network: src.include_network === true,
      reconsider: src.reconsider === true,
    };
  }

  function syncScopeInputs() {
    const opts = state.options || {};
    for (const [key, id] of SCOPE_FIELDS) {
      const input = $(id);
      if (input) input.checked = opts[key] === true;
    }
  }

  function readScopeInputs() {
    const opts = {};
    for (const [key, id] of SCOPE_FIELDS) {
      const input = $(id);
      opts[key] = !!(input && input.checked);
    }
    state.options = opts;
    return { ...opts };
  }

  function activeScopeOptions() {
    if (state.scan && isObj(state.scan.options)) return normalizeScopeOptions(state.scan.options);
    if (state.options) return { ...state.options };
    return normalizeScopeOptions(state.info && state.info.defaults);
  }

  function hasScanPermission() {
    return !!(state.info && (state.info.is_admin === true || state.info.demo === true));
  }

  function findCandidate(id) {
    if (!state.scan || !Array.isArray(state.scan.candidates)) return null;
    return state.scan.candidates.find((candidate) => isObj(candidate) && sameId(candidate.directory_id, id)) || null;
  }

  function findHistoryRecord(id) {
    return state.history.find((record) => isObj(record) && sameId(record.id, id)) || null;
  }

  function upsertHistory(record) {
    if (!isObj(record) || record.id === undefined || record.id === null || record.id === '') return false;
    const index = state.history.findIndex((item) => isObj(item) && sameId(item.id, record.id));
    if (index >= 0) state.history[index] = record;
    else state.history.unshift(record);
    return true;
  }

  function applyScanFromPayload(payload) {
    if (isObj(payload) && isObj(payload.scan)) {
      state.scan = payload.scan;
      return true;
    }
    return false;
  }

  function applyPayloadAux(payload) {
    if (!isObj(payload)) return;
    if (isObj(payload.scan)) state.scan = payload.scan;
    if (isObj(payload.record)) upsertHistory(payload.record);
  }

  function isPriorityRecord(record) {
    return isObj(record)
      && record.last_state === 'nonempty'
      && (countOf(record.deletion_count) > 0 || countOf(record.recreation_count) > 0);
  }

  function countPriorityRecords() {
    return state.history.filter(isPriorityRecord).length;
  }

  function stateTone(key) {
    return STATE_TONES[key] || 'slate';
  }

  function decisionTone(key) {
    return DECISION_TONES[key] || 'slate';
  }

  function summaryOf(scan) {
    const s = isObj(scan) && isObj(scan.summary) ? scan.summary : {};
    const arrayLen = (key) => (isObj(scan) && Array.isArray(scan[key]) ? scan[key].length : 0);
    const get = (key, fallback) => {
      const value = s[key];
      if (typeof value === 'number' && Number.isFinite(value)) return Math.max(0, value);
      if (value !== null && value !== undefined && value !== '' && Number.isFinite(Number(value))) return Math.max(0, Number(value));
      return fallback;
    };
    return {
      scanned_children: get('scanned_children', 0),
      candidates: get('candidates', arrayLen('candidates')),
      alerts: get('alerts', arrayLen('alerts')),
      kept: get('kept', arrayLen('kept')),
      whitelisted: get('whitelisted', arrayLen('whitelisted')),
      filtered_empty: get('filtered_empty', arrayLen('filtered_empty')),
      errors: get('errors', arrayLen('errors')),
      deleted: get('deleted', arrayLen('deleted')),
    };
  }

  function scopeSummary(options) {
    const opts = normalizeScopeOptions(options);
    const labels = [];
    if (opts.include_hidden) labels.push('包含隐藏目录');
    if (opts.include_system) labels.push('包含系统目录');
    if (opts.include_removable) labels.push('包含可移动盘');
    if (opts.include_network) labels.push('包含网络盘');
    if (opts.reconsider) labels.push('重新检查已保留目录');
    return labels.length ? labels.join('、') : '默认范围（未额外包含）';
  }

  /**
   * 前端保守的删除资格判断。
   * 服务端仍是最终裁决者；这里只会在服务端规则之上更严格，绝不会更宽松。
   */
  function evaluateDelete(candidate) {
    const c = isObj(candidate) ? candidate : {};
    const src = isObj(c.source) ? c.source : {};
    const obs = isObj(c.observation) ? c.observation : {};
    const ads = Array.isArray(obs.ads) ? obs.ads.filter((item) => item !== null && item !== undefined) : [];
    const hasAds = c.has_ads === true || ads.length > 0;
    const confKey = normalizeConfidence(src.confidence);
    const confOk = confKey === 'high' || confKey === 'medium';
    const serverReasons = Array.isArray(c.delete_block_reasons)
      ? c.delete_block_reasons.map((item) => str(item)).filter((item) => item.trim() !== '')
      : [];
    const reasons = serverReasons.slice();
    const mention = (re) => reasons.some((item) => re.test(item));

    if (hasAds && !mention(/ADS|备用数据流|数据流/i)) {
      reasons.push('目录含 NTFS 备用数据流（ADS）；本工具不会删除含 ADS 的目录。');
    }
    if (!confOk && !mention(/置信度|来源/)) {
      reasons.push('来源置信度不足：需要“高”或“中”置信度，且已保存来源判断。');
    }
    if (c.is_deletable_source === false && !mention(/来源/)) {
      reasons.push('当前来源未被标记为可删除来源，请先核实并保存来源。');
    }
    if (c.deletable_by_tool !== true && !reasons.length) {
      reasons.push('当前条件下不可删除；请重新扫描后再试。');
    }
    if (!reasons.length) {
      reasons.push('当前条件下不可删除；请重新扫描后再试。');
    }

    const allowed = c.deletable_by_tool === true
      && c.is_deletable_source !== false
      && confOk
      && !hasAds
      && serverReasons.length === 0;

    return { allowed, reasons, hasAds, ads, confKey, confOk, serverReasons, source: src, obs };
  }

  function candidateTags(candidate, ev) {
    const tags = [];
    if (ev.hasAds) tags.push({ text: '含 ADS · 禁止删除', tone: 'danger' });
    if (candidate.is_known_source === false) tags.push({ text: '来源未确认', tone: 'warn' });
    if (ev.confKey === 'low') tags.push({ text: '置信度低', tone: 'warn' });
    else if (ev.confKey === 'unknown' && candidate.is_known_source !== false) tags.push({ text: '来源未知', tone: 'warn' });
    if (candidate.file_changed === true) tags.push({ text: '较上次有变化', tone: 'info' });
    return tags;
  }

  function priorityMessage(record) {
    const deleted = countOf(record.deletion_count);
    const recreated = countOf(record.recreation_count);
    if (deleted > 0 && recreated > 0) return '该目录曾被删除并重建，当前又出现内容，请优先核查。';
    if (deleted > 0) return '该目录曾被删除，当前又变为非空，请优先核查是否有程序重新写入。';
    if (recreated > 0) return '该目录出现过重建，且当前非空，请优先核查。';
    return '该目录当前非空，且历史中有删除或重建记录，请优先核查。';
  }

  function detailText(item) {
    if (typeof item === 'string') return item;
    if (isObj(item)) {
      const parts = [];
      if (hasText(item.path)) parts.push(String(item.path));
      if (hasText(item.message)) parts.push(String(item.message));
      if (!parts.length) {
        try {
          return JSON.stringify(item);
        } catch (error) {
          return '（无法显示）';
        }
      }
      return parts.join('：');
    }
    return str(item);
  }

  /* ============================================================
   * API 封装
   * ============================================================ */

  class ApiError extends Error {
    constructor(message, status, payload) {
      super(message);
      this.name = 'ApiError';
      this.status = status || 0;
      this.payload = payload || null;
    }
  }

  function syncProgress() {
    const bar = $('global-progress');
    if (bar) bar.hidden = state.reqCount <= 0;
    const app = $('app');
    if (app) app.setAttribute('aria-busy', state.reqCount > 0 ? 'true' : 'false');
  }

  function beginRequest() {
    state.reqCount += 1;
    syncProgress();
  }

  function endRequest() {
    state.reqCount = Math.max(0, state.reqCount - 1);
    syncProgress();
  }

  async function request(method, url, body) {
    const init = {
      method,
      headers: { Accept: 'application/json' },
      credentials: 'same-origin',
      cache: 'no-store',
    };
    if (method !== 'GET') {
      init.headers['Content-Type'] = 'application/json';
      init.headers['X-CSRF-Token'] = state.csrf || '';
      init.body = JSON.stringify(body === undefined ? {} : body);
    }

    beginRequest();
    try {
      let response;
      try {
        response = await fetch(url, init);
      } catch (cause) {
        throw new ApiError(state.exited ? '程序已退出。' : '无法连接本地服务，请确认程序仍在运行。', 0, null);
      }
      let raw = '';
      try {
        raw = await response.text();
      } catch (cause) {
        throw new ApiError('读取服务响应失败。', response.status, null);
      }
      let payload = null;
      if (raw) {
        try {
          payload = JSON.parse(raw);
        } catch (cause) {
          payload = null;
        }
      }
      if (!isObj(payload)) {
        throw new ApiError(response.ok ? '服务返回了无法解析的响应。' : `请求失败（HTTP ${response.status}）。`, response.status, null);
      }
      if (!response.ok || payload.ok === false) {
        const message = hasText(payload.error) ? String(payload.error) : `请求失败（HTTP ${response.status}）。`;
        throw new ApiError(message, response.status, payload);
      }
      return payload;
    } finally {
      endRequest();
    }
  }

  const apiGet = (url) => request('GET', url);
  const apiPost = (url, body) => request('POST', url, body === undefined ? {} : body);

  /* ============================================================
   * Toast
   * ============================================================ */

  function toast(message, type = 'info', options = {}) {
    const region = $('toasts');
    if (!region) return;
    const kind = ['success', 'error', 'warning', 'info'].includes(type) ? type : 'info';
    const text = hasText(message) ? String(message) : '操作已完成。';
    const duration = Number.isFinite(options.duration) ? options.duration : (kind === 'error' ? 8000 : kind === 'warning' ? 6500 : 4500);

    const closeBtn = el('button', { class: 'toast-close', type: 'button', 'aria-label': '关闭通知' }, icon('x', 'ico'));
    const node = el(
      'div',
      { class: `toast toast-${kind}`, role: kind === 'error' ? 'alert' : null },
      el('span', { class: 'toast-icon', 'aria-hidden': 'true' }, icon(TOAST_ICONS[kind] || 'info', 'ico')),
      el(
        'div',
        { class: 'toast-body' },
        hasText(options.title) ? el('p', { class: 'toast-title', text: String(options.title) }) : null,
        el('p', { class: 'toast-message', text })
      ),
      closeBtn
    );
    region.appendChild(node);
    while (region.children.length > 5) region.removeChild(region.firstElementChild);

    let timer = window.setTimeout(() => removeToast(node), duration);
    node.addEventListener('mouseenter', () => window.clearTimeout(timer));
    node.addEventListener('mouseleave', () => {
      timer = window.setTimeout(() => removeToast(node), 2500);
    });
    closeBtn.addEventListener('click', () => removeToast(node));
  }

  function removeToast(node) {
    if (node && node.isConnected) node.remove();
  }

  /* ============================================================
   * 数据加载
   * ============================================================ */

  function applyState(info) {
    state.info = info;
    state.csrf = typeof info.csrf_token === 'string' ? info.csrf_token : '';
    if (!state.optionsReady) {
      state.options = normalizeScopeOptions(info.defaults);
      state.optionsReady = true;
      syncScopeInputs();
    }
  }

  async function loadState() {
    try {
      const payload = await apiGet('/api/state');
      applyState(payload);
      state.errors.init = '';
      if (!state.exited) render();
      return payload;
    } catch (error) {
      if (!state.info) state.errors.init = (error && error.message) || '无法加载运行状态。';
      if (!state.exited) render();
      throw error;
    }
  }

  async function loadHistory(options = {}) {
    if (options.showLoading) {
      state.historyLoading = true;
      if (!state.exited) render();
    }
    try {
      const payload = await apiGet('/api/history');
      state.errors.history = '';
      state.history = Array.isArray(payload.records) ? payload.records.filter(isObj) : [];
      return payload;
    } catch (error) {
      state.errors.history = (error && error.message) || '加载历史记录失败。';
      throw error;
    } finally {
      state.historyLoading = false;
      if (!state.exited) render();
    }
  }

  async function loadWhitelist(options = {}) {
    if (options.showLoading) {
      state.whitelistLoading = true;
      if (!state.exited) render();
    }
    try {
      const payload = await apiGet('/api/whitelist');
      state.errors.whitelist = '';
      state.whitelist = Array.isArray(payload.entries) ? payload.entries.map((item) => str(item)).filter((item) => item !== '') : [];
      if (hasText(payload.path)) state.whitelistPath = String(payload.path);
      else if (state.info && isObj(state.info.paths) && hasText(state.info.paths.whitelist)) state.whitelistPath = String(state.info.paths.whitelist);
      return payload;
    } catch (error) {
      state.errors.whitelist = (error && error.message) || '加载白名单失败。';
      throw error;
    } finally {
      state.whitelistLoading = false;
      if (!state.exited) render();
    }
  }

  async function refreshAuxiliary(parts) {
    if (state.exited) return;
    const tasks = [];
    if (parts.includes('state')) tasks.push(loadState());
    if (parts.includes('history')) tasks.push(loadHistory());
    if (parts.includes('whitelist')) tasks.push(loadWhitelist());
    if (!tasks.length) return;
    const results = await Promise.allSettled(tasks);
    if (!state.exited && results.some((result) => result.status === 'rejected')) {
      toast('操作已完成，但刷新部分数据失败，请稍后重试。', 'warning');
    }
  }

  async function boot() {
    if (state.booting || state.exited) return;
    state.booting = true;
    state.errors.init = '';
    state.historyLoading = true;
    state.whitelistLoading = true;
    render();
    try {
      await Promise.allSettled([loadState(), loadHistory(), loadWhitelist()]);
    } finally {
      state.booting = false;
      if (!state.exited) render();
    }
    if (state.exited) return;
    if (state.info && hasScanPermission() && !state.scan && !state.scanning) {
      await runScan({ mode: 'auto' });
    }
  }

  /* ============================================================
   * 弹窗基础
   * ============================================================ */

  function openModal(name) {
    const layerId = MODAL_LAYERS[name];
    if (!layerId) return;
    if (state.modal) return;
    state.lastFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    state.modal = name;
    const layer = $(layerId);
    if (layer) layer.hidden = false;
    document.body.classList.add('modal-open');
  }

  function closeModal(name) {
    if (state.modal !== name) return;
    const layerId = MODAL_LAYERS[name];
    const layer = layerId ? $(layerId) : null;
    if (layer) layer.hidden = true;
    state.modal = null;
    if (!Object.values(MODAL_LAYERS).some((id) => $(id) && !$(id).hidden)) {
      document.body.classList.remove('modal-open');
    }
    const last = state.lastFocus;
    state.lastFocus = null;
    if (last && last.isConnected && !last.disabled) {
      try {
        last.focus({ preventScroll: true });
      } catch (error) { /* 忽略聚焦失败 */ }
      return;
    }
    const fallback = name === 'delete' ? $('btn-scan') : name === 'exit' ? $('btn-exit') : $('tab-' + state.activeTab);
    if (fallback && !fallback.disabled) {
      try {
        fallback.focus({ preventScroll: true });
      } catch (error) { /* 忽略聚焦失败 */ }
    }
  }

  function closeModalByName(name) {
    if (name === 'annotation') closeAnnotation();
    else if (name === 'delete') closeDelete();
    else if (name === 'exit') closeExit();
  }

  function trapFocus(event) {
    const layer = document.querySelector('.modal-layer:not([hidden])');
    if (!layer) return;
    const nodes = Array.from(
      layer.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])')
    ).filter((node) => !node.disabled && node.offsetParent !== null && node.getAttribute('aria-hidden') !== 'true');
    if (!nodes.length) {
      event.preventDefault();
      return;
    }
    const first = nodes[0];
    const last = nodes[nodes.length - 1];
    const active = document.activeElement;
    if (event.shiftKey) {
      if (active === first || !layer.contains(active)) {
        event.preventDefault();
        last.focus();
      }
    } else if (active === last || !layer.contains(active)) {
      event.preventDefault();
      first.focus();
    }
  }

  function onGlobalKeydown(event) {
    const exitScreen = $('exit-screen');
    if (exitScreen && !exitScreen.hidden) {
      if (event.key === 'Tab') event.preventDefault();
      return;
    }
    if (event.key === 'Escape') {
      if (state.modal === 'annotation') {
        event.preventDefault();
        closeAnnotation();
      } else if (state.modal === 'delete') {
        event.preventDefault();
        closeDelete();
      } else if (state.modal === 'exit') {
        event.preventDefault();
        closeExit();
      }
      return;
    }
    if (event.key === 'Tab') trapFocus(event);
  }

  /* ============================================================
   * 渲染 — 顶栏 / 标签页
   * ============================================================ */

  function render() {
    renderHeader();
    renderTabs();
    renderScan();
    renderHistory();
    renderWhitelist();
    renderHelp();
  }

  function renderHeader() {
    const info = state.info;
    const chipConn = $('chip-conn');
    const chipAdmin = $('chip-admin');
    const chipDemo = $('chip-demo');
    const chipLimited = $('chip-limited');

    if (info) {
      chipConn.hidden = true;
      chipAdmin.hidden = info.is_admin !== true;
      chipDemo.hidden = info.demo !== true;
      chipLimited.hidden = info.is_admin === true || info.demo === true;
    } else {
      chipConn.hidden = false;
      chipConn.textContent = state.errors.init ? '未连接' : (state.booting ? '正在连接…' : '正在连接…');
      chipAdmin.hidden = true;
      chipDemo.hidden = true;
      chipLimited.hidden = true;
    }

    const exitBtn = $('btn-exit');
    if (exitBtn) {
      exitBtn.disabled = state.exitBusy || state.exited || state.booting;
      exitBtn.classList.toggle('is-busy', state.exitBusy);
    }
    const exitLabel = $('exit-btn-label');
    if (exitLabel) exitLabel.textContent = state.exitBusy ? '正在退出…' : '退出程序';

    const version = info && hasText(info.version) ? `版本 ${info.version}` : '';
    const footerVersion = $('footer-version');
    if (footerVersion) {
      footerVersion.textContent = version ? `· ${version}` : '';
      footerVersion.hidden = !version;
    }
  }

  function getCounts() {
    const infoCounts = state.info && isObj(state.info.counts) ? state.info.counts : {};
    const infoHistory = Object.prototype.hasOwnProperty.call(infoCounts, 'history') ? Number(infoCounts.history) : NaN;
    const infoWhitelist = Object.prototype.hasOwnProperty.call(infoCounts, 'whitelist') ? Number(infoCounts.whitelist) : NaN;
    const scanCount = state.scan && Array.isArray(state.scan.candidates) ? state.scan.candidates.length : null;
    const historyCount = state.historyLoading && state.history.length === 0 && Number.isFinite(infoHistory)
      ? infoHistory
      : state.history.length;
    const whitelistCount = state.whitelistLoading && state.whitelist.length === 0 && Number.isFinite(infoWhitelist)
      ? infoWhitelist
      : state.whitelist.length;
    return { scan: scanCount, history: historyCount, whitelist: whitelistCount };
  }

  function setCount(node, value) {
    if (!node) return;
    if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
      node.textContent = String(value);
      node.hidden = false;
    } else {
      node.textContent = '';
      node.hidden = true;
    }
  }

  function updateTabSelection() {
    const tab = TABS.includes(state.activeTab) ? state.activeTab : 'scan';
    for (const btn of document.querySelectorAll('.tab[data-tab]')) {
      const active = btn.dataset.tab === tab;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
      btn.tabIndex = active ? 0 : -1;
    }
    for (const panel of document.querySelectorAll('.tab-panel')) {
      panel.hidden = panel.id !== `panel-${tab}`;
    }
  }

  function switchTab(tab, options = {}) {
    const next = TABS.includes(tab) ? tab : 'scan';
    state.activeTab = next;
    updateTabSelection();
    if (options.updateHash !== false) {
      try {
        window.history.replaceState(null, '', `#${next}`);
      } catch (error) { /* 忽略 */ }
    }
  }

  function renderTabs() {
    const counts = getCounts();
    setCount($('tab-count-scan'), counts.scan);
    setCount($('tab-count-history'), counts.history);
    setCount($('tab-count-whitelist'), counts.whitelist);

    const priorityCount = countPriorityRecords();
    const alert = $('tab-alert-history');
    if (alert) {
      alert.hidden = priorityCount === 0;
      alert.textContent = priorityCount > 0 ? String(priorityCount) : '';
      alert.title = priorityCount > 0 ? `有 ${priorityCount} 条重点提醒` : '';
      alert.setAttribute('aria-label', priorityCount > 0 ? `${priorityCount} 条重点提醒` : '');
    }
    updateTabSelection();
  }

  /* ============================================================
   * 渲染 — 扫描与复核
   * ============================================================ */

  function makeBanner({ tone = 'info', iconName = 'info', title, message, actions = [] }) {
    return el(
      'div',
      { class: `banner tone-${tone}`, role: 'status' },
      el('span', { class: 'banner-icon', 'aria-hidden': 'true' }, icon(iconName, 'ico')),
      el(
        'div',
        { class: 'banner-body' },
        title ? el('p', { class: 'banner-title', text: title }) : null,
        message ? el('p', { class: 'banner-text', text: message }) : null,
        actions.length ? el('div', { class: 'banner-actions' }, actions) : null
      )
    );
  }

  function retryButton(kind, label = '重试') {
    return el(
      'button',
      { class: 'btn btn-secondary btn-sm', type: 'button', dataset: { retry: kind } },
      icon('refresh', 'ico'),
      label
    );
  }

  function renderScan() {
    renderScanBanners();
    renderScanControls();
    renderScanMeta();
    renderSummary();
    renderGlobalAlerts();
    renderCandidates();
    renderScanDetails();
  }

  function renderScanBanners() {
    const slot = $('scan-banners');
    if (!slot) return;
    clear(slot);

    if (state.errors.init) {
      slot.appendChild(makeBanner({
        tone: 'danger',
        iconName: 'xCircle',
        title: '初始化失败',
        message: state.errors.init,
        actions: [retryButton('init')],
      }));
    }

    if (state.info) {
      if (!hasScanPermission()) {
        slot.appendChild(makeBanner({
          tone: 'warn',
          iconName: 'lock',
          title: '需要管理员权限',
          message: '扫描和删除需要管理员权限。请以管理员身份重新启动程序；当前仍可查看历史记录与白名单。',
        }));
      } else if (state.info.demo) {
        slot.appendChild(makeBanner({
          tone: 'info',
          iconName: 'info',
          title: '演示沙箱模式',
          message: '当前处于演示沙箱模式，用于体验扫描与逐项确认流程。',
        }));
      }
    }

    if (state.scanning) {
      slot.appendChild(el(
        'div',
        { class: 'banner banner-progress tone-info', role: 'status' },
        el('span', { class: 'banner-icon', 'aria-hidden': 'true' }, el('span', { class: 'spinner' })),
        el(
          'div',
          { class: 'banner-body' },
          el('p', { class: 'banner-title', text: '正在扫描，请稍候…' }),
          el('p', { class: 'banner-text', text: '读取根目录、筛选空目录并核对历史记录。扫描只读，不会删除任何目录。' }),
          el('div', { class: 'progress-track', 'aria-hidden': 'true' }, el('span', { class: 'progress-indeterminate' }))
        )
      ));
    }

    if (state.errors.scan && state.scan) {
      slot.appendChild(makeBanner({
        tone: 'danger',
        iconName: 'xCircle',
        title: '重新扫描失败',
        message: state.errors.scan,
        actions: [retryButton('scan')],
      }));
    }
  }

  function renderScanControls() {
    const perm = hasScanPermission();
    const noPerm = !!state.info && !perm;
    const locked = !state.info || noPerm || state.scanning || state.booting || state.exited;
    const btn = $('btn-scan');

    if (btn) {
      btn.disabled = locked || !!state.acting;
      btn.classList.toggle('is-busy', state.scanning);
      btn.title = noPerm ? '需要管理员权限（演示沙箱除外）' : '';
    }
    const btnLabel = $('scan-btn-label');
    if (btnLabel) btnLabel.textContent = state.scanning ? '正在扫描…' : (state.scan ? '重新扫描' : '开始扫描');

    for (const [, id] of SCOPE_FIELDS) {
      const input = $(id);
      if (input) input.disabled = locked;
    }

    const status = $('scan-status');
    if (!status) return;
    let text = '尚未扫描';
    let tone = '';
    if (state.exited) {
      text = '程序已退出';
    } else if (state.scanning) {
      text = '正在扫描…';
      tone = 'tone-info is-busy';
    } else if (!state.info) {
      text = state.errors.init ? '未连接' : '正在连接本地服务…';
      tone = state.errors.init ? 'tone-danger' : '';
    } else if (noPerm) {
      text = '需要管理员权限';
      tone = 'tone-warn';
    } else if (state.acting) {
      text = state.acting.type === 'whitelist' ? '正在加入白名单…' : '正在保留…';
      tone = 'tone-info is-busy';
    } else if (state.errors.scan && !state.scan) {
      text = '扫描失败';
      tone = 'tone-danger';
    } else if (state.scan) {
      const generated = formatWhen(state.scan.generated_at);
      if (state.errors.scan) {
        text = generated !== '—' ? `上次扫描：${generated} · 重试失败` : '上次扫描成功，重试失败';
        tone = 'tone-warn';
      } else {
        text = generated !== '—' ? `上次扫描：${generated}` : '扫描已完成';
        tone = 'tone-ok';
      }
    } else if (state.booting) {
      text = '正在准备…';
    }
    status.className = `scan-status ${tone}`.trim();
    status.textContent = text;
  }

  function renderScanMeta() {
    const meta = $('scan-meta');
    const legend = $('conf-legend');
    if (legend) legend.hidden = !state.scan;
    if (!meta) return;
    const scan = state.scan;

    if (!scan) {
      if (state.scanning) meta.textContent = '正在扫描，请稍候…';
      else if (state.info && !hasScanPermission()) meta.textContent = '需要管理员权限后才能扫描；历史记录与白名单仍可查看。';
      else if (state.errors.scan) meta.textContent = '扫描失败；请查看下方错误信息后重试。';
      else if (state.errors.init) meta.textContent = '尚未连接到本地服务。';
      else if (state.booting) meta.textContent = '正在连接本地服务并准备扫描…';
      else meta.textContent = '尚未扫描。点击“开始扫描”读取根目录下的空目录。';
      return;
    }

    const parts = [];
    if (scan.scan_id !== undefined && scan.scan_id !== null && scan.scan_id !== '') parts.push(`扫描 #${scan.scan_id}`);
    const roots = Array.isArray(scan.roots) ? scan.roots.map((root) => str(root)).filter((root) => root !== '') : [];
    if (roots.length) parts.push(`根目录 ${roots.join('、')}`);
    if (hasText(scan.generated_at)) parts.push(`完成于 ${formatWhen(scan.generated_at)}`);
    parts.push(`范围：${scopeSummary(scan.options)}`);
    const summary = summaryOf(scan);
    parts.push(`已检查 ${summary.scanned_children} 项，筛除 ${summary.filtered_empty} 项`);
    meta.textContent = parts.join(' · ');
  }

  function statCard(card) {
    return el(
      'div',
      { class: `stat-card tone-${card.tone}` },
      el('span', { class: 'tile stat-tile', 'aria-hidden': 'true' }, icon(card.icon, 'ico')),
      el(
        'div',
        { class: 'stat-body' },
        el('p', { class: 'stat-label', text: card.label }),
        el('p', { class: 'stat-value', text: String(card.value) }),
        el('p', { class: 'stat-caption', text: card.caption })
      )
    );
  }

  function statSkeleton() {
    return el(
      'div',
      { class: 'stat-card stat-skeleton', 'aria-hidden': 'true' },
      el('span', { class: 'skeleton skeleton-tile' }),
      el(
        'div',
        { class: 'stat-body' },
        el('span', { class: 'skeleton skeleton-line w-40' }),
        el('span', { class: 'skeleton skeleton-line skeleton-lg w-30' }),
        el('span', { class: 'skeleton skeleton-line w-60' })
      )
    );
  }

  function renderSummary() {
    const slot = $('summary-slot');
    if (!slot) return;
    clear(slot);
    const scan = state.scan;
    if (!scan) {
      if (state.scanning || state.booting) {
        slot.hidden = false;
        for (let i = 0; i < 6; i += 1) slot.appendChild(statSkeleton());
      } else {
        slot.hidden = true;
      }
      return;
    }
    slot.hidden = false;
    const summary = summaryOf(scan);
    const cards = [
      { label: '候选', value: summary.candidates, caption: '等待逐项复核', icon: 'folder', tone: 'accent' },
      { label: '历史提醒', value: summary.alerts, caption: '需留意', icon: 'alert', tone: 'amber' },
      { label: '保留', value: summary.kept, caption: '本次未删除', icon: 'check', tone: 'slate' },
      { label: '白名单', value: summary.whitelisted, caption: '本次命中', icon: 'shield', tone: 'teal' },
      { label: '读取错误', value: summary.errors, caption: '读取失败项', icon: 'xCircle', tone: 'red' },
      { label: '本次已删除', value: summary.deleted, caption: '已逐项确认', icon: 'trash', tone: 'green' },
    ];
    for (const card of cards) slot.appendChild(statCard(card));
  }

  function renderGlobalAlerts() {
    const slot = $('global-alerts-slot');
    if (!slot) return;
    clear(slot);
    const scan = state.scan;
    if (!scan) return;
    const alerts = Array.isArray(scan.alerts) ? scan.alerts.filter((item) => item !== null && item !== undefined) : [];
    const body = alerts.length
      ? el('div', { class: 'alert-list' }, alerts.map((item) => alertItem(item)))
      : el('p', { class: 'inline-ok' }, icon('checkCircle', 'ico ico-sm'), '没有全局提醒。');

    slot.appendChild(el(
      'section',
      { class: 'card alerts-card', 'aria-labelledby': 'global-alerts-title' },
      el(
        'div',
        { class: 'card-head' },
        el(
          'div',
          { class: 'card-head-title' },
          el('span', { class: 'tile tile-amber', 'aria-hidden': 'true' }, icon('alert', 'ico')),
          el('h3', { class: 'card-title', id: 'global-alerts-title' }, '全局提醒 ', el('span', { class: 'count-pill', text: String(alerts.length) }))
        ),
        el('p', { class: 'card-sub', text: '扫描期间发现的整体性提醒。' })
      ),
      body
    ));
  }

  function emptyState({ iconName = 'folder', tone = 'neutral', title, message, actions = [] }) {
    return el(
      'div',
      { class: `card empty-state empty-${tone}` },
      el('span', { class: 'empty-icon', 'aria-hidden': 'true' }, icon(iconName, 'ico')),
      el('h3', { class: 'empty-title', text: title }),
      message ? el('p', { class: 'empty-text', text: message }) : null,
      actions.length ? el('div', { class: 'empty-actions' }, actions) : null
    );
  }

  function candidateSkeleton() {
    return el(
      'div',
      { class: 'card candidate skeleton-card', 'aria-hidden': 'true' },
      el(
        'div',
        { class: 'skeleton-row' },
        el('span', { class: 'skeleton skeleton-tile' }),
        el(
          'div',
          { class: 'skeleton-stack' },
          el('span', { class: 'skeleton skeleton-line w-50' }),
          el('span', { class: 'skeleton skeleton-line w-30' })
        )
      ),
      el(
        'div',
        { class: 'skeleton-grid' },
        el('div', { class: 'skeleton skeleton-block' }),
        el('div', { class: 'skeleton skeleton-block' })
      ),
      el(
        'div',
        { class: 'skeleton-row skeleton-row-end' },
        el('span', { class: 'skeleton skeleton-button' }),
        el('span', { class: 'skeleton skeleton-button' }),
        el('span', { class: 'skeleton skeleton-button' })
      )
    );
  }

  function metaItem(label, value, mono = false, extraClass = '') {
    return el(
      'div',
      { class: 'meta-item' },
      el('dt', { text: label }),
      el('dd', { class: `${mono ? 'mono' : ''} ${extraClass}`.trim(), text: value })
    );
  }

  function renderCandidates() {
    const slot = $('candidates-slot');
    if (!slot) return;
    clear(slot);
    const countPill = $('candidate-count');
    const scan = state.scan;
    const candidates = scan && Array.isArray(scan.candidates) ? scan.candidates.filter(isObj) : [];

    slot.classList.toggle('is-refreshing', !!(state.scanning && scan));

    if (countPill) {
      if (scan) {
        countPill.hidden = false;
        countPill.textContent = String(candidates.length);
      } else {
        countPill.hidden = true;
        countPill.textContent = '';
      }
    }

    if (!scan) {
      if (state.scanning || state.booting) {
        slot.appendChild(candidateSkeleton());
        slot.appendChild(candidateSkeleton());
      } else if (state.errors.scan) {
        slot.appendChild(emptyState({
          iconName: 'xCircle',
          tone: 'danger',
          title: '扫描失败',
          message: state.errors.scan,
          actions: [retryButton('scan')],
        }));
      } else if (state.errors.init) {
        slot.appendChild(emptyState({
          iconName: 'xCircle',
          tone: 'danger',
          title: '无法开始扫描',
          message: '本地服务尚未连接。请查看上方初始化提示并重试。',
        }));
      } else if (state.info && !hasScanPermission()) {
        slot.appendChild(emptyState({
          iconName: 'lock',
          tone: 'warn',
          title: '等待管理员权限',
          message: '获得管理员权限并重新启动后，界面会自动开始扫描；历史记录与白名单目前仍可查看。',
        }));
      } else if (state.info) {
        slot.appendChild(emptyState({
          iconName: 'info',
          tone: 'neutral',
          title: '尚未扫描',
          message: '点击“开始扫描”，只读检查根目录下的空目录。扫描不会删除任何目录。',
          actions: [retryButton('scan', '开始扫描')],
        }));
      } else {
        slot.appendChild(emptyState({
          iconName: 'info',
          tone: 'neutral',
          title: '尚未连接',
          message: '正在等待本地服务响应。',
        }));
      }
      return;
    }

    if (!candidates.length) {
      const summary = summaryOf(scan);
      let message = '当前范围内没有需要处理的空目录，或候选已全部处理。';
      if (summary.errors > 0) message += ' 本次存在读取错误，请查看下方“本次扫描明细”。';
      slot.appendChild(emptyState({
        iconName: 'checkCircle',
        tone: 'ok',
        title: '没有需要复核的候选',
        message,
        actions: state.scanning || state.acting || state.exited ? [] : [retryButton('scan', '重新扫描')],
      }));
      return;
    }

    for (const candidate of candidates) slot.appendChild(renderCandidate(candidate));
  }

  function renderCandidate(candidate) {
    const c = isObj(candidate) ? candidate : {};
    const obs = isObj(c.observation) ? c.observation : {};
    const src = isObj(c.source) ? c.source : {};
    const ev = evaluateDelete(c);
    const conf = confidenceInfo(src);
    const ads = ev.ads;
    const record = findHistoryRecord(c.directory_id);
    const hasId = c.directory_id !== undefined && c.directory_id !== null && c.directory_id !== '';
    const notes = typeof c.notes === 'string'
      ? c.notes
      : (record && hasText(record.notes) ? String(record.notes) : '');

    const actionsLocked = state.scanning || !!state.acting || state.booting || state.exited || !hasId || !hasScanPermission();
    const acting = state.acting && sameId(state.acting.id, c.directory_id);
    const actingType = acting ? state.acting.type : '';
    const headingId = uid('cand-path');

    const pathText = hasText(c.path) ? String(c.path) : '（未提供路径）';
    const copyBtn = el(
      'button',
      {
        class: 'icon-btn copy-btn',
        type: 'button',
        'aria-label': '复制路径',
        title: '复制路径',
        dataset: { action: 'copy-path', id: hasId ? String(c.directory_id) : '' },
        disabled: !hasId || state.exited,
      },
      icon('copy', 'ico')
    );

    const eventLabel = hasText(c.event_label)
      ? String(c.event_label)
      : (hasText(c.event_kind) ? String(c.event_kind) : '状态更新');

    const tagNodes = candidateTags(c, ev).map((tag) => el('span', { class: `tag tag-${tag.tone}`, text: tag.text }));

    const header = el(
      'div',
      { class: 'cand-head' },
      el(
        'div',
        { class: 'cand-title-wrap' },
        el('span', { class: 'path-tile', 'aria-hidden': 'true' }, icon('folder', 'ico')),
        el(
          'div',
          { class: 'cand-title' },
          el('div', { class: 'cand-path-row' }, el('h3', { class: 'cand-path', id: headingId, text: pathText }), copyBtn),
          el(
            'div',
            { class: 'pill-row' },
            el('span', { class: 'pill event-pill' }, icon('clock', 'ico ico-sm'), eventLabel),
            tagNodes
          )
        )
      ),
      el(
        'div',
        { class: 'cand-status' },
        el(
          'span',
          { class: `status-pill ${ev.allowed ? 'status-ready' : 'status-blocked'}` },
          icon(ev.allowed ? 'check' : 'ban', 'ico ico-sm'),
          ev.allowed ? '可确认删除' : '不可删除'
        )
      )
    );

    const sourceName = hasText(src.source) ? String(src.source) : '未确定来源';
    const evidence = hasText(src.evidence) ? String(src.evidence) : '';
    const sourceBlock = el(
      'div',
      { class: 'cand-source' },
      el(
        'div',
        { class: 'field-label-row' },
        el('span', { class: 'field-label', text: '来源判断' }),
        el('span', { class: 'conf-caption', text: '置信度' }),
        confidenceBadge(src),
        src.kind === 'manual' ? el('span', { class: 'tag tag-neutral', text: '人工记录' }) : null
      ),
      el('p', { class: `source-name ${hasText(src.source) ? '' : 'is-empty'}`, text: sourceName }),
      el(
        'div',
        { class: 'quote-block' },
        el('span', { class: 'quote-label', text: '来源依据' }),
        el('p', {
          class: `quote-text ${evidence ? '' : 'is-empty'}`,
          text: evidence || '尚未填写来源依据。自动规则只是线索，可在“编辑来源与备注”中补充并保存。',
        })
      ),
      notes ? el(
        'div',
        { class: 'quote-block quote-notes' },
        el('span', { class: 'quote-label', text: '备注' }),
        el('p', { class: 'quote-text', text: notes })
      ) : null
    );

    const adsCount = ads.length;
    const adsText = adsCount > 0 ? `${adsCount} 个` : (ev.hasAds ? '存在（数量未知）' : '无');
    const fileId = hasText(obs.file_id) ? String(obs.file_id) : '';
    const factsBlock = el(
      'div',
      { class: 'cand-facts' },
      el(
        'dl',
        { class: 'meta-grid' },
        metaItem('创建', displayTime(obs.creation_local, obs.creation_epoch)),
        metaItem('最后写入', displayTime(obs.last_write_local, obs.last_write_epoch)),
        metaItem('属主', hasText(obs.owner) ? String(obs.owner) : '—', true),
        metaItem('ADS 数量', adsText, false, ev.hasAds ? 'is-warn' : '')
      ),
      fileId
        ? el('p', { class: 'fileid-row' }, el('span', { class: 'fileid-label', text: 'File ID' }), el('code', { class: 'mono fileid-value', text: fileId }))
        : null
    );

    const adsCallout = ev.hasAds
      ? el(
          'div',
          { class: 'callout callout-danger ads-callout' },
          el('div', { class: 'callout-title' }, icon('alert', 'ico'), el('strong', { text: '检测到 NTFS 备用数据流（ADS）' })),
          el('p', { text: '含 ADS 的目录不会被本工具删除。这些附加数据流可能保存着程序配置或标记，请先在系统中核实用途。' }),
          adsCount
            ? el(
                'div',
                { class: 'ads-list' },
                ads.map((raw) => {
                  const item = isObj(raw) ? raw : {};
                  const name = hasText(item.name) ? String(item.name) : '未命名数据流';
                  return el(
                    'span',
                    { class: 'ads-chip' },
                    el('span', { class: 'ads-name mono', text: name }),
                    el('span', { class: 'ads-size', text: formatBytes(item.size) })
                  );
                })
              )
            : null
        )
      : null;

    const alerts = Array.isArray(c.alerts) ? c.alerts.filter((item) => item !== null && item !== undefined) : [];
    const alertsBlock = alerts.length
      ? el(
          'div',
          { class: 'cand-alerts' },
          el('p', { class: 'subhead' }, icon('alert', 'ico ico-sm'), '候选提醒'),
          el('div', { class: 'alert-list' }, alerts.map((item) => alertItem(item)))
        )
      : null;

    const blockNote = !ev.allowed
      ? el(
          'div',
          { class: 'blocked-note' },
          el('div', { class: 'blocked-head' }, icon('ban', 'ico ico-sm'), el('strong', { text: '暂不可删除' })),
          el('ul', { class: 'blocked-list' }, ev.reasons.map((reason) => el('li', { text: reason })))
        )
      : null;

    const readyNote = ev.allowed
      ? el('div', { class: 'ready-note' }, icon('checkCircle', 'ico ico-sm'), '来源已确认，可逐项确认删除；删除前会再次复核，且只删除当前空目录。')
      : null;

    function actionButton({ action, label, busyLabel, iconName, variant = 'btn-secondary', disabled, busy, title }) {
      return el(
        'button',
        {
          class: `btn ${variant} btn-sm ${busy ? 'is-busy' : ''}`.trim(),
          type: 'button',
          dataset: { action, id: hasId ? String(c.directory_id) : '' },
          disabled: disabled === true,
          title: title || null,
        },
        el('span', { class: 'btn-spinner', 'aria-hidden': 'true' }),
        icon(iconName, 'ico'),
        el('span', { text: busy ? busyLabel : label })
      );
    }

    const editBtn = actionButton({
      action: 'annotate-candidate',
      label: '编辑来源与备注',
      iconName: 'pencil',
      disabled: actionsLocked,
      title: actionsLocked ? '当前正在处理其他操作，请稍候' : '编辑来源、置信度、依据与备注',
    });
    const keepBtn = actionButton({
      action: 'keep-candidate',
      label: '保留',
      busyLabel: '保留中…',
      iconName: 'check',
      disabled: actionsLocked,
      busy: actingType === 'keep',
      title: '本次保留该目录；以后扫描仍会提醒',
    });
    const whitelistBtn = actionButton({
      action: 'whitelist-candidate',
      label: '加入白名单',
      busyLabel: '加入中…',
      iconName: 'shield',
      disabled: actionsLocked,
      busy: actingType === 'whitelist',
      title: '加入白名单；以后扫描时跳过该目录',
    });
    const deleteBtn = actionButton({
      action: 'delete-candidate',
      label: '删除此空目录…',
      busyLabel: '处理中…',
      iconName: 'trash',
      variant: 'btn-danger',
      disabled: actionsLocked || !ev.allowed,
      title: ev.allowed ? '打开逐项确认弹窗' : `暂不可删除：${ev.reasons.join(' ')}`,
    });

    const actions = el(
      'footer',
      { class: 'cand-actions' },
      el('div', { class: 'cand-actions-left' }, editBtn, keepBtn, whitelistBtn),
      el('div', { class: 'cand-actions-right' }, deleteBtn)
    );

    const card = el(
      'article',
      {
        class: `card candidate ${ev.hasAds ? 'is-ads' : (ev.allowed ? 'is-ready' : 'is-blocked')}`,
        'aria-labelledby': headingId,
      },
      header,
      el('div', { class: 'cand-body' }, sourceBlock, factsBlock),
      adsCallout,
      alertsBlock,
      blockNote,
      readyNote,
      actions
    );
    return card;
  }

  function renderScanDetails() {
    const slot = $('scan-details-slot');
    if (!slot) return;
    clear(slot);
    const scan = state.scan;
    if (!scan) return;

    const groups = [
      { key: 'kept', title: '已保留', tone: 'slate' },
      { key: 'whitelisted', title: '白名单命中', tone: 'teal' },
      { key: 'deleted', title: '本次已删除', tone: 'green' },
      { key: 'errors', title: '读取错误', tone: 'red' },
      { key: 'filtered_empty', title: '已筛除的空目录', tone: 'slate' },
    ]
      .map((group) => ({
        ...group,
        items: Array.isArray(scan[group.key]) ? scan[group.key] : [],
      }))
      .filter((group) => group.items.length > 0);

    if (!groups.length) return;

    const grid = el(
      'div',
      { class: 'details-grid' },
      groups.map((group) => el(
        'section',
        { class: `detail-group tone-${group.tone}` },
        el(
          'h4',
          { class: 'detail-title' },
          el('span', { class: 'detail-dot', 'aria-hidden': 'true' }),
          group.title,
          el('span', { class: 'count-pill', text: String(group.items.length) })
        ),
        el(
          'ul',
          { class: 'detail-list' },
          group.items.map((item) => el('li', { class: 'detail-item', text: detailText(item) }))
        )
      ))
    );

    slot.appendChild(el(
      'section',
      { class: 'card details-card', 'aria-labelledby': 'scan-details-title' },
      el(
        'div',
        { class: 'card-head' },
        el(
          'div',
          { class: 'card-head-title' },
          el('span', { class: 'tile tile-slate', 'aria-hidden': 'true' }, icon('list', 'ico')),
          el('h3', { class: 'card-title', id: 'scan-details-title' }, '本次扫描明细')
        ),
        el('p', { class: 'card-sub', text: '保留、白名单命中、已删除、读取错误与筛除记录。' })
      ),
      grid
    ));
  }

  /* ============================================================
   * 渲染 — 历史记录
   * ============================================================ */

  function filteredHistory() {
    const query = state.historySearch.trim().toLowerCase();
    const filterFn = HISTORY_FILTERS[state.historyFilter] || HISTORY_FILTERS.all;
    return state.history.filter((record) => {
      if (!isObj(record) || !filterFn(record)) return false;
      if (!query) return true;
      const src = isObj(record.source) ? record.source : {};
      const haystack = [record.path, src.source, src.evidence, record.notes]
        .filter((value) => typeof value === 'string')
        .join('\n')
        .toLowerCase();
      return haystack.includes(query);
    });
  }

  function renderHistory() {
    renderHistoryToolbar();
    renderHistoryError();
    renderHistoryList();
  }

  function renderHistoryToolbar() {
    const search = $('history-search');
    const clearBtn = $('history-clear');
    if (search && search.value !== state.historySearch) search.value = state.historySearch;
    if (clearBtn) clearBtn.hidden = state.historySearch === '';

    for (const btn of document.querySelectorAll('#history-filters .filter-pill')) {
      const active = btn.dataset.filter === state.historyFilter;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    }

    const countNode = $('history-count');
    if (!countNode) return;
    const total = state.history.length;
    const shown = filteredHistory().length;
    if (state.historyLoading && total === 0) countNode.textContent = '加载中…';
    else if (state.errors.history && total === 0) countNode.textContent = '历史记录暂不可用';
    else if (total === 0) countNode.textContent = '共 0 条记录';
    else if (state.historySearch.trim() !== '' || state.historyFilter !== 'all') countNode.textContent = `显示 ${shown} / ${total} 条记录`;
    else countNode.textContent = `共 ${total} 条记录`;
  }

  function renderHistoryError() {
    const slot = $('history-error-slot');
    if (!slot) return;
    clear(slot);
    if (!state.errors.history) return;
    slot.appendChild(makeBanner({
      tone: 'danger',
      iconName: 'xCircle',
      title: '加载历史记录失败',
      message: state.errors.history,
      actions: [retryButton('history')],
    }));
  }

  function historySkeleton() {
    return el(
      'div',
      { class: 'card record skeleton-card', 'aria-hidden': 'true' },
      el('div', { class: 'skeleton-row' }, el('span', { class: 'skeleton skeleton-tile' }), el('div', { class: 'skeleton-stack' }, el('span', { class: 'skeleton skeleton-line w-45' }), el('span', { class: 'skeleton skeleton-line w-25' }))),
      el('span', { class: 'skeleton skeleton-line w-70' }),
      el('div', { class: 'skeleton-grid' }, el('div', { class: 'skeleton skeleton-block' }), el('div', { class: 'skeleton skeleton-block' }))
    );
  }

  function renderHistoryList() {
    const list = $('history-list');
    if (!list) return;
    clear(list);

    if (state.historyLoading && state.history.length === 0) {
      list.appendChild(historySkeleton());
      list.appendChild(historySkeleton());
      list.appendChild(historySkeleton());
      return;
    }

    if (state.history.length === 0) {
      if (state.errors.history) {
        list.appendChild(emptyState({
          iconName: 'xCircle',
          tone: 'danger',
          title: '暂时无法显示历史记录',
          message: '请点击上方“重试”，或稍后重新加载。',
        }));
      } else {
        list.appendChild(emptyState({
          iconName: 'clock',
          tone: 'neutral',
          title: '暂无历史记录',
          message: '扫描后，目录状态、来源记录与备注会显示在这里。',
        }));
      }
      return;
    }

    const records = filteredHistory();
    if (!records.length) {
      list.appendChild(emptyState({
        iconName: 'search',
        tone: 'neutral',
        title: '没有符合条件的记录',
        message: '请调整搜索关键词或筛选条件。',
        actions: [
          el(
            'button',
            { class: 'btn btn-secondary btn-sm', type: 'button', dataset: { action: 'clear-history-filters' } },
            icon('x', 'ico'),
            '清除筛选'
          ),
        ],
      }));
      return;
    }

    for (const record of records) list.appendChild(renderHistoryRecord(record));
  }

  function recordStat(label, value, className = '') {
    return el(
      'div',
      { class: `record-stat ${className}`.trim() },
      el('dt', { text: label }),
      el('dd', { text: value })
    );
  }

  function renderHistoryRecord(record) {
    const r = isObj(record) ? record : {};
    const src = isObj(r.source) ? r.source : {};
    const priority = isPriorityRecord(r);
    const ads = Array.isArray(r.last_ads) ? r.last_ads.filter((item) => item !== null && item !== undefined) : [];
    const hasId = r.id !== undefined && r.id !== null && r.id !== '';
    const headingId = uid('record-path');
    const pathText = hasText(r.path) ? String(r.path) : '（未提供路径）';
    const stateKey = hasText(r.last_state) ? String(r.last_state) : '';
    const stateLabel = hasText(r.state_label) ? String(r.state_label) : (STATE_LABELS[stateKey] || (stateKey || '—'));
    const decisionKey = hasText(r.last_decision) ? String(r.last_decision) : '';
    const decisionLabel = hasText(r.decision_label) ? String(r.decision_label) : (DECISION_LABELS[decisionKey] || (decisionKey || '未决定'));
    const evidence = hasText(src.evidence) ? String(src.evidence) : '';
    const notes = hasText(r.notes) ? String(r.notes) : '';
    const deletedCount = countOf(r.deletion_count);
    const recreatedCount = countOf(r.recreation_count);
    const lastDeleted = formatWhen(r.last_deleted_at);

    const copyBtn = el(
      'button',
      {
        class: 'icon-btn copy-btn',
        type: 'button',
        'aria-label': '复制路径',
        title: '复制路径',
        dataset: { action: 'copy-path', id: hasId ? String(r.id) : '' },
        disabled: !hasId || state.exited,
      },
      icon('copy', 'ico')
    );

    const editBtn = el(
      'button',
      {
        class: 'btn btn-secondary btn-sm',
        type: 'button',
        dataset: { action: 'annotate-history', id: hasId ? String(r.id) : '' },
        disabled: !hasId || state.exited || state.booting,
      },
      icon('pencil', 'ico'),
      '编辑来源与备注'
    );

    const pills = el(
      'div',
      { class: 'pill-row' },
      el('span', { class: `state-chip tone-${stateTone(stateKey)}` }, el('span', { class: 'chip-key', text: '当前状态' }), stateLabel),
      el('span', { class: `decision-chip tone-${decisionTone(decisionKey)}` }, el('span', { class: 'chip-key', text: '最近决定' }), decisionLabel),
      priority ? el('span', { class: 'priority-badge' }, icon('alert', 'ico ico-sm'), '重点提醒') : null,
      ads.length ? el('span', { class: 'tag tag-danger' }, icon('alert', 'ico ico-sm'), `含 ADS（${ads.length}）`) : null,
      hasText(r.volume_label) ? el('span', { class: 'pill volume-pill', text: `卷 ${r.volume_label}` }) : null
    );

    const header = el(
      'div',
      { class: 'record-head' },
      el(
        'div',
        { class: 'record-title-wrap' },
        el('span', { class: 'path-tile path-tile-sm', 'aria-hidden': 'true' }, icon('folder', 'ico')),
        el(
          'div',
          { class: 'record-title' },
          el('div', { class: 'cand-path-row' }, el('h3', { class: 'record-path', id: headingId, text: pathText }), copyBtn),
          pills
        )
      ),
      el('div', { class: 'record-actions' }, editBtn)
    );

    const priorityStrip = priority
      ? el(
          'div',
          { class: 'priority-strip' },
          icon('alert', 'ico ico-sm'),
          el('div', {}, el('strong', { text: '重点提醒' }), el('p', { text: priorityMessage(r) }))
        )
      : null;

    const sourceBlock = el(
      'div',
      { class: 'record-source' },
      el(
        'div',
        { class: 'field-label-row' },
        el('span', { class: 'field-label', text: '来源判断' }),
        el('span', { class: 'conf-caption', text: '置信度' }),
        confidenceBadge(src),
        src.kind === 'manual' ? el('span', { class: 'tag tag-neutral', text: '人工记录' }) : null
      ),
      el('p', { class: `source-name ${hasText(src.source) ? '' : 'is-empty'}`, text: hasText(src.source) ? String(src.source) : '未确定来源' }),
      evidence
        ? el('div', { class: 'quote-block' }, el('span', { class: 'quote-label', text: '来源依据' }), el('p', { class: 'quote-text', text: evidence }))
        : null,
      notes
        ? el('div', { class: 'quote-block quote-notes' }, el('span', { class: 'quote-label', text: '备注' }), el('p', { class: 'quote-text', text: notes }))
        : null,
      !evidence && !notes
        ? el('p', { class: 'muted-inline', text: '暂无来源依据与备注，可点击“编辑来源与备注”补充。' })
        : null,
      ads.length
        ? el(
            'div',
            { class: 'ads-inline' },
            el('span', { class: 'ads-inline-title', text: 'NTFS 数据流' }),
            el(
              'div',
              { class: 'ads-list' },
              ads.map((raw) => {
                const item = isObj(raw) ? raw : {};
                return el(
                  'span',
                  { class: 'ads-chip' },
                  el('span', { class: 'ads-name mono', text: hasText(item.name) ? String(item.name) : '未命名数据流' }),
                  el('span', { class: 'ads-size', text: formatBytes(item.size) })
                );
              })
            )
          )
        : null
    );

    const stats = el(
      'dl',
      { class: 'record-stats' },
      recordStat('删除次数', `${deletedCount} 次`, deletedCount > 0 ? 'is-strong' : ''),
      recordStat('重建次数', `${recreatedCount} 次`, recreatedCount > 0 ? 'is-strong' : ''),
      recordStat('最近检查', displayTime(r.last_checked_local, r.last_checked_at), 'span-2'),
      recordStat('首次发现', displayTime(r.first_seen_local, r.first_seen_at), 'span-2'),
      lastDeleted !== '—' ? recordStat('最近删除', lastDeleted, 'span-2') : null
    );

    return el(
      'article',
      {
        class: `card record ${priority ? 'is-priority' : ''}`.trim(),
        'aria-labelledby': headingId,
      },
      header,
      priorityStrip,
      el('div', { class: 'record-body' }, sourceBlock, el('div', { class: 'record-side' }, stats))
    );
  }

  /* ============================================================
   * 渲染 — 白名单
   * ============================================================ */

  function renderWhitelist() {
    renderWhitelistControls();
    renderWhitelistError();
    renderWhitelistMeta();
    renderWhitelistList();
  }

  function renderWhitelistControls() {
    const busy = state.whitelistBusy;
    const addBtn = $('whitelist-add-btn');
    const addLabel = $('whitelist-add-label');
    const input = $('whitelist-input');
    const locked = !!busy || state.exited || state.booting;
    if (addBtn) {
      addBtn.disabled = locked;
      addBtn.classList.toggle('is-busy', !!(busy && busy.type === 'add'));
    }
    if (addLabel) addLabel.textContent = busy && busy.type === 'add' ? '添加中…' : '添加';
    if (input) input.disabled = state.exited;
  }

  function renderWhitelistError() {
    const slot = $('whitelist-error-slot');
    if (!slot) return;
    clear(slot);
    if (!state.errors.whitelist) return;
    slot.appendChild(makeBanner({
      tone: 'danger',
      iconName: 'xCircle',
      title: '加载白名单失败',
      message: state.errors.whitelist,
      actions: [retryButton('whitelist')],
    }));
  }

  function renderWhitelistMeta() {
    const countNode = $('whitelist-count');
    if (countNode) {
      countNode.textContent = state.whitelistLoading && state.whitelist.length === 0 ? '…' : String(state.whitelist.length);
    }
    const fileNode = $('whitelist-file');
    if (fileNode) {
      const path = state.whitelistPath
        || (state.info && isObj(state.info.paths) && hasText(state.info.paths.whitelist) ? String(state.info.paths.whitelist) : '');
      fileNode.textContent = path || '—';
    }
  }

  function whitelistSkeleton() {
    return el(
      'div',
      { class: 'wl-item skeleton-item', 'aria-hidden': 'true' },
      el('span', { class: 'skeleton skeleton-dot' }),
      el('span', { class: 'skeleton skeleton-line w-60' })
    );
  }

  function renderWhitelistList() {
    const list = $('whitelist-list');
    if (!list) return;
    clear(list);

    if (state.whitelistLoading && state.whitelist.length === 0) {
      list.appendChild(whitelistSkeleton());
      list.appendChild(whitelistSkeleton());
      list.appendChild(whitelistSkeleton());
      return;
    }

    if (state.whitelist.length === 0) {
      if (state.errors.whitelist) {
        list.appendChild(emptyState({
          iconName: 'xCircle',
          tone: 'danger',
          title: '暂时无法显示白名单',
          message: '请点击上方“重试”，或稍后重新加载。',
        }));
      } else {
        list.appendChild(emptyState({
          iconName: 'shield',
          tone: 'neutral',
          title: '白名单为空',
          message: '添加完整路径、目录名或通配符后，匹配的目录会在扫描时被跳过。',
        }));
      }
      return;
    }

    state.whitelist.forEach((entry, index) => {
      const busy = state.whitelistBusy;
      const removingThis = !!(busy && busy.type === 'remove' && busy.value === entry);
      const removeBtn = el(
        'button',
        {
          class: `btn btn-ghost btn-sm wl-remove ${removingThis ? 'is-busy' : ''}`.trim(),
          type: 'button',
          dataset: { action: 'whitelist-remove', value: entry },
          disabled: !!busy || state.exited || state.booting,
          'aria-label': `移除白名单项 ${entry}`,
          title: '从白名单移除',
        },
        el('span', { class: 'btn-spinner', 'aria-hidden': 'true' }),
        icon('x', 'ico'),
        el('span', { text: removingThis ? '移除中…' : '移除' })
      );

      list.appendChild(el(
        'div',
        { class: 'wl-item' },
        el('span', { class: 'wl-item-index', 'aria-hidden': 'true', text: String(index + 1).padStart(2, '0') }),
        el('span', { class: 'wl-item-icon', 'aria-hidden': 'true' }, icon('shield', 'ico')),
        el('code', { class: 'wl-item-value', text: entry }),
        removeBtn
      ));
    });
  }

  /* ============================================================
   * 渲染 — 帮助
   * ============================================================ */

  function renderHelp() {
    const info = state.info;
    const paths = info && isObj(info.paths) ? info.paths : {};
    const dbPath = hasText(paths.db) ? String(paths.db) : '';
    const whitelistPath = hasText(paths.whitelist)
      ? String(paths.whitelist)
      : (state.whitelistPath || '');
    const dbNode = $('help-db-path');
    const wlNode = $('help-whitelist-path');
    const versionNode = $('help-version');
    if (dbNode) dbNode.textContent = dbPath || '—（尚未获取）';
    if (wlNode) wlNode.textContent = whitelistPath || '—（尚未获取）';
    if (versionNode) versionNode.textContent = info && hasText(info.version) ? String(info.version) : '—（尚未获取）';
  }

  /* ============================================================
   * 操作 — 扫描
   * ============================================================ */

  async function runScan({ mode = 'user', options } = {}) {
    if (state.exited || state.scanning || state.acting || state.booting) return;
    if (!hasScanPermission()) {
      if (mode === 'user') toast('扫描需要管理员权限（演示沙箱除外）。', 'error');
      return;
    }

    let body;
    if (options) body = normalizeScopeOptions(options);
    else if (mode === 'user') body = readScopeInputs();
    else if (state.options) body = { ...state.options };
    else body = normalizeScopeOptions(state.info && state.info.defaults);

    state.scanning = true;
    state.errors.scan = '';
    render();

    try {
      const payload = await apiPost('/api/scan', body);
      if (state.exited) return;
      if (!isObj(payload.scan)) {
        state.errors.scan = '服务未返回扫描结果，请重试。';
        return;
      }
      state.scan = payload.scan;
      state.errors.scan = '';
      const summary = summaryOf(state.scan);
      render();
      if (mode === 'user') {
        const extra = summary.errors > 0 ? `，${summary.errors} 项读取错误` : '';
        toast(
          `扫描完成：${summary.candidates} 个候选，${summary.alerts} 条提醒${extra}。`,
          summary.errors > 0 ? 'warning' : 'success'
        );
      }
    } catch (error) {
      if (state.exited) return;
      state.errors.scan = (error && error.message) || '扫描失败，请稍后重试。';
      if (error && error.payload) applyPayloadAux(error.payload);
      render();
      toast(state.errors.scan, 'error');
    } finally {
      if (!state.exited) {
        state.scanning = false;
        render();
      }
    }
  }

  /* ============================================================
   * 操作 — 保留 / 加入白名单
   * ============================================================ */

  async function decideCandidate(id, action) {
    if (state.exited || state.scanning || state.acting || state.booting) return;
    if (!hasScanPermission()) {
      toast('处理候选需要管理员权限（演示沙箱除外）。', 'error');
      return;
    }
    const candidate = findCandidate(id);
    if (!candidate) {
      toast('该候选已不在当前扫描结果中，请重新扫描。', 'warning');
      renderScan();
      return;
    }
    const normalizedAction = action === 'whitelist' ? 'whitelist' : 'keep';
    state.acting = { type: normalizedAction, id: candidate.directory_id };
    state.errors.scan = '';
    renderScan();

    try {
      const payload = await apiPost('/api/decision', {
        directory_id: candidate.directory_id,
        action: normalizedAction,
      });
      if (state.exited) return;
      state.acting = null;
      const hadScan = applyScanFromPayload(payload);
      toast(
        hasText(payload.message) ? String(payload.message) : (normalizedAction === 'whitelist' ? '已加入白名单。' : '已保留该目录。'),
        'success'
      );
      render();
      if (!hadScan && state.scan) await runScan({ mode: 'refresh', options: activeScopeOptions() });
      await refreshAuxiliary(['state', 'history', 'whitelist']);
      render();
    } catch (error) {
      if (state.exited) return;
      state.acting = null;
      if (error && error.payload) applyPayloadAux(error.payload);
      toast((error && error.message) || '操作失败，请稍后重试。', 'error');
      render();
    }
  }

  /* ============================================================
   * 操作 — 删除确认
   * ============================================================ */

  function showDeleteError(message) {
    const node = $('delete-error');
    if (!node) return;
    node.textContent = hasText(message) ? String(message) : '删除失败，请稍后重试。';
    node.hidden = false;
  }

  function hideDeleteError() {
    const node = $('delete-error');
    if (node) {
      node.hidden = true;
      node.textContent = '';
    }
  }

  function renderDeleteBlocks(reasons) {
    const list = $('delete-block-list');
    if (!list) return;
    clear(list);
    for (const reason of reasons) list.appendChild(el('li', { text: reason }));
  }

  function setDeleteBusy(busy) {
    state.deleteBusy = busy;
    const check = $('delete-check');
    const confirm = $('btn-delete-confirm');
    const label = $('delete-confirm-label');
    const cancel = $('delete-cancel');
    const close = $('delete-close');
    if (check) check.disabled = busy;
    if (confirm) {
      confirm.disabled = busy || !(check && check.checked);
      confirm.classList.toggle('is-busy', busy);
    }
    if (label) label.textContent = busy ? '正在删除…' : '确认删除';
    if (cancel) cancel.disabled = busy;
    if (close) close.disabled = busy;
  }

  function openDeleteFor(candidate) {
    if (state.exited || state.modal) return;
    const current = findCandidate(candidate && candidate.directory_id) || candidate;
    if (!current) {
      toast('该候选已不在当前扫描结果中，请重新扫描。', 'warning');
      renderScan();
      return;
    }
    const ev = evaluateDelete(current);
    if (!ev.allowed) {
      toast(`暂不可删除：${ev.reasons.join(' ')}`, 'error');
      renderScan();
      return;
    }

    state.deleteTarget = current;
    const src = ev.source;
    const pathNode = $('delete-path');
    if (pathNode) pathNode.textContent = hasText(current.path) ? String(current.path) : '（未提供路径）';
    const eventNode = $('delete-event');
    if (eventNode) {
      eventNode.textContent = hasText(current.event_label)
        ? String(current.event_label)
        : (hasText(current.event_kind) ? String(current.event_kind) : '—');
    }
    const sourceNode = $('delete-source');
    if (sourceNode) sourceNode.textContent = hasText(src.source) ? String(src.source) : '未确定来源';
    const confNode = $('delete-confidence');
    if (confNode) {
      clear(confNode);
      append(confNode, [confidenceBadge(src)]);
    }

    const adsBox = $('delete-ads');
    const adsList = $('delete-ads-list');
    if (adsList) clear(adsList);
    if (adsBox) adsBox.hidden = !ev.hasAds;
    if (adsList && ev.hasAds) {
      if (ev.ads.length) {
        for (const raw of ev.ads) {
          const item = isObj(raw) ? raw : {};
          adsList.appendChild(el(
            'span',
            { class: 'ads-chip' },
            el('span', { class: 'ads-name mono', text: hasText(item.name) ? String(item.name) : '未命名数据流' }),
            el('span', { class: 'ads-size', text: formatBytes(item.size) })
          ));
        }
      } else {
        adsList.appendChild(el('span', { class: 'ads-chip', text: '数量与名称未提供' }));
      }
    }

    const alertsBox = $('delete-alerts');
    const alertList = $('delete-alert-list');
    if (alertList) clear(alertList);
    const alerts = Array.isArray(current.alerts) ? current.alerts.filter((item) => item !== null && item !== undefined) : [];
    if (alertsBox) alertsBox.hidden = alerts.length === 0;
    if (alertList) {
      for (const raw of alerts) {
        const item = isObj(raw) ? raw : { message: str(raw) };
        const sev = severityInfo(item.severity);
        alertList.appendChild(el(
          'li',
          {},
          el('span', { class: `tag tag-${sev.tone}`, text: hasText(item.severity_label) ? String(item.severity_label) : sev.label }),
          el('span', { text: hasText(item.message) ? String(item.message) : '（无说明）' })
        ));
      }
    }

    const blocksBox = $('delete-blocks');
    if (blocksBox) blocksBox.hidden = ev.allowed;
    if (!ev.allowed) renderDeleteBlocks(ev.reasons);

    const check = $('delete-check');
    if (check) check.checked = false;
    hideDeleteError();

    openModal('delete');
    setDeleteBusy(false);
    const cancel = $('delete-cancel');
    if (cancel) {
      try {
        cancel.focus({ preventScroll: true });
      } catch (error) { /* 忽略 */ }
    }
  }

  function closeDelete() {
    if (state.deleteBusy) return;
    if (state.modal !== 'delete') return;
    closeModal('delete');
    state.deleteTarget = null;
  }

  async function confirmDelete() {
    if (state.deleteBusy || state.exited) return;
    const check = $('delete-check');
    if (!check || !check.checked) return;
    const target = state.deleteTarget;
    if (!target) {
      showDeleteError('没有待删除的目标，请关闭弹窗后重试。');
      return;
    }
    const current = findCandidate(target.directory_id);
    if (!current) {
      showDeleteError('该候选已不在当前扫描结果中，请关闭弹窗并重新扫描。');
      return;
    }
    const ev = evaluateDelete(current);
    if (!ev.allowed) {
      showDeleteError(`当前已不满足删除条件，本次未执行删除：${ev.reasons.join(' ')}`);
      return;
    }

    hideDeleteError();
    setDeleteBusy(true);

    try {
      const payload = await apiPost('/api/delete', { directory_id: current.directory_id, confirm: true });
      if (state.exited) return;
      state.deleteBusy = false;
      const hadScan = applyScanFromPayload(payload);
      state.deleteTarget = null;
      render();
      closeModal('delete');
      toast(hasText(payload.message) ? String(payload.message) : '已删除该空目录。', 'success');
      if (!hadScan && state.scan) await runScan({ mode: 'refresh', options: activeScopeOptions() });
      await refreshAuxiliary(['state', 'history']);
      render();
    } catch (error) {
      if (state.exited) return;
      const message = (error && error.message) || '删除失败，请稍后重试。';
      state.deleteBusy = false;
      if (error && error.payload) applyPayloadAux(error.payload);
      render();

      const still = findCandidate(target.directory_id);
      const now = still ? evaluateDelete(still) : { allowed: false, reasons: ['该候选已不在当前扫描结果中，请关闭弹窗并重新扫描。'] };
      if (!now.allowed) {
        if (check) check.checked = false;
        renderDeleteBlocks(now.reasons);
        const blocksBox = $('delete-blocks');
        if (blocksBox) blocksBox.hidden = false;
      }
      setDeleteBusy(false);
      showDeleteError(message);
      toast(message, 'error');
    }
  }

  /* ============================================================
   * 操作 — 来源与备注弹窗
   * ============================================================ */

  function annotationTargetFromCandidate(candidate) {
    const c = isObj(candidate) ? candidate : {};
    const src = isObj(c.source) ? c.source : {};
    const record = findHistoryRecord(c.directory_id);
    // 契约补充：候选自带当前 notes；字段缺失（旧后端）时回退到历史记录，避免误清空既有备注。
    let notes = '';
    if (typeof c.notes === 'string') notes = c.notes;
    else if (record && hasText(record.notes)) notes = String(record.notes);
    return {
      fromCandidate: true,
      directoryId: c.directory_id,
      path: hasText(c.path) ? String(c.path) : '',
      source: hasText(src.source) ? String(src.source) : '',
      confidence: normalizeConfidence(src.confidence),
      evidence: hasText(src.evidence) ? String(src.evidence) : '',
      notes,
    };
  }

  function annotationTargetFromHistory(record) {
    const r = isObj(record) ? record : {};
    const src = isObj(r.source) ? r.source : {};
    return {
      fromCandidate: false,
      directoryId: r.id,
      path: hasText(r.path) ? String(r.path) : '',
      source: hasText(src.source) ? String(src.source) : '',
      confidence: normalizeConfidence(src.confidence),
      evidence: hasText(src.evidence) ? String(src.evidence) : '',
      notes: hasText(r.notes) ? String(r.notes) : '',
    };
  }

  function setAnnotationError(message) {
    const node = $('annot-error');
    if (!node) return;
    if (hasText(message)) {
      node.textContent = String(message);
      node.hidden = false;
    } else {
      node.textContent = '';
      node.hidden = true;
    }
  }

  function setAnnotationBusy(busy) {
    state.annotating = busy;
    const modal = $('modal-annotation');
    if (modal) {
      for (const node of modal.querySelectorAll('input, select, textarea, button')) node.disabled = busy;
    }
    const submit = $('annot-submit');
    if (submit) submit.classList.toggle('is-busy', busy);
    const label = $('annot-submit-label');
    if (label) label.textContent = busy ? '保存中…' : '保存';
    const form = $('annot-form');
    if (form) form.setAttribute('aria-busy', busy ? 'true' : 'false');
  }

  function openAnnotation(target) {
    if (!target || state.exited || state.modal) return;
    state.annotationTarget = target;
    const pathNode = $('annot-path');
    if (pathNode) pathNode.textContent = target.path || '（未提供路径）';
    const source = $('annot-source');
    if (source) source.value = target.source || '';
    const confidence = $('annot-confidence');
    if (confidence) confidence.value = normalizeConfidence(target.confidence);
    const evidence = $('annot-evidence');
    if (evidence) evidence.value = target.evidence || '';
    const notes = $('annot-notes');
    if (notes) notes.value = target.notes || '';
    setAnnotationError('');
    setAnnotationBusy(false);
    openModal('annotation');
    if (source) {
      try {
        source.focus({ preventScroll: true });
        const end = source.value.length;
        source.setSelectionRange(end, end);
      } catch (error) { /* 忽略 */ }
    }
  }

  function closeAnnotation() {
    if (state.annotating) return;
    if (state.modal !== 'annotation') return;
    closeModal('annotation');
    state.annotationTarget = null;
  }

  function focusAfterAnnotation(target, fromCandidate) {
    if (!target || state.exited) return;
    const scope = fromCandidate ? $('candidates-slot') : $('history-list');
    if (!scope) return;
    const selector = fromCandidate ? '[data-action="annotate-candidate"]' : '[data-action="annotate-history"]';
    const match = Array.from(scope.querySelectorAll(selector))
      .find((btn) => sameId(btn.dataset.id, target.directoryId));
    if (match && !match.disabled) {
      try {
        match.focus({ preventScroll: true });
      } catch (error) { /* 忽略 */ }
    }
  }

  async function saveAnnotation(event) {
    if (event) event.preventDefault();
    if (state.annotating || state.exited) return;
    const target = state.annotationTarget;
    if (!target || target.directoryId === undefined || target.directoryId === null || target.directoryId === '') {
      setAnnotationError('缺少目录编号，无法保存。');
      return;
    }

    const body = {
      directory_id: target.directoryId,
      source: str($('annot-source') && $('annot-source').value).trim(),
      confidence: normalizeConfidence($('annot-confidence') && $('annot-confidence').value),
      evidence: str($('annot-evidence') && $('annot-evidence').value).trim(),
      notes: str($('annot-notes') && $('annot-notes').value).trim(),
    };

    setAnnotationError('');
    setAnnotationBusy(true);

    try {
      const payload = await apiPost('/api/annotate', body);
      if (state.exited) return;

      const record = isObj(payload.record) && payload.record.id !== undefined && payload.record.id !== null ? payload.record : null;
      if (record) upsertHistory(record);
      const scanReturned = isObj(payload.scan);
      if (scanReturned) state.scan = payload.scan;

      const candidate = findCandidate(target.directoryId);
      if (!scanReturned && candidate) {
        const savedSource = record && isObj(record.source)
          ? record.source
          : { source: body.source, confidence: body.confidence, evidence: body.evidence };
        candidate.source = { ...(isObj(candidate.source) ? candidate.source : {}), ...savedSource };
        candidate.notes = body.notes;
      }

      state.annotating = false;
      setAnnotationBusy(false);
      closeModal('annotation');
      state.annotationTarget = null;
      toast(hasText(payload.message) ? String(payload.message) : '来源与备注已保存。', 'success');
      render();
      if (!record) await refreshAuxiliary(['history']);

      // 契约允许 scan 为 null：若更新的目录仍在当前扫描中，重新执行一次只读扫描，
      // 让删除资格与 delete_block_reasons 由服务端重新计算，避免界面停留在旧状态。
      if (!scanReturned && candidate && state.scan && hasScanPermission() && !state.exited) {
        render();
        await runScan({ mode: 'refresh', options: activeScopeOptions() });
      }
      render();
      if (!state.exited) focusAfterAnnotation(target, !!target.fromCandidate);
    } catch (error) {
      if (state.exited) return;
      if (error && error.payload) {
        applyPayloadAux(error.payload);
        render();
      }
      const message = (error && error.message) || '保存失败，请稍后重试。';
      setAnnotationError(message);
      toast(message, 'error');
    } finally {
      if (!state.exited && state.annotating) {
        state.annotating = false;
        setAnnotationBusy(false);
      }
    }
  }

  /* ============================================================
   * 操作 — 白名单
   * ============================================================ */

  async function addWhitelistEntry(event) {
    if (event) event.preventDefault();
    if (state.whitelistBusy || state.exited || state.booting) return;
    const input = $('whitelist-input');
    if (!input) return;
    const value = input.value.trim();
    if (!value) {
      toast('请输入要加入白名单的完整路径、目录名或通配符。', 'warning');
      input.focus();
      return;
    }
    state.whitelistBusy = { type: 'add', value };
    renderWhitelist();
    try {
      const payload = await apiPost('/api/whitelist/add', { value });
      if (state.exited) return;
      state.whitelistBusy = null;
      if (Array.isArray(payload.entries)) state.whitelist = payload.entries.map((item) => str(item)).filter((item) => item !== '');
      else await loadWhitelist();
      input.value = '';
      toast(hasText(payload.message) ? String(payload.message) : '已加入白名单。', 'success');
      render();
      await refreshAuxiliary(['state']);
      input.focus();
    } catch (error) {
      if (state.exited) return;
      state.whitelistBusy = null;
      render();
      toast((error && error.message) || '加入白名单失败，请稍后重试。', 'error');
      input.focus();
    }
  }

  async function removeWhitelistEntry(value) {
    if (state.whitelistBusy || state.exited || state.booting) return;
    const entry = str(value);
    if (!entry) return;
    state.whitelistBusy = { type: 'remove', value: entry };
    renderWhitelist();
    try {
      const payload = await apiPost('/api/whitelist/remove', { value: entry });
      if (state.exited) return;
      state.whitelistBusy = null;
      if (Array.isArray(payload.entries)) state.whitelist = payload.entries.map((item) => str(item)).filter((item) => item !== '');
      else await loadWhitelist();
      toast(hasText(payload.message) ? String(payload.message) : '已从白名单移除。', 'success');
      render();
      await refreshAuxiliary(['state']);
    } catch (error) {
      if (state.exited) return;
      state.whitelistBusy = null;
      render();
      toast((error && error.message) || '移除白名单失败，请稍后重试。', 'error');
    }
  }

  /* ============================================================
   * 操作 — 退出程序
   * ============================================================ */

  function openExitModal() {
    if (state.exited || state.exitBusy || state.booting || state.modal) return;
    hideExitError();
    openModal('exit');
    const cancel = $('exit-cancel');
    if (cancel) {
      try {
        cancel.focus({ preventScroll: true });
      } catch (error) { /* 忽略 */ }
    }
  }

  function hideExitError() {
    const node = $('exit-error');
    if (node) {
      node.hidden = true;
      node.textContent = '';
    }
  }

  function showExitError(message) {
    const node = $('exit-error');
    if (!node) return;
    node.textContent = hasText(message) ? String(message) : '退出失败，请稍后重试。';
    node.hidden = false;
  }

  function closeExit() {
    if (state.exitBusy || state.modal !== 'exit') return;
    closeModal('exit');
  }

  function finishExit({ title, text, sub }) {
    state.exited = true;
    state.exitBusy = false;
    state.scanning = false;
    state.acting = null;

    if (state.modal) closeModal(state.modal);
    const screen = $('exit-screen');
    if (!screen) return;
    const titleNode = $('exit-screen-title');
    const textNode = $('exit-screen-text');
    const subNode = $('exit-screen-sub');
    if (titleNode) titleNode.textContent = title;
    if (textNode) textNode.textContent = text;
    if (subNode) {
      subNode.textContent = sub || '';
      subNode.hidden = !sub;
    }
    screen.hidden = false;
    screen.setAttribute('tabindex', '-1');
    const app = $('app');
    if (app) app.inert = true;
    document.body.classList.add('modal-open');
    try {
      screen.focus({ preventScroll: true });
    } catch (error) { /* 忽略 */ }
  }

  async function confirmExit() {
    if (state.exitBusy || state.exited || state.modal !== 'exit') return;
    state.exitBusy = true;
    hideExitError();
    const confirm = $('exit-confirm');
    const cancel = $('exit-cancel');
    const close = $('exit-close');
    const label = $('exit-confirm-label');
    if (confirm) {
      confirm.disabled = true;
      confirm.classList.add('is-busy');
    }
    if (label) label.textContent = '正在退出…';
    if (cancel) cancel.disabled = true;
    if (close) close.disabled = true;
    renderHeader();

    try {
      const payload = await apiPost('/api/shutdown', {});
      if (state.exited) return;
      finishExit({
        title: '程序已退出',
        text: '已退出，可以关闭页面。',
        sub: hasText(payload.message) ? String(payload.message) : '本地服务已停止，历史记录与白名单仍保留在本机。',
      });
    } catch (error) {
      if (state.exited) return;
      state.exitBusy = false;
      if (confirm) {
        confirm.disabled = false;
        confirm.classList.remove('is-busy');
      }
      if (label) label.textContent = '确认退出';
      if (cancel) cancel.disabled = false;
      if (close) close.disabled = false;
      renderHeader();

      if (error && error.status === 0) {
        // 服务端可能已停止并断开连接：如实提示，不谎报“已退出”。
        closeModal('exit');
        finishExit({
          title: '退出请求已发送',
          text: '连接已断开，程序可能已经退出。',
          sub: '如果程序已停止，可以关闭页面；否则请稍后重试。',
        });
        return;
      }
      const message = (error && error.message) || '退出失败，请稍后重试。';
      showExitError(message);
      toast(message, 'error');
    }
  }

  /* ============================================================
   * 其他操作
   * ============================================================ */

  async function copyPath(path) {
    const text = str(path);
    if (!text) {
      toast('没有可复制的路径。', 'warning');
      return;
    }
    let ok = false;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function' && window.isSecureContext !== false) {
        await navigator.clipboard.writeText(text);
        ok = true;
      }
    } catch (error) {
      ok = false;
    }
    if (!ok) {
      try {
        const area = document.createElement('textarea');
        area.value = text;
        area.setAttribute('readonly', '');
        area.className = 'sr-only';
        document.body.appendChild(area);
        area.select();
        ok = document.execCommand('copy');
        area.remove();
      } catch (error) {
        ok = false;
      }
    }
    if (ok) toast('路径已复制。', 'success');
    else toast('复制失败，请手动选择路径复制。', 'error');
  }

  async function retry(kind) {
    if (state.exited) return;
    if (kind === 'init') {
      await boot();
    } else if (kind === 'scan') {
      await runScan({ mode: 'user' });
    } else if (kind === 'history') {
      try {
        await loadHistory({ showLoading: true });
        toast('历史记录已重新加载。', 'success');
      } catch (error) {
        toast((error && error.message) || '加载历史记录失败。', 'error');
      }
    } else if (kind === 'whitelist') {
      try {
        await loadWhitelist({ showLoading: true });
        toast('白名单已重新加载。', 'success');
      } catch (error) {
        toast((error && error.message) || '加载白名单失败。', 'error');
      }
    }
  }

  /* ============================================================
   * 事件
   * ============================================================ */

  function onCandidateClick(event) {
    const target = event.target instanceof Element ? event.target.closest('[data-action]') : null;
    if (!target) return;
    const action = target.dataset.action || '';
    const id = target.dataset.id || '';

    if (action === 'copy-path') {
      const candidate = findCandidate(id);
      if (candidate) copyPath(candidate.path);
      else toast('该候选已不在当前扫描结果中。', 'warning');
      return;
    }
    if (action === 'annotate-candidate') {
      const candidate = findCandidate(id);
      if (!candidate) {
        toast('该候选已不在当前扫描结果中。', 'warning');
        renderScan();
        return;
      }
      openAnnotation(annotationTargetFromCandidate(candidate));
      return;
    }
    if (action === 'keep-candidate') {
      decideCandidate(id, 'keep');
      return;
    }
    if (action === 'whitelist-candidate') {
      decideCandidate(id, 'whitelist');
      return;
    }
    if (action === 'delete-candidate') {
      const candidate = findCandidate(id);
      if (!candidate) {
        toast('该候选已不在当前扫描结果中。', 'warning');
        renderScan();
        return;
      }
      openDeleteFor(candidate);
    }
  }

  function onHistoryListClick(event) {
    const target = event.target instanceof Element ? event.target.closest('[data-action]') : null;
    if (!target) return;
    const action = target.dataset.action || '';
    const id = target.dataset.id || '';

    if (action === 'annotate-history') {
      const record = findHistoryRecord(id);
      if (!record) {
        toast('该历史记录已不存在，请稍后重试。', 'warning');
        return;
      }
      openAnnotation(annotationTargetFromHistory(record));
      return;
    }
    if (action === 'copy-path') {
      const record = findHistoryRecord(id);
      if (record) copyPath(record.path);
      else toast('该历史记录已不存在。', 'warning');
      return;
    }
    if (action === 'clear-history-filters') {
      state.historySearch = '';
      state.historyFilter = 'all';
      const input = $('history-search');
      if (input) input.value = '';
      renderHistory();
      if (input) {
        try {
          input.focus();
        } catch (error) { /* 忽略 */ }
      }
    }
  }

  function onWhitelistClick(event) {
    const target = event.target instanceof Element ? event.target.closest('[data-action="whitelist-remove"]') : null;
    if (!target) return;
    removeWhitelistEntry(target.dataset.value || '');
  }

  function onTabsKeydown(event) {
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    const current = TABS.indexOf(state.activeTab);
    let next = current < 0 ? 0 : current;
    if (event.key === 'ArrowLeft') next = (current - 1 + TABS.length) % TABS.length;
    else if (event.key === 'ArrowRight') next = (current + 1) % TABS.length;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = TABS.length - 1;
    switchTab(TABS[next]);
    const btn = document.querySelector(`.tab[data-tab="${TABS[next]}"]`);
    if (btn) btn.focus();
  }

  function bindEvents() {
    for (const btn of document.querySelectorAll('.tab[data-tab]')) {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    }
    const tabList = document.querySelector('.tabs-inner');
    if (tabList) tabList.addEventListener('keydown', onTabsKeydown);
    window.addEventListener('hashchange', () => {
      const tab = location.hash.replace(/^#/, '');
      if (TABS.includes(tab) && tab !== state.activeTab) switchTab(tab, { updateHash: false });
    });

    for (const [key, id] of SCOPE_FIELDS) {
      const input = $(id);
      if (input) {
        input.addEventListener('change', () => {
          if (!state.options) state.options = normalizeScopeOptions(null);
          state.options[key] = input.checked;
        });
      }
    }

    const scanBtn = $('btn-scan');
    if (scanBtn) scanBtn.addEventListener('click', () => runScan({ mode: 'user' }));

    const candidatesSlot = $('candidates-slot');
    if (candidatesSlot) candidatesSlot.addEventListener('click', onCandidateClick);

    const search = $('history-search');
    if (search) {
      search.addEventListener('input', () => {
        state.historySearch = search.value;
        renderHistory();
      });
    }
    const clearSearch = $('history-clear');
    if (clearSearch) {
      clearSearch.addEventListener('click', () => {
        state.historySearch = '';
        if (search) {
          search.value = '';
          search.focus();
        }
        renderHistory();
      });
    }
    const filters = $('history-filters');
    if (filters) {
      filters.addEventListener('click', (event) => {
        const btn = event.target instanceof Element ? event.target.closest('.filter-pill[data-filter]') : null;
        if (!btn) return;
        const filter = btn.dataset.filter || '';
        if (!Object.prototype.hasOwnProperty.call(HISTORY_FILTERS, filter)) return;
        state.historyFilter = filter;
        renderHistory();
      });
    }
    const historyList = $('history-list');
    if (historyList) historyList.addEventListener('click', onHistoryListClick);

    const whitelistForm = $('whitelist-form');
    if (whitelistForm) whitelistForm.addEventListener('submit', addWhitelistEntry);
    const whitelistList = $('whitelist-list');
    if (whitelistList) whitelistList.addEventListener('click', onWhitelistClick);

    const exitBtn = $('btn-exit');
    if (exitBtn) exitBtn.addEventListener('click', openExitModal);

    const annotForm = $('annot-form');
    if (annotForm) annotForm.addEventListener('submit', saveAnnotation);
    const annotCancel = $('annot-cancel');
    if (annotCancel) annotCancel.addEventListener('click', closeAnnotation);
    const annotClose = $('annot-close');
    if (annotClose) annotClose.addEventListener('click', closeAnnotation);

    const deleteCheck = $('delete-check');
    if (deleteCheck) {
      deleteCheck.addEventListener('change', () => {
        const confirm = $('btn-delete-confirm');
        if (confirm) confirm.disabled = state.deleteBusy || !deleteCheck.checked;
        if (deleteCheck.checked) hideDeleteError();
      });
    }
    const deleteConfirm = $('btn-delete-confirm');
    if (deleteConfirm) deleteConfirm.addEventListener('click', confirmDelete);
    const deleteCancel = $('delete-cancel');
    if (deleteCancel) deleteCancel.addEventListener('click', closeDelete);
    const deleteClose = $('delete-close');
    if (deleteClose) deleteClose.addEventListener('click', closeDelete);

    const exitConfirm = $('exit-confirm');
    if (exitConfirm) exitConfirm.addEventListener('click', confirmExit);
    const exitCancel = $('exit-cancel');
    if (exitCancel) exitCancel.addEventListener('click', closeExit);
    const exitClose = $('exit-close');
    if (exitClose) exitClose.addEventListener('click', closeExit);

    for (const [name, id] of Object.entries(MODAL_LAYERS)) {
      const layer = $(id);
      if (layer) {
        layer.addEventListener('click', (event) => {
          if (event.target === layer) closeModalByName(name);
        });
      }
    }

    document.addEventListener('click', (event) => {
      const target = event.target instanceof Element ? event.target.closest('[data-retry]') : null;
      if (!target) return;
      const kind = target.getAttribute('data-retry');
      if (kind) retry(kind);
    });

    document.addEventListener('keydown', onGlobalKeydown);
  }

  /* ============================================================
   * 启动
   * ============================================================ */

  function init() {
    const hashTab = location.hash.replace(/^#/, '');
    state.activeTab = TABS.includes(hashTab) ? hashTab : 'scan';
    bindEvents();
    updateTabSelection();
    render();
    boot();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
