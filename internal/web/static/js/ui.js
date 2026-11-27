// CloudDock Safe DOM Kit — strictly document.createElement + textContent, zero unsafe HTML parsing.

const SVG_NS = 'http://www.w3.org/2000/svg';

export function clear(node) {
  if (node) {
    node.replaceChildren();
  }
}

export function el(tag, opts, ...children) {
  const node = document.createElement(tag);
  if (opts && typeof opts === 'object') {
    for (const [key, val] of Object.entries(opts)) {
      if (val === undefined || val === null || val === false) {
        continue;
      }
      if (key === 'className' || key === 'class') {
        node.className = String(val);
      } else if (key === 'text') {
        node.textContent = String(val);
      } else if (key === 'dataset' && typeof val === 'object') {
        for (const [dk, dv] of Object.entries(val)) {
          if (dv !== undefined && dv !== null) {
            node.dataset[dk] = String(dv);
          }
        }
      } else if (key === 'on' && typeof val === 'object') {
        for (const [ev, handler] of Object.entries(val)) {
          if (typeof handler === 'function') {
            node.addEventListener(ev, handler);
          }
        }
      } else if (key === 'attrs' && typeof val === 'object') {
        for (const [ak, av] of Object.entries(val)) {
          if (av !== undefined && av !== null && av !== false) {
            node.setAttribute(ak, av === true ? '' : String(av));
          }
        }
      } else if (key === 'ariaLabel') {
        node.setAttribute('aria-label', String(val));
      } else if (
        key === 'checked' ||
        key === 'disabled' ||
        key === 'selected' ||
        key === 'required' ||
        key === 'readOnly' ||
        key === 'multiple'
      ) {
        node[key] = Boolean(val);
      } else if (key === 'value' || key === 'type' || key === 'name' || key === 'id' || key === 'placeholder' || key === 'title' || key === 'href' || key === 'role' || key === 'min' || key === 'max' || key === 'step' || key === 'rows' || key === 'htmlFor' || key === 'colSpan') {
        node[key] = val;
      } else {
        node.setAttribute(key, String(val));
      }
    }
  }

  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) {
      continue;
    }
    if (child instanceof Node) {
      node.appendChild(child);
    } else {
      node.appendChild(document.createTextNode(String(child)));
    }
  }
  return node;
}

const ICONS = {
  dashboard: [
    ['rect', { x: '3', y: '3', width: '7', height: '9', rx: '1.5' }],
    ['rect', { x: '14', y: '3', width: '7', height: '5', rx: '1.5' }],
    ['rect', { x: '14', y: '12', width: '7', height: '9', rx: '1.5' }],
    ['rect', { x: '3', y: '16', width: '7', height: '5', rx: '1.5' }],
  ],
  folder: [
    ['path', { d: 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z' }],
  ],
  cloud: [
    ['path', { d: 'M6.5 19h11a4.5 4.5 0 0 0 .9-8.91A6 6 0 0 0 6.8 8.3 4.5 4.5 0 0 0 6.5 19Z' }],
  ],
  jobs: [
    ['circle', { cx: '12', cy: '12', r: '9' }],
    ['path', { d: 'M12 7v5l3 2' }],
  ],
  diff: [
    ['path', { d: 'M8 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h3' }],
    ['path', { d: 'M16 3h3a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-3' }],
    ['path', { d: 'M12 3v18' }],
  ],
  dedup: [
    ['rect', { x: '8', y: '8', width: '12', height: '12', rx: '2' }],
    ['path', { d: 'M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2' }],
  ],
  shield: [
    ['path', { d: 'M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6l7-3Z' }],
    ['path', { d: 'M9 12l2 2 4-4' }],
  ],
  sun: [
    ['circle', { cx: '12', cy: '12', r: '4' }],
    ['path', { d: 'M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41' }],
  ],
  moon: [
    ['path', { d: 'M20 14.5A8.5 8.5 0 1 1 9.5 4 6.5 6.5 0 0 0 20 14.5Z' }],
  ],
  plus: [
    ['path', { d: 'M12 5v14M5 12h14' }],
  ],
  refresh: [
    ['path', { d: 'M20 12a8 8 0 1 1-2.34-5.66L20 8.5' }],
    ['path', { d: 'M20 4v4.5h-4.5' }],
  ],
  play: [
    ['polygon', { points: '6 4 20 12 6 20 6 4' }],
  ],
  eye: [
    ['path', { d: 'M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z' }],
    ['circle', { cx: '12', cy: '12', r: '3' }],
  ],
  trash: [
    ['path', { d: 'M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14M10 11v6M14 11v6' }],
  ],
  edit: [
    ['path', { d: 'M12 20h9' }],
    ['path', { d: 'M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5Z' }],
  ],
  check: [
    ['path', { d: 'M20 6L9 17l-5-5' }],
  ],
  x: [
    ['path', { d: 'M18 6L6 18M6 6l12 12' }],
  ],
  chevronRight: [
    ['path', { d: 'M9 6l6 6-6 6' }],
  ],
  chevronDown: [
    ['path', { d: 'M6 9l6 6 6-6' }],
  ],
  hardDrive: [
    ['rect', { x: '3', y: '13', width: '18', height: '7', rx: '2' }],
    ['path', { d: 'M5.5 13L8 5h8l2.5 8M7 16.5h.01M10 16.5h.01' }],
  ],
  server: [
    ['rect', { x: '3', y: '4', width: '18', height: '6', rx: '1.5' }],
    ['rect', { x: '3', y: '14', width: '18', height: '6', rx: '1.5' }],
    ['path', { d: 'M7 7h.01M7 17h.01' }],
  ],
  lock: [
    ['rect', { x: '5', y: '11', width: '14', height: '10', rx: '2' }],
    ['path', { d: 'M8 11V7a4 4 0 0 1 8 0v4' }],
  ],
  alert: [
    ['path', { d: 'M12 3L2 20h20L12 3Z' }],
    ['path', { d: 'M12 9v5M12 17h.01' }],
  ],
  download: [
    ['path', { d: 'M12 3v12M7 10l5 5 5-5M4 20h16' }],
  ],
  upload: [
    ['path', { d: 'M12 15V3M7 8l5-5 5 5M4 20h16' }],
  ],
  copy: [
    ['rect', { x: '9', y: '9', width: '12', height: '12', rx: '2' }],
    ['path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' }],
  ],
  menu: [
    ['path', { d: 'M4 6h16M4 12h16M4 18h16' }],
  ],
  key: [
    ['circle', { cx: '7.5', cy: '15.5', r: '4.5' }],
    ['path', { d: 'M10.7 12.3L20 3M16 7l3 3M19 4l2 2' }],
  ],
  search: [
    ['circle', { cx: '11', cy: '11', r: '7' }],
    ['path', { d: 'M20 20l-3.5-3.5' }],
  ],
  file: [
    ['path', { d: 'M6 3h8l5 5v13a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1Z' }],
    ['path', { d: 'M14 3v5h5' }],
  ],
  fanout: [
    ['circle', { cx: '5', cy: '12', r: '2.5' }],
    ['circle', { cx: '19', cy: '6', r: '2.5' }],
    ['circle', { cx: '19', cy: '12', r: '2.5' }],
    ['circle', { cx: '19', cy: '18', r: '2.5' }],
    ['path', { d: 'M7.5 11.2L16.5 6.8M7.5 12h9M7.5 12.8l9 4.4' }],
  ],
  history: [
    ['path', { d: 'M3 12a9 9 0 1 0 3-6.7L3 8' }],
    ['path', { d: 'M3 3v5h5' }],
    ['path', { d: 'M12 7v5l3 2' }],
  ],
  layers: [
    ['polygon', { points: '12 2 2 7 12 12 22 7 12 2' }],
    ['polyline', { points: '2 17 12 22 22 17' }],
    ['polyline', { points: '2 12 12 17 22 12' }],
  ],
  archive: [
    ['rect', { x: '3', y: '4', width: '18', height: '4', rx: '1' }],
    ['path', { d: 'M5 8v11a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8' }],
    ['path', { d: 'M10 12h4' }],
  ],
  globe: [
    ['circle', { cx: '12', cy: '12', r: '9' }],
    ['path', { d: 'M3 12h18' }],
    ['path', { d: 'M12 3a13 13 0 0 1 0 18M12 3a13 13 0 0 0 0 18' }],
  ],
  heart: [
    ['path', { d: 'M19 14c1.49-1.46 3-3.21 3-5.5A5.5 5.5 0 0 0 16.5 3c-1.76 0-3 .5-4.5 2-1.5-1.5-2.74-2-4.5-2A5.5 5.5 0 0 0 2 8.5c0 2.3 1.5 4.05 3 5.5l7 7Z' }],
  ],
  send: [
    ['path', { d: 'M22 2L11 13' }],
    ['polygon', { points: '22 2 15 22 11 13 2 9 22 2' }],
  ],
  flag: [
    ['path', { d: 'M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z' }],
    ['line', { x1: '4', y1: '22', x2: '4', y2: '15' }],
  ],
  external: [
    ['path', { d: 'M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6' }],
    ['polyline', { points: '15 3 21 3 21 9' }],
    ['line', { x1: '10', y1: '14', x2: '21', y2: '3' }],
  ],
};

export function icon(name, sizeClass = '') {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('class', sizeClass ? `cd-icon ${sizeClass}` : 'cd-icon');

  const shapes = ICONS[name] || ICONS.cloud;
  for (const [shapeTag, attrs] of shapes) {
    const s = document.createElementNS(SVG_NS, shapeTag);
    for (const [k, v] of Object.entries(attrs)) {
      s.setAttribute(k, v);
    }
    svg.appendChild(s);
  }
  return svg;
}

export function badge(text, tone = '') {
  const cls = tone ? `badge badge-${tone}` : 'badge';
  return el('span', { className: cls, text });
}

export function progressBar(value, max = 100, tone = '') {
  const safeMax = max > 0 ? max : 100;
  const safeVal = Math.max(0, Math.min(safeMax, Number(value) || 0));
  const cls = tone ? `cd-progress cd-progress-${tone}` : 'cd-progress';
  const p = el('progress', { className: cls });
  p.max = safeMax;
  p.value = safeVal;
  return p;
}

export function loadingState(text = 'Загрузка…') {
  return el('div', { className: 'loading-state' }, el('span', { className: 'spinner' }), el('span', { text }));
}

export function emptyState(iconName, title, subtitle, actionNode) {
  return el(
    'div',
    { className: 'empty-state' },
    icon(iconName, 'cd-icon-lg'),
    el('strong', { text: title }),
    subtitle ? el('span', { className: 'text-secondary', text: subtitle }) : null,
    actionNode || null,
  );
}

// Formatting helpers (Russian locale)
export function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n < 0) {
    return '—';
  }
  if (n === 0) {
    return '0 Б';
  }
  const units = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ', 'ПБ'];
  let idx = 0;
  let val = n;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  const digits = idx === 0 ? 0 : val >= 100 ? 0 : val >= 10 ? 1 : 2;
  return `${val.toFixed(digits)} ${units[idx]}`;
}

export function formatSpeed(bps) {
  const n = Number(bps);
  if (!Number.isFinite(n) || n <= 0) {
    return '0 Б/с';
  }
  return `${formatBytes(n)}/с`;
}

export function formatDuration(seconds) {
  const s = Math.max(0, Math.round(Number(seconds) || 0));
  if (s < 60) {
    return `${s} сек`;
  }
  const m = Math.floor(s / 60);
  const remS = s % 60;
  if (m < 60) {
    return `${m} мин ${remS} сек`;
  }
  const h = Math.floor(m / 60);
  const remM = m % 60;
  return `${h} ч ${remM} мин`;
}

export function isZeroTime(iso) {
  if (!iso) {
    return true;
  }
  if (typeof iso === 'string' && iso.startsWith('0001-')) {
    return true;
  }
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) || d.getUTCFullYear() <= 1;
}

export function formatDateTime(iso) {
  if (isZeroTime(iso)) {
    return '—';
  }
  try {
    return new Date(iso).toLocaleString('ru-RU', {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch (_) {
    return String(iso);
  }
}

export function providerLabel(kind) {
  const map = {
    local: 'Локальный диск / папка',
    webdav: 'WebDAV (Яндекс / Mail.ru / Nextcloud / NAS)',
    ftp: 'FTP (открытый)',
    ftps: 'FTPS (FTP over TLS)',
    sftp: 'SFTP (SSH)',
    smb: 'SMB / CIFS (Windows / Synology / Keenetic)',
    s3: 'S3-совместимое хранилище',
    yadisk: 'Яндекс.Диск REST API',
    gdrive: 'Google Drive',
    dropbox: 'Dropbox',
    onedrive: 'Microsoft OneDrive',
    mega: 'MEGA.nz (E2EE)',
    b2: 'Backblaze B2 (Native API)',
    pcloud: 'pCloud (EU / US)',
    box: 'Box',
    azureblob: 'Microsoft Azure Blob Storage',
    gcs: 'Google Cloud Storage (GCS)',
    seafile: 'Seafile (Self-Hosted NAS)',
    koofr: 'Koofr',
    swift: 'OpenStack Swift (Selectel / OVH / Rackspace)',
    hidrive: 'STRATO HiDrive (REST API)',
    opendrive: 'OpenDrive (Cloud Storage)',
    http: 'HTTP / HTTPS Зеркало (только чтение)',
    union: 'Мульти-облачный пул (Union Pool)',
    compress: 'Zstd-сжатие на лету (Compress Container)',
    crypt: 'E2EE Шифрованный контейнер (Crypt)',
  };
  return map[kind] || kind || 'Неизвестно';
}

export function syncModeLabel(mode) {
  const map = {
    two_way: 'Двусторонняя (two_way)',
    mirror_up: 'Зеркало в облако (mirror_up)',
    mirror_down: 'Зеркало на ПК (mirror_down)',
    backup_append: 'Бэкап без удаления (backup_append)',
  };
  return map[mode] || mode || '—';
}

export function conflictPolicyLabel(policy) {
  const map = {
    keep_both: 'Сохранить обе копии',
    newest_wins: 'Побеждает новейший',
    local_wins: 'Побеждает локальный',
    remote_wins: 'Побеждает облачный',
    manual: 'Решать вручную',
  };
  return map[policy] || policy || '—';
}

export function jobTypeLabel(type) {
  const map = {
    sync: 'Синхронизация',
    index: 'Индексация хранилища',
    diff_apply: 'Применение сравнения',
    pinned_sync: 'Синхронизация папки ПК',
    cloud_sync: 'Синхронизация хранилищ',
    archive_pull: 'Архивация облаков на ПК',
    fanout_replicate: 'Репликация 3-2-1 (Fan-Out)',
    replicate: 'Репликация 3-2-1',
  };
  return map[String(type || '').toLowerCase()] || type || 'Задание';
}

export function endpointStatusLabel(ep) {
  if (!ep) {
    return 'Готово';
  }
  if (ep.last_error) {
    return 'Ошибка';
  }
  const map = {
    online: 'В сети',
    ok: 'Подключено',
    connected: 'Подключено',
    ready: 'Готово',
    degraded: 'Частично',
    error: 'Ошибка',
  };
  const key = String(ep.status || '').toLowerCase();
  return map[key] || ep.status || 'Готово';
}

export function translatePlanReason(reason) {
  const raw = String(reason || '').trim();
  if (!raw) {
    return '';
  }
  const map = {
    'created on local': 'новый файл на ПК',
    'created on remote': 'новый файл в облаке',
    'modified on local': 'изменён на ПК',
    'modified on remote': 'изменён в облаке',
    'deleted on local': 'удалён на ПК',
    'deleted on remote': 'удалён в облаке',
    'both modified': 'изменён с обеих сторон',
    'local newer': 'локальная версия новее',
    'remote newer': 'облачная версия новее',
    'missing on remote': 'отсутствует в облаке',
    'missing on local': 'отсутствует на ПК',
    'directory created on local': 'новая папка на ПК',
    'directory created on remote': 'новая папка в облаке',
    'renamed on local': 'переименован на ПК',
    'renamed on remote': 'переименован в облаке',
    'extra on remote': 'лишний файл в облаке (зеркало)',
    'extra on local': 'лишний файл на ПК (зеркало)',
    'type mismatch': 'конфликт типов (файл / папка)',
    'unchanged': 'без изменений',
  };
  return map[raw.toLowerCase()] || raw;
}

export function taskStateInfo(state) {
  const map = {
    queued: { label: 'В очереди', tone: '' },
    scanning: { label: 'Сканирование', tone: 'cyan' },
    planning: { label: 'Планирование', tone: 'cyan' },
    running: { label: 'Выполняется', tone: 'cyan' },
    verifying: { label: 'Проверка SHA-256', tone: 'cyan' },
    completed: { label: 'Завершено', tone: 'ok' },
    success: { label: 'Завершено', tone: 'ok' },
    ok: { label: 'Успешно', tone: 'ok' },
    failed: { label: 'Ошибка', tone: 'danger' },
    error: { label: 'Ошибка', tone: 'danger' },
    canceled: { label: 'Отменено', tone: 'warn' },
    cancelled: { label: 'Отменено', tone: 'warn' },
  };
  return map[String(state || '').toLowerCase()] || { label: state || '—', tone: '' };
}

export function isTaskActive(state) {
  return ['queued', 'scanning', 'planning', 'running', 'verifying'].includes(String(state || '').toLowerCase());
}

export function diffStatusInfo(status) {
  const map = {
    identical: { label: 'Идентичны', tone: 'ok' },
    modified: { label: 'Изменён', tone: 'warn' },
    missing_some: { label: 'Отсутствует', tone: 'cyan' },
    conflict: { label: 'Конфликт', tone: 'danger' },
    type_mismatch: { label: 'Файл / папка', tone: 'danger' },
  };
  return map[status] || { label: status || '—', tone: '' };
}

export function actionKindInfo(kind) {
  const map = {
    upload: { label: 'Загрузить', tone: 'cyan' },
    download: { label: 'Скачать', tone: 'ok' },
    delete_local: { label: 'Удалить локально', tone: 'danger' },
    delete_remote: { label: 'Удалить в облаке', tone: 'danger' },
    mkdir_local: { label: 'Создать папку (ПК)', tone: '' },
    mkdir_remote: { label: 'Создать папку (облако)', tone: '' },
    move_local: { label: 'Переместить (ПК)', tone: 'cyan' },
    move_remote: { label: 'Переместить (облако)', tone: 'cyan' },
    conflict: { label: 'Конфликт', tone: 'warn' },
    noop: { label: 'Без изменений', tone: '' },
  };
  return map[kind] || { label: kind || '—', tone: '' };
}

// Toast Notifications
export function toast(message, tone = 'info', durationMs = 4500) {
  const stack = document.getElementById('toast-stack');
  if (!stack) {
    return;
  }
  const toneClass = tone === 'ok' ? 'toast-ok' : tone === 'warn' ? 'toast-warn' : tone === 'danger' ? 'toast-danger' : '';
  const node = el(
    'div',
    { className: `toast ${toneClass}`.trim(), role: 'alert' },
    el('span', { text: message }),
    el(
      'button',
      {
        type: 'button',
        className: 'btn btn-ghost btn-sm',
        ariaLabel: 'Закрыть уведомление',
        on: { click: () => node.remove() },
      },
      icon('x', 'cd-icon-sm'),
    ),
  );
  stack.appendChild(node);
  if (durationMs > 0) {
    window.setTimeout(() => {
      if (node.parentNode) {
        node.remove();
      }
    }, durationMs);
  }
}

export function actionToast({ title = '', message = '', tone = 'ok', actions = [], durationMs = 11000 } = {}) {
  const stack = document.getElementById('toast-stack');
  if (!stack) {
    return;
  }
  const toneClass = tone === 'ok' ? 'toast-ok' : tone === 'warn' ? 'toast-warn' : tone === 'danger' ? 'toast-danger' : '';
  const dismiss = () => {
    if (node.parentNode) {
      node.remove();
    }
  };

  const actionNodes = [];
  for (const act of actions) {
    if (!act || !act.label) {
      continue;
    }
    if (act.href) {
      actionNodes.push(
        el(
          'a',
          {
            href: act.href,
            target: '_blank',
            rel: 'noopener noreferrer',
            className: act.className || 'btn btn-sm',
            on: {
              click: () => {
                if (typeof act.handler === 'function') {
                  act.handler();
                }
                dismiss();
              },
            },
          },
          act.iconName ? icon(act.iconName, 'cd-icon-sm') : null,
          act.label,
        ),
      );
    } else {
      actionNodes.push(
        el(
          'button',
          {
            type: 'button',
            className: act.className || 'btn btn-ghost btn-sm',
            on: {
              click: () => {
                if (typeof act.handler === 'function') {
                  act.handler();
                }
                if (act.closeOnClick !== false) {
                  dismiss();
                }
              },
            },
          },
          act.iconName ? icon(act.iconName, 'cd-icon-sm') : null,
          act.label,
        ),
      );
    }
  }

  const node = el(
    'div',
    { className: `toast toast-rich ${toneClass}`.trim(), role: 'status' },
    el(
      'div',
      { className: 'toast-rich-body' },
      el(
        'div',
        { className: 'toast-rich-head' },
        title ? el('strong', { text: title }) : null,
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-ghost btn-sm',
            ariaLabel: 'Закрыть уведомление',
            on: { click: dismiss },
          },
          icon('x', 'cd-icon-sm'),
        ),
      ),
      message ? el('div', { className: 'toast-rich-msg text-secondary', text: message }) : null,
      actionNodes.length > 0 ? el('div', { className: 'toast-actions' }, ...actionNodes) : null,
    ),
  );
  stack.appendChild(node);
  if (durationMs > 0) {
    window.setTimeout(dismiss, durationMs);
  }
}

// Reusable Modal Controller
let activeOnClose = null;

export function closeModal() {
  const backdrop = document.getElementById('modal-backdrop');
  const dialog = document.getElementById('modal-dialog');
  if (backdrop) {
    backdrop.classList.add('is-hidden');
  }
  if (dialog) {
    dialog.classList.remove('modal-wide');
  }
  if (typeof activeOnClose === 'function') {
    const fn = activeOnClose;
    activeOnClose = null;
    fn();
  }
}

export function openModal({ title, body, footer, wide = false, onClose = null }) {
  const backdrop = document.getElementById('modal-backdrop');
  const dialog = document.getElementById('modal-dialog');
  const titleEl = document.getElementById('modal-title');
  const bodyEl = document.getElementById('modal-body');
  const footerEl = document.getElementById('modal-footer');
  if (!backdrop || !dialog || !titleEl || !bodyEl || !footerEl) {
    return;
  }

  const prevOnClose = activeOnClose;
  activeOnClose = onClose;
  if (typeof prevOnClose === 'function') {
    prevOnClose();
  }
  titleEl.textContent = title || '';
  clear(bodyEl);
  clear(footerEl);

  if (Array.isArray(body)) {
    for (const n of body) {
      if (n) {
        bodyEl.appendChild(n);
      }
    }
  } else if (body instanceof Node) {
    bodyEl.appendChild(body);
  } else if (typeof body === 'string') {
    bodyEl.appendChild(el('p', { text: body }));
  }

  if (Array.isArray(footer)) {
    for (const n of footer) {
      if (n) {
        footerEl.appendChild(n);
      }
    }
  } else if (footer instanceof Node) {
    footerEl.appendChild(footer);
  } else {
    footerEl.appendChild(el('button', { type: 'button', className: 'btn', text: 'Закрыть', on: { click: closeModal } }));
  }

  dialog.classList.toggle('modal-wide', Boolean(wide));
  backdrop.classList.remove('is-hidden');
}

export function confirmModal({ title, message, details, confirmText = 'Подтвердить', confirmTone = 'danger' }) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (val) => {
      if (settled) {
        return;
      }
      settled = true;
      closeModal();
      resolve(val);
    };

    const bodyNodes = [el('p', { text: message })];
    if (details) {
      bodyNodes.push(el('div', { className: 'alert alert-warn' }, icon('alert'), el('span', { text: details })));
    }

    const btnCls = confirmTone === 'danger' ? 'btn btn-danger' : 'btn btn-primary';
    openModal({
      title,
      body: bodyNodes,
      footer: [
        el('button', { type: 'button', className: 'btn', text: 'Отмена', on: { click: () => finish(false) } }),
        el('button', { type: 'button', className: btnCls, text: confirmText, on: { click: () => finish(true) } }),
      ],
      onClose: () => {
        if (!settled) {
          settled = true;
          resolve(false);
        }
      },
    });
  });
}

// Reusable Dry-Run SyncPlan Modal
export function showSyncPlanModal({ title, planRes, onExecute, executeLabel = 'Запустить синхронизацию' }) {
  let plans = [];
  if (Array.isArray(planRes)) {
    plans = planRes;
  } else if (planRes && Array.isArray(planRes.plans)) {
    plans = planRes.plans;
  } else if (planRes && typeof planRes === 'object') {
    plans = [planRes];
  }

  const bodyNodes = [];
  if (plans.length === 0) {
    bodyNodes.push(emptyState('check', 'Нет запланированных действий', 'Локальные и облачные файлы полностью синхронизированы.'));
  } else {
    for (const plan of plans) {
      const s = plan.summary || {};
      const actions = Array.isArray(plan.actions) ? plan.actions : [];

      const summaryRow = el(
        'div',
        { className: 'tags-row' },
        badge(`Загрузить: ${s.uploads || 0}`, 'cyan'),
        badge(`Скачать: ${s.downloads || 0}`, 'ok'),
        badge(`Удалить: ${s.deletes || 0}`, s.deletes > 0 ? 'danger' : ''),
        badge(`Переместить: ${s.moves || 0}`),
        badge(`Папок: ${s.mkdirs || 0}`),
        badge(`Конфликты: ${s.conflicts || 0}`, s.conflicts > 0 ? 'warn' : ''),
        badge(`Объём: ${formatBytes(s.transfer_bytes || 0)}`, 'cyan'),
      );

      const section = el('div', { className: 'stack-sm' });
      if (plan.pair_key || (plan.target && plan.target.endpoint_id)) {
        section.appendChild(
          el(
            'div',
            { className: 'text-secondary mono' },
            `Режим: ${syncModeLabel(plan.mode)} · План: ${plan.plan_id || 'dry-run'}`,
          ),
        );
      }
      section.appendChild(summaryRow);

      if (actions.length === 0) {
        section.appendChild(el('div', { className: 'alert alert-ok' }, icon('check'), el('span', { text: 'Изменений не требуется.' })));
      } else {
        const tbody = el('tbody');
        const visible = actions.slice(0, 200);
        for (const a of visible) {
          const info = actionKindInfo(a.kind);
          tbody.appendChild(
            el(
              'tr',
              {},
              el('td', { className: 'cell-nowrap' }, badge(info.label, info.tone)),
              el('td', { className: 'cell-path', text: a.rel_path || '' }),
              el('td', { className: 'cell-nowrap tabular', text: formatBytes(a.size || 0) }),
              el('td', { className: 'text-secondary', text: translatePlanReason(a.reason) }),
            ),
          );
        }
        section.appendChild(
          el(
            'div',
            { className: 'table-wrap' },
            el(
              'table',
              { className: 'cd-table' },
              el(
                'thead',
                {},
                el(
                  'tr',
                  {},
                  el('th', { text: 'Действие' }),
                  el('th', { text: 'Путь' }),
                  el('th', { text: 'Размер' }),
                  el('th', { text: 'Причина' }),
                ),
              ),
              tbody,
            ),
          ),
        );
        if (actions.length > visible.length) {
          section.appendChild(
            el('span', {
              className: 'form-hint',
              text: `Показаны первые ${visible.length} из ${actions.length} операций.`,
            }),
          );
        }
      }
      bodyNodes.push(section);
    }
  }

  const footer = [el('button', { type: 'button', className: 'btn', text: 'Закрыть', on: { click: closeModal } })];
  if (typeof onExecute === 'function') {
    footer.push(
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn-primary',
          on: {
            click: async () => {
              closeModal();
              await onExecute();
            },
          },
        },
        icon('play', 'cd-icon-sm'),
        executeLabel,
      ),
    );
  }

  openModal({
    title: title || 'Предпросмотр плана (Dry-Run)',
    body: bodyNodes,
    footer,
    wide: true,
  });
}
