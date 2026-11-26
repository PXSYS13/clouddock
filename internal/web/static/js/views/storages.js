// View 3: Облака и NAS (#/storages)
// Supports all 20 ProviderKinds, 26 curated presets gallery, OAuth2 PKCE flow,
// SFTP TOFU host key probe, E2EE Crypt wrapper, and Remote File Browser.

import { api } from '../api.js';
import {
  badge,
  clear,
  closeModal,
  confirmModal,
  el,
  emptyState,
  formatBytes,
  formatDateTime,
  icon,
  loadingState,
  openModal,
  progressBar,
  providerLabel,
  toast,
} from '../ui.js';

function schemeUrl(scheme, hostAndPath) {
  return `${scheme}://${hostAndPath}`;
}

function generateRandomHex(byteLen) {
  const bytes = new Uint8Array(byteLen);
  window.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

const PROVIDER_KINDS = [
  { value: 'local', label: 'Локальный диск / папка' },
  { value: 'webdav', label: 'WebDAV (Яндекс / Mail.ru / Nextcloud / NAS)' },
  { value: 'ftps', label: 'FTPS — FTP over TLS (рекомендуется для NAS)' },
  { value: 'ftp', label: 'FTP — открытый (только доверенная LAN)' },
  { value: 'sftp', label: 'SFTP (SSH — NAS / VPS)' },
  { value: 'smb', label: 'SMB / CIFS (Windows / Synology / QNAP / Keenetic)' },
  { value: 's3', label: 'S3-совместимое (AWS / Yandex OS / VK / Selectel / R2 / MinIO)' },
  { value: 'yadisk', label: 'Яндекс.Диск REST API v1' },
  { value: 'gdrive', label: 'Google Drive REST API v3' },
  { value: 'dropbox', label: 'Dropbox API v2' },
  { value: 'onedrive', label: 'Microsoft OneDrive (Graph API)' },
  { value: 'mega', label: 'MEGA.nz (E2EE, 20 ГБ бесплатно)' },
  { value: 'b2', label: 'Backblaze B2 (Native API v2)' },
  { value: 'pcloud', label: 'pCloud (EU / US REST API)' },
  { value: 'box', label: 'Box (REST API v2.0)' },
  { value: 'azureblob', label: 'Microsoft Azure Blob Storage' },
  { value: 'gcs', label: 'Google Cloud Storage (GCS)' },
  { value: 'seafile', label: 'Seafile (Self-Hosted NAS API v2.1)' },
  { value: 'koofr', label: 'Koofr (REST API v2)' },
  { value: 'crypt', label: 'E2EE Шифрованный контейнер (Crypt AES-256-GCM)' },
];

const PRESET_CATEGORIES = [
  { id: 'all', label: 'Все' },
  { id: 'personal', label: 'Личные облака' },
  { id: 'nas', label: 'Личный NAS' },
  { id: 's3', label: 'S3-облака' },
  { id: 'enterprise', label: 'Корпоративные' },
  { id: 'security', label: 'E2EE Шифрование' },
];

function providerIcon(kind) {
  if (kind === 'local') {
    return 'hardDrive';
  }
  if (kind === 'crypt') {
    return 'lock';
  }
  if (kind === 'smb' || kind === 'sftp' || kind === 'ftp' || kind === 'ftps' || kind === 'seafile') {
    return 'server';
  }
  return 'cloud';
}

function formatEndpointSummary(ep, allEndpoints) {
  const cfg = ep.config || {};
  if (ep.kind === 'local') {
    return cfg.root_path || '—';
  }
  if (ep.kind === 'smb') {
    if (cfg.host) {
      const portPart = cfg.port && cfg.port !== '445' ? `:${cfg.port}` : '';
      const sharePart = cfg.share ? `/${cfg.share}` : '';
      const prefixPart = cfg.root_prefix ? `/${cfg.root_prefix}` : '';
      return `//${cfg.host}${portPart}${sharePart}${prefixPart}`;
    }
    return cfg.share || '—';
  }
  if (ep.kind === 'crypt') {
    const baseEp = allEndpoints.find((item) => item.id === cfg.base_endpoint_id);
    const baseName = baseEp ? baseEp.name : cfg.base_endpoint_id || 'не выбрано';
    return `Шифрование поверх: ${baseName}${cfg.root_prefix ? ` (${cfg.root_prefix})` : ''}`;
  }
  if (ep.kind === 'azureblob') {
    const pair = [cfg.account_name, cfg.container].filter(Boolean).join('/');
    if (pair) {
      return `${pair}${cfg.root_prefix ? `/${cfg.root_prefix}` : ''}`;
    }
    return cfg.endpoint_url || '—';
  }
  if (ep.kind === 'b2' || ep.kind === 'gcs') {
    if (cfg.bucket) {
      return `${cfg.bucket}${cfg.root_prefix ? `/${cfg.root_prefix}` : ''}`;
    }
    return '—';
  }
  if (ep.kind === 'seafile') {
    if (cfg.base_url) {
      return `${cfg.base_url}${cfg.repo_id ? ` · repo ${cfg.repo_id}` : ''}`;
    }
    return cfg.repo_id || '—';
  }
  if (ep.kind === 'koofr') {
    return cfg.base_url || cfg.username || '—';
  }
  if (ep.kind === 'pcloud') {
    const reg = (cfg.region || 'eu').toUpperCase();
    return `Регион: ${reg}${cfg.root_prefix ? ` · /${cfg.root_prefix}` : ''}`;
  }
  if (ep.kind === 'onedrive') {
    return `${cfg.drive_path || '/me/drive'}${cfg.root_prefix ? ` · /${cfg.root_prefix}` : ''}`;
  }
  if (ep.kind === 'box') {
    return `Папка #${cfg.root_folder_id || '0'}${cfg.root_prefix ? ` · /${cfg.root_prefix}` : ''}`;
  }
  if (ep.kind === 'mega') {
    return `${cfg.username || 'MEGA.nz'}${cfg.root_prefix ? ` · /${cfg.root_prefix}` : ''}`;
  }
  if (ep.kind === 's3') {
    const base = cfg.endpoint_url || cfg.endpoint || '';
    if (base && cfg.bucket) {
      return `${base} · ${cfg.bucket}`;
    }
    return base || cfg.bucket || cfg.region || '—';
  }
  return (
    cfg.root_path ||
    cfg.url ||
    cfg.endpoint_url ||
    cfg.endpoint ||
    cfg.base_url ||
    (cfg.host ? `${cfg.host}:${cfg.port || (ep.kind === 'sftp' ? '22' : '21')}` : '') ||
    cfg.bucket ||
    cfg.root_prefix ||
    cfg.region ||
    '—'
  );
}

function consumeOAuthHashFeedback() {
  const rawHash = window.location.hash || '';
  const qIdx = rawHash.indexOf('?');
  if (qIdx < 0) {
    return;
  }
  const params = new URLSearchParams(rawHash.slice(qIdx + 1));
  const oauthStatus = params.get('oauth');
  if (!oauthStatus) {
    return;
  }

  if (oauthStatus === 'ok') {
    const kind = params.get('kind') || '';
    const epId = params.get('endpoint_id') || '';
    const kindText = kind ? ` (${providerLabel(kind)})` : '';
    const savedText = epId ? ' — токены сохранены в Vault' : '';
    toast(`OAuth2-авторизация успешно завершена${kindText}${savedText}`, 'ok', 7000);
  } else {
    const reason = params.get('reason') || '';
    const reasonMap = {
      denied: 'доступ отклонён пользователем',
      missing_params: 'отсутствуют параметры state/code',
      exchange_failed: 'не удалось обменять код авторизации на токены',
    };
    const reasonText = Object.prototype.hasOwnProperty.call(reasonMap, reason)
      ? reasonMap[reason]
      : 'ошибка авторизации OAuth2';
    toast(`Ошибка OAuth2-авторизации: ${reasonText}`, 'danger', 7500);
  }

  try {
    window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}#/storages`);
  } catch (_) {
    window.location.hash = '#/storages';
  }
}

export function renderStorages(root, app) {
  let destroyed = false;
  let endpoints = [];
  let presets = [];
  let presetCategory = 'all';
  let presetsCollapsed = false;

  const gridHost = el('div');
  const presetsHost = el('section', { className: 'card stack' });
  root.appendChild(gridHost);
  root.appendChild(presetsHost);

  consumeOAuthHashFeedback();

  const refreshBtn = el(
    'button',
    { type: 'button', className: 'btn', on: { click: () => loadEndpoints() } },
    icon('refresh', 'cd-icon-sm'),
    'Обновить',
  );
  const addNasBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn-cyan',
      on: { click: () => openEndpointModal(null, { presetKind: 'smb', nasMode: true }) },
    },
    icon('server', 'cd-icon-sm'),
    'Подключить NAS',
  );
  const addBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn-primary',
      on: { click: () => openEndpointModal(null, {}) },
    },
    icon('plus', 'cd-icon-sm'),
    'Добавить хранилище',
  );
  app.setTopbarActions([refreshBtn, addNasBtn, addBtn]);

  const hint = app.consumeHint();
  loadPresets();
  loadEndpoints().then(() => {
    if (!destroyed && hint && hint.openAdd) {
      openEndpointModal(null, hint);
    }
  });

  async function loadPresets() {
    clear(presetsHost);
    presetsHost.appendChild(loadingState('Загрузка каталога пресетов…'));
    try {
      presets = await api.listPresets();
      if (destroyed) {
        return;
      }
      renderPresetsCatalog();
    } catch (err) {
      if (destroyed) {
        return;
      }
      clear(presetsHost);
      presetsHost.appendChild(
        el(
          'div',
          { className: 'alert alert-warn' },
          icon('alert', 'cd-icon-sm'),
          el('span', { text: err.message || 'Не удалось загрузить каталог пресетов' }),
        ),
      );
    }
  }

  function renderPresetsCatalog() {
    clear(presetsHost);
    const totalCount = presets.length || 26;

    const toggleBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-sm',
        on: {
          click: () => {
            presetsCollapsed = !presetsCollapsed;
            renderPresetsCatalog();
          },
        },
      },
      icon(presetsCollapsed ? 'chevronRight' : 'chevronDown', 'cd-icon-sm'),
      presetsCollapsed ? 'Развернуть' : 'Свернуть',
    );

    presetsHost.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('cloud', 'cd-icon-sm'), `Каталог пресетов (${totalCount} облаков и NAS)`),
          el('p', {
            className: 'card-subtitle',
            text: 'Быстрое подключение с предзаполненными адресами серверов, портами и подсказками',
          }),
        ),
        toggleBtn,
      ),
    );

    if (presetsCollapsed) {
      return;
    }

    const catBar = el('div', { className: 'preset-category-bar' });
    for (const cat of PRESET_CATEGORIES) {
      const count = cat.id === 'all' ? presets.length : presets.filter((p) => p.category === cat.id).length;
      catBar.appendChild(
        el('button', {
          type: 'button',
          className: presetCategory === cat.id ? 'chip is-active' : 'chip',
          text: `${cat.label} (${count})`,
          on: {
            click: () => {
              presetCategory = cat.id;
              renderPresetsCatalog();
            },
          },
        }),
      );
    }
    presetsHost.appendChild(catBar);

    const filtered = presetCategory === 'all' ? presets : presets.filter((p) => p.category === presetCategory);
    if (filtered.length === 0) {
      presetsHost.appendChild(emptyState('cloud', 'В этой категории нет пресетов', 'Выберите другую категорию выше.'));
      return;
    }

    const gallery = el('div', { className: 'preset-gallery' });
    for (const preset of filtered) {
      const tagBadge = preset.supports_oauth
        ? badge('OAuth2', 'cyan')
        : preset.kind === 'crypt'
          ? badge('E2EE', 'cyan')
          : badge(String(preset.kind || '').toUpperCase());

      gallery.appendChild(
        el(
          'button',
          {
            type: 'button',
            className: 'preset-card',
            on: { click: () => openEndpointModal(null, { preset }) },
          },
          el(
            'div',
            { className: 'preset-card-head' },
            el('span', { className: 'preset-card-title' }, icon(providerIcon(preset.kind), 'cd-icon-sm'), el('span', { text: preset.name })),
            tagBadge,
          ),
          el('div', { className: 'preset-card-desc', text: preset.description || '' }),
        ),
      );
    }
    presetsHost.appendChild(gallery);
  }

  async function loadEndpoints() {
    clear(gridHost);
    gridHost.appendChild(loadingState('Загрузка списка хранилищ…'));
    try {
      endpoints = await api.listEndpoints();
      if (destroyed) {
        return;
      }
      renderCards();
    } catch (err) {
      if (destroyed) {
        return;
      }
      clear(gridHost);
      gridHost.appendChild(
        el('div', { className: 'alert alert-danger' }, icon('alert'), el('span', { text: err.message || 'Ошибка загрузки хранилищ' })),
      );
    }
  }

  function renderCards() {
    clear(gridHost);
    if (endpoints.length === 0) {
      gridHost.appendChild(
        el(
          'div',
          { className: 'card' },
          emptyState(
            'cloud',
            'Нет подключённых хранилищ',
            'Выберите любой готовый пресет в каталоге ниже или подключите локальный диск, облако, S3, NAS (SMB/SFTP/FTPS/WebDAV/Seafile) или E2EE Crypt.',
            el(
              'div',
              { className: 'btn-row' },
              el('button', { type: 'button', className: 'btn btn-primary', on: { click: () => openEndpointModal(null, {}) } }, icon('plus', 'cd-icon-sm'), 'Добавить облако'),
              el('button', { type: 'button', className: 'btn btn-cyan', on: { click: () => openEndpointModal(null, { presetKind: 'smb', nasMode: true }) } }, icon('server', 'cd-icon-sm'), 'Подключить NAS'),
            ),
          ),
        ),
      );
      return;
    }

    const grid = el('div', { className: 'cards-grid' });
    for (const ep of endpoints) {
      grid.appendChild(buildEndpointCard(ep));
    }
    gridHost.appendChild(grid);
  }

  function buildEndpointCard(ep) {
    const q = ep.quota || {};
    const total = Number(q.total_bytes) || 0;
    const used = Math.max(0, Number(q.used_bytes) || 0);
    const hasTotal = total > 0;
    const pct = hasTotal ? Math.min(100, Math.round((used / total) * 100)) : 0;
    const barTone = pct >= 90 ? 'danger' : pct >= 75 ? 'warn' : '';

    const cfg = ep.config || {};
    const endpointSummary = formatEndpointSummary(ep, endpoints);

    const testBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-sm',
        on: {
          click: async () => {
            testBtn.disabled = true;
            try {
              const res = await api.testEndpoint(ep.id);
              if (!res || res.ok !== true) {
                toast(`Тест не пройден (${ep.name}): ${res?.message || res?.error || 'ошибка'}`, 'danger', 6000);
                loadEndpoints();
                return;
              }
              const extra = res.latency_ms ? ` (${res.latency_ms} мс)` : '';
              toast(`Подключение успешно: ${ep.name}${extra}`, 'ok');
              loadEndpoints();
            } catch (err) {
              toast(`Тест не пройден (${ep.name}): ${err.message || 'ошибка'}`, 'danger', 6000);
              loadEndpoints();
            } finally {
              testBtn.disabled = false;
            }
          },
        },
      },
      icon('check', 'cd-icon-sm'),
      'Тест',
    );

    const indexBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-sm',
        on: {
          click: async () => {
            indexBtn.disabled = true;
            try {
              await api.indexEndpoint(ep.id);
              toast(`Индексация запущена: ${ep.name}`, 'ok');
              app.refreshTasks();
            } catch (err) {
              toast(err.message || 'Ошибка индексации', 'danger');
            } finally {
              indexBtn.disabled = false;
            }
          },
        },
      },
      icon('refresh', 'cd-icon-sm'),
      'Индексировать',
    );

    const browseBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-sm',
        on: { click: () => openRemoteBrowserModal(ep) },
      },
      icon('folder', 'cd-icon-sm'),
      'Обзор файлов',
    );

    const editBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-sm',
        on: { click: () => openEndpointModal(ep, {}) },
      },
      icon('edit', 'cd-icon-sm'),
      'Изменить',
    );

    const delBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-danger-soft btn-sm',
        on: {
          click: async () => {
            const ok = await confirmModal({
              title: `Удалить хранилище «${ep.name}»?`,
              message: 'Хранилище и его зашифрованные учётные данные будут удалены из CloudDock. Файлы в самом облаке или на NAS не затрагиваются.',
              confirmText: 'Удалить',
              confirmTone: 'danger',
            });
            if (!ok) {
              return;
            }
            try {
              await api.deleteEndpoint(ep.id);
              toast(`Хранилище удалено: ${ep.name}`, 'ok');
              loadEndpoints();
            } catch (err) {
              toast(err.message || 'Ошибка удаления', 'danger');
            }
          },
        },
      },
      icon('trash', 'cd-icon-sm'),
      'Удалить',
    );

    const badgesRow = el(
      'div',
      { className: 'tags-row' },
      ep.has_credentials ? badge('Пароль/токен сохранён', 'ok') : null,
      ep.kind === 'crypt' ? badge('E2EE AES-256-GCM', 'cyan') : null,
      ep.kind === 'smb' ? badge('SMB2/SMB3', 'cyan') : null,
      ep.kind === 'ftp' ? badge('Открытый FTP', 'warn') : null,
      ep.kind === 'sftp' && cfg.host_key_fingerprint ? badge('TOFU-отпечаток закреплён', 'cyan') : null,
    );

    return el(
      'div',
      { className: 'storage-card' },
      el(
        'div',
        { className: 'storage-head' },
        el(
          'div',
          { className: 'storage-title-wrap' },
          el('span', { className: 'storage-icon' }, icon(providerIcon(ep.kind))),
          el(
            'div',
            {},
            el('div', { className: 'storage-name', text: ep.name }),
            el('div', { className: 'storage-kind', text: providerLabel(ep.kind) }),
          ),
        ),
        badge(ep.last_error ? 'Ошибка' : ep.status || 'Готово', ep.last_error ? 'danger' : 'ok'),
      ),
      el('div', { className: 'cell-path text-secondary', text: endpointSummary }),
      badgesRow,
      el(
        'div',
        { className: 'quota-block' },
        progressBar(hasTotal ? pct : 0, 100, barTone),
        el(
          'div',
          { className: 'quota-row' },
          el('span', { text: hasTotal ? `${formatBytes(used)} / ${formatBytes(total)} (${pct}%)` : `Занято: ${formatBytes(used)}` }),
          el('span', { className: 'muted', text: `Индекс: ${formatDateTime(ep.last_indexed_at)}` }),
        ),
      ),
      ep.last_error ? el('div', { className: 'alert alert-danger' }, icon('alert', 'cd-icon-sm'), el('span', { text: ep.last_error })) : null,
      el('div', { className: 'btn-row' }, testBtn, indexBtn, browseBtn, editBtn, delBtn),
    );
  }

  function openRemoteBrowserModal(ep) {
    let currentPath = '';
    const breadcrumbBar = el('div', { className: 'btn-row' });
    const tableHost = el('div');

    async function loadDir(dirPath) {
      currentPath = dirPath || '';
      clear(breadcrumbBar);
      clear(tableHost);
      tableHost.appendChild(loadingState('Загрузка содержимого…'));

      breadcrumbBar.appendChild(
        el('button', { type: 'button', className: 'btn btn-sm', text: '/', on: { click: () => loadDir('') } }),
      );
      if (currentPath) {
        const parts = currentPath.split('/').filter(Boolean);
        let acc = '';
        for (const seg of parts) {
          acc = acc ? `${acc}/${seg}` : seg;
          const target = acc;
          breadcrumbBar.appendChild(el('span', { className: 'muted', text: '/' }));
          breadcrumbBar.appendChild(
            el('button', { type: 'button', className: 'btn btn-sm', text: seg, on: { click: () => loadDir(target) } }),
          );
        }
      }

      try {
        const res = await api.browseEndpoint(ep.id, currentPath);
        clear(tableHost);
        const entries = res.entries || [];
        if (entries.length === 0) {
          tableHost.appendChild(emptyState('folder', 'Папка пуста', currentPath || '/'));
          return;
        }
        const sorted = [...entries].sort((a, b) => {
          if (Boolean(a.is_dir) !== Boolean(b.is_dir)) {
            return a.is_dir ? -1 : 1;
          }
          return String(a.name || a.path).localeCompare(String(b.name || b.path), 'ru');
        });

        const tbody = el('tbody');
        for (const item of sorted) {
          const itemPath = item.path || (currentPath ? `${currentPath}/${item.name}` : item.name);
          const nameCell = item.is_dir
            ? el(
                'button',
                {
                  type: 'button',
                  className: 'btn btn-ghost btn-sm',
                  on: { click: () => loadDir(itemPath) },
                },
                icon('folder', 'cd-icon-sm'),
                item.name || itemPath,
              )
            : el('span', { className: 'btn-row' }, icon('file', 'cd-icon-sm'), el('span', { text: item.name || itemPath }));

          const hashTxt = item.hashes?.sha256 || item.hashes?.md5 || item.hashes?.native_hash || '';
          tbody.appendChild(
            el(
              'tr',
              {},
              el('td', {}, nameCell),
              el('td', { className: 'tabular cell-nowrap', text: item.is_dir ? 'Папка' : formatBytes(item.size) }),
              el('td', { className: 'tabular cell-nowrap', text: formatDateTime(item.mod_time) }),
              el('td', { className: 'cell-path muted', text: hashTxt ? hashTxt.slice(0, 14) : '—' }),
            ),
          );
        }

        tableHost.appendChild(
          el(
            'div',
            { className: 'table-wrap' },
            el(
              'table',
              { className: 'cd-table' },
              el(
                'thead',
                {},
                el('tr', {}, el('th', { text: 'Имя' }), el('th', { text: 'Размер' }), el('th', { text: 'Изменён' }), el('th', { text: 'Хэш' })),
              ),
              tbody,
            ),
          ),
        );
      } catch (err) {
        clear(tableHost);
        tableHost.appendChild(
          el('div', { className: 'alert alert-danger' }, icon('alert'), el('span', { text: err.message || 'Ошибка обзора файлов' })),
        );
      }
    }

    openModal({
      title: `Обзор файлов: ${ep.name}`,
      body: [breadcrumbBar, tableHost],
      footer: [el('button', { type: 'button', className: 'btn', text: 'Закрыть', on: { click: closeModal } })],
      wide: true,
    });
    loadDir('');
  }

  function openEndpointModal(existing, opts = {}) {
    const isEdit = Boolean(existing);
    let currentEndpointId = existing ? existing.id : '';
    const preset = opts.preset || null;
    const initialKind = existing ? existing.kind : preset?.kind || opts.presetKind || 'webdav';
    const cfgInit = existing && existing.config
      ? { ...existing.config }
      : preset && preset.default_config
        ? { ...preset.default_config }
        : {};

    const nameInput = el('input', {
      className: 'input',
      type: 'text',
      value: existing ? existing.name || '' : preset?.name || '',
      placeholder: 'Например: Домашний NAS Synology',
    });

    const kindSelect = el('select', { className: 'select', disabled: isEdit });
    for (const pk of PROVIDER_KINDS) {
      kindSelect.appendChild(el('option', { value: pk.value, text: pk.label }));
    }
    kindSelect.value = initialKind;

    const allowedHostsInput = el('input', {
      className: 'input mono',
      type: 'text',
      value: existing && Array.isArray(existing.allowed_hosts) ? existing.allowed_hosts.join(', ') : '',
      placeholder: 'Автоматически из адреса (опционально: host1, host2)',
    });

    const dynamicHost = el('div', { className: 'stack' });
    let fieldGetters = () => ({ config: {}, credentials: {}, valid: true });

    const nasItems = [
      { kind: 'smb', label: 'SMB (Windows/Synology/Keenetic)' },
      { kind: 'sftp', label: 'SFTP (SSH + TOFU)' },
      { kind: 'ftps', label: 'FTPS (TLS)' },
      { kind: 'webdav', label: 'WebDAV (Nextcloud/NAS)' },
      { kind: 'seafile', label: 'Seafile' },
    ];
    const nasChipNodes = [];
    const nasQuickBar = opts.nasMode && !isEdit
      ? el(
          'div',
          { className: 'preset-row' },
          el('span', { className: 'form-hint', text: 'Протокол NAS:' }),
          ...nasItems.map((item) => {
            const chipBtn = el('button', {
              type: 'button',
              className: item.kind === initialKind ? 'chip is-active' : 'chip',
              text: item.label,
              on: {
                click: () => {
                  kindSelect.value = item.kind;
                  for (const entry of nasChipNodes) {
                    entry.btn.classList.toggle('is-active', entry.kind === item.kind);
                  }
                  renderProviderFields();
                },
              },
            });
            nasChipNodes.push({ kind: item.kind, btn: chipBtn });
            return chipBtn;
          }),
        )
      : null;

    const presetHintBanner = preset && preset.docs_hint
      ? el('div', { className: 'alert alert-cyan' }, icon('key', 'cd-icon-sm'), el('span', { text: preset.docs_hint }))
      : null;

    function secretBadge() {
      if (!isEdit || !existing.has_credentials) {
        return null;
      }
      return el(
        'div',
        { className: 'alert alert-ok' },
        icon('lock', 'cd-icon-sm'),
        el('span', { text: 'Пароль/токен сохранён в зашифрованном Vault. Оставьте поля секретов пустыми, чтобы не перезаписывать их.' }),
      );
    }

    function secretPlaceholder(label) {
      return isEdit && existing.has_credentials ? 'Пароль/токен сохранён (введите новый для замены)' : label;
    }

    function buildOAuthPanel({ kind, getClientId, getClientSecret, getRegion }) {
      const oauthBtn = el(
        'button',
        {
          type: 'button',
          className: 'btn btn-cyan',
          on: {
            click: async () => {
              const clientId = (getClientId() || '').trim();
              if (!clientId) {
                toast('Сначала укажите Client ID для запуска OAuth2 (PKCE)', 'warn');
                return;
              }
              const clientSecret = (getClientSecret ? getClientSecret() : '').trim();
              const region = (getRegion ? getRegion() : '').trim();

              oauthBtn.disabled = true;
              try {
                const epName = nameInput.value.trim();
                const hosts = allowedHostsInput.value
                  .split(/[,\s]+/)
                  .map((s) => s.trim())
                  .filter(Boolean);

                if (currentEndpointId) {
                  // Persist edited endpoint settings (e.g. client_id / region) before starting OAuth2 redirect.
                  if (!epName) {
                    toast('Введите название хранилища', 'warn');
                    return;
                  }
                  const extracted = fieldGetters();
                  if (!extracted.valid) {
                    return;
                  }
                  const updatePayload = {
                    name: epName,
                    kind: extracted.kindOverride || kind,
                    config: extracted.config,
                    allowed_hosts: hosts,
                  };
                  if (Object.keys(extracted.credentials).length > 0) {
                    updatePayload.credentials = extracted.credentials;
                  }
                  await api.updateEndpoint(currentEndpointId, updatePayload);
                  loadEndpoints();
                } else if (epName) {
                  // If creating a new endpoint and name is entered, save it first so callback binds tokens directly to it.
                  const extracted = fieldGetters();
                  if (!extracted.valid) {
                    return;
                  }
                  const createPayload = {
                    name: epName,
                    kind: extracted.kindOverride || kind,
                    config: extracted.config,
                    allowed_hosts: hosts,
                  };
                  if (Object.keys(extracted.credentials).length > 0) {
                    createPayload.credentials = extracted.credentials;
                  }
                  const created = await api.createEndpoint(createPayload);
                  if (created && created.id) {
                    currentEndpointId = created.id;
                    kindSelect.disabled = true;
                    loadEndpoints();
                  }
                }

                const payload = {
                  endpoint_id: currentEndpointId || '',
                  client_id: clientId,
                };
                if (clientSecret) {
                  payload.client_secret = clientSecret;
                }
                if (region) {
                  payload.region = region;
                }

                const res = await api.startOAuth(kind, payload);
                if (!res || !res.auth_url) {
                  throw new Error('Сервер не вернул auth_url для OAuth2');
                }
                let parsedAuthUrl;
                try {
                  parsedAuthUrl = new URL(res.auth_url);
                } catch (_) {
                  throw new Error('Сервер вернул некорректный auth_url для OAuth2');
                }
                if (parsedAuthUrl.protocol !== 'https:' && parsedAuthUrl.protocol !== 'http:') {
                  throw new Error('Недопустимая схема URL для OAuth2-авторизации');
                }
                window.open(parsedAuthUrl.href, '_blank', 'noopener,noreferrer');
                toast(
                  'Открыта страница авторизации OAuth2 (PKCE). После подтверждения доступа браузер автоматически вернётся в CloudDock.',
                  'ok',
                  8000,
                );
              } catch (err) {
                toast(err.message || 'Не удалось запустить OAuth2 (PKCE)', 'danger', 6500);
              } finally {
                oauthBtn.disabled = false;
              }
            },
          },
        },
        icon('key', 'cd-icon-sm'),
        'Подключить через OAuth2 (PKCE)',
      );

      return el(
        'div',
        { className: 'oauth-panel' },
        el(
          'div',
          { className: 'oauth-panel-text' },
          el('strong', { text: 'Авторизация в браузере (OAuth2 + PKCE S256)' }),
          el('span', {
            className: 'form-hint',
            text: currentEndpointId
              ? 'Укажите Client ID и нажмите кнопку — после выдачи доступа токены автоматически сохранятся в Vault.'
              : 'Укажите название хранилища и Client ID — хранилище сохранится и привяжет OAuth2-токены автоматически.',
          }),
        ),
        oauthBtn,
      );
    }

    function renderProviderFields() {
      clear(dynamicHost);
      const kind = kindSelect.value;
      const sb = secretBadge();
      if (sb) {
        dynamicHost.appendChild(sb);
      }

      if (kind === 'local') {
        const rootPath = el('input', {
          className: 'input mono',
          type: 'text',
          value: cfgInit.root_path || '',
          placeholder: 'D:\\Backups\\CloudDock',
        });
        dynamicHost.appendChild(
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Корневая папка на ПК' }), rootPath),
        );
        fieldGetters = () => {
          if (!rootPath.value.trim()) {
            toast('Укажите путь к локальной папке', 'warn');
            return { valid: false };
          }
          return { valid: true, config: { root_path: rootPath.value.trim() }, credentials: {} };
        };
        return;
      }

      if (kind === 'webdav') {
        const urlIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.url || '', placeholder: schemeUrl('https', 'webdav.yandex.ru') });
        const userIn = el('input', { className: 'input', type: 'text', value: cfgInit.username || '', placeholder: 'Логин / email' });
        const passIn = el('input', { className: 'input', type: 'password', placeholder: secretPlaceholder('Пароль приложения WebDAV') });
        const rootIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.root_path || '', placeholder: 'Опционально: /CloudDock' });

        const webdavPresets = el(
          'div',
          { className: 'preset-row' },
          el('span', { className: 'form-hint', text: 'Пресеты:' }),
          ...[
            { label: 'Яндекс.Диск', name: 'Яндекс.Диск WebDAV', url: schemeUrl('https', 'webdav.yandex.ru') },
            { label: 'Облако Mail.ru', name: 'Облако Mail.ru WebDAV', url: schemeUrl('https', 'webdav.cloud.mail.ru') },
            { label: 'Nextcloud', name: 'Nextcloud WebDAV', url: schemeUrl('https', 'cloud.local/remote.php/dav/files/user/') },
            { label: 'Личный NAS', name: 'Домашний NAS WebDAV', url: schemeUrl('https', '192.168.1.10:5006/') },
          ].map((p) =>
            el('button', {
              type: 'button',
              className: 'chip',
              text: p.label,
              on: {
                click: () => {
                  urlIn.value = p.url;
                  if (!nameInput.value.trim()) {
                    nameInput.value = p.name;
                  }
                },
              },
            }),
          ),
        );

        dynamicHost.appendChild(webdavPresets);
        dynamicHost.appendChild(
          el(
            'div',
            { className: 'form-grid' },
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'URL сервера WebDAV' }), urlIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Имя пользователя' }), userIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Пароль / пароль приложения' }), passIn),
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Базовый путь (опционально)' }), rootIn),
          ),
        );

        fieldGetters = () => {
          if (!urlIn.value.trim()) {
            toast('Укажите URL WebDAV-сервера', 'warn');
            return { valid: false };
          }
          const creds = {};
          if (passIn.value) {
            creds.password = passIn.value;
          }
          const cfgOut = {
            url: urlIn.value.trim(),
            username: userIn.value.trim(),
            root_path: rootIn.value.trim(),
          };
          if (cfgInit.allow_lan) {
            cfgOut.allow_lan = cfgInit.allow_lan;
          }
          return { valid: true, config: cfgOut, credentials: creds };
        };
        return;
      }

      if (kind === 'ftps' || kind === 'ftp') {
        const hostIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.host || '', placeholder: '192.168.1.10 или nas.local' });
        const portIn = el('input', { className: 'input mono', type: 'number', value: cfgInit.port || (cfgInit.tls_mode === 'implicit' ? '990' : '21') });
        const userIn = el('input', { className: 'input', type: 'text', value: cfgInit.username || '', placeholder: 'nas-backup' });
        const passIn = el('input', { className: 'input', type: 'password', placeholder: secretPlaceholder('Пароль FTP/FTPS') });
        const rootIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.root_path || '', placeholder: '/backups' });
        const tlsSelect = el('select', { className: 'select' });
        tlsSelect.appendChild(el('option', { value: 'explicit', text: 'Explicit TLS (STARTTLS, порт 21 — рекомендуется)' }));
        tlsSelect.appendChild(el('option', { value: 'implicit', text: 'Implicit TLS (порт 990)' }));
        tlsSelect.appendChild(el('option', { value: 'none', text: 'Без шифрования (открытый FTP)' }));
        tlsSelect.value = kind === 'ftp' ? 'none' : cfgInit.tls_mode || 'explicit';

        const plaintextConfirmCb = el('input', {
          type: 'checkbox',
          checked: cfgInit.allow_insecure_plaintext === 'true' || cfgInit.allow_plaintext === 'true',
        });
        const plaintextWarn = el(
          'div',
          { className: 'alert alert-danger' },
          icon('alert'),
          el(
            'div',
            { className: 'stack-sm' },
            el('strong', { text: 'Внимание: открытый FTP без TLS!' }),
            el('span', { text: 'Логин, пароль и передаваемые файлы идут в открытом виде без шифрования. Используйте только внутри доверенной локальной сети.' }),
            el('label', { className: 'checkbox-row' }, plaintextConfirmCb, el('span', { text: 'Понимаю риск, разрешить незашифрованный FTP' })),
          ),
        );

        const updateTlsVisibility = () => {
          const isPlain = tlsSelect.value === 'none';
          plaintextWarn.classList.toggle('is-hidden', !isPlain);
          if (!isEdit) {
            kindSelect.value = isPlain ? 'ftp' : 'ftps';
          }
        };
        tlsSelect.addEventListener('change', updateTlsVisibility);
        updateTlsVisibility();

        dynamicHost.appendChild(
          el(
            'div',
            { className: 'form-grid' },
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Хост / IP сервера NAS' }), hostIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Порт' }), portIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Пользователь' }), userIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Пароль' }), passIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Режим шифрования TLS' }), tlsSelect),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Базовая папка' }), rootIn),
          ),
        );
        dynamicHost.appendChild(plaintextWarn);

        fieldGetters = () => {
          if (!hostIn.value.trim()) {
            toast('Укажите хост FTP/FTPS сервера', 'warn');
            return { valid: false };
          }
          const isPlain = tlsSelect.value === 'none';
          if (isPlain && !plaintextConfirmCb.checked) {
            toast('Подтвердите использование открытого FTP без шифрования или включите TLS', 'warn');
            return { valid: false };
          }
          const creds = {};
          if (passIn.value) {
            creds.password = passIn.value;
          }
          const cfgOut = {
            host: hostIn.value.trim(),
            port: String(Number(portIn.value) || 21),
            username: userIn.value.trim(),
            root_path: rootIn.value.trim(),
            tls_mode: tlsSelect.value,
            allow_insecure_plaintext: isPlain ? 'true' : 'false',
          };
          if (cfgInit.allow_lan) {
            cfgOut.allow_lan = cfgInit.allow_lan;
          }
          return {
            valid: true,
            kindOverride: isPlain ? 'ftp' : 'ftps',
            config: cfgOut,
            credentials: creds,
          };
        };
        return;
      }

      if (kind === 'sftp') {
        const hostIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.host || '', placeholder: '192.168.1.10 или backup.example.net' });
        const portIn = el('input', { className: 'input mono', type: 'number', value: cfgInit.port || '22' });
        const userIn = el('input', { className: 'input', type: 'text', value: cfgInit.username || '', placeholder: 'backup' });
        const passIn = el('input', { className: 'input', type: 'password', placeholder: secretPlaceholder('Пароль SSH (если нет ключа)') });
        const rootIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.root_path || '', placeholder: '/volume1/backups' });
        const fpIn = el('input', {
          className: 'input mono',
          type: 'text',
          value: cfgInit.host_key_fingerprint || '',
          placeholder: 'SHA256:...',
        });
        const privKeyIn = el('textarea', {
          className: 'textarea',
          placeholder: secretPlaceholder('Опционально: приватный SSH-ключ в формате PEM/OpenSSH'),
        });
        const passphraseIn = el('input', {
          className: 'input',
          type: 'password',
          placeholder: secretPlaceholder('Парольная фраза SSH-ключа (опционально)'),
        });

        const probeStatus = el('div');
        const probeBtn = el(
          'button',
          {
            type: 'button',
            className: 'btn btn-cyan',
            on: {
              click: async () => {
                const h = hostIn.value.trim();
                const p = Number(portIn.value) || 22;
                if (!h) {
                  toast('Сначала укажите хост SFTP-сервера', 'warn');
                  return;
                }
                probeBtn.disabled = true;
                clear(probeStatus);
                probeStatus.appendChild(el('span', { className: 'form-hint', text: 'Запрос ключа хоста (TOFU)…' }));
                try {
                  const res = await api.probeSftpHostKey(h, p);
                  const fp = res?.host_key_fingerprint || res?.fingerprint || '';
                  const keyType = res?.key_type || res?.algorithm || 'SSH';
                  if (fp) {
                    fpIn.value = fp;
                  }
                  clear(probeStatus);
                  probeStatus.appendChild(
                    el(
                      'div',
                      { className: 'alert alert-ok' },
                      icon('key', 'cd-icon-sm'),
                      el('span', { text: `Отпечаток получен (${keyType}): ${fp}. Сверьте его с вашим сервером перед сохранением.` }),
                    ),
                  );
                  toast('Отпечаток SFTP-сервера (TOFU) заполнен', 'ok');
                } catch (err) {
                  clear(probeStatus);
                  probeStatus.appendChild(
                    el('div', { className: 'alert alert-danger' }, icon('alert', 'cd-icon-sm'), el('span', { text: err.message || 'Не удалось получить отпечаток хоста' })),
                  );
                } finally {
                  probeBtn.disabled = false;
                }
              },
            },
          },
          icon('key', 'cd-icon-sm'),
          'Проверить отпечаток сервера (TOFU)',
        );

        dynamicHost.appendChild(
          el(
            'div',
            { className: 'form-grid' },
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Хост / IP SFTP-сервера' }), hostIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Порт SSH' }), portIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Пользователь' }), userIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Пароль' }), passIn),
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Корневая папка на сервере' }), rootIn),
            el(
              'div',
              { className: 'form-field form-field-full' },
              el('label', { className: 'form-label', text: 'Закреплённый отпечаток ключа хоста (SHA-256 TOFU)' }),
              el('div', { className: 'input-inline' }, fpIn, probeBtn),
            ),
          ),
        );
        dynamicHost.appendChild(probeStatus);
        dynamicHost.appendChild(
          el(
            'div',
            { className: 'form-grid' },
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Приватный SSH-ключ (опционально)' }), privKeyIn),
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Пароль ключа (passphrase)' }), passphraseIn),
          ),
        );

        fieldGetters = () => {
          if (!hostIn.value.trim()) {
            toast('Укажите хост SFTP-сервера', 'warn');
            return { valid: false };
          }
          if (!fpIn.value.trim()) {
            toast('Получите или укажите отпечаток ключа хоста (TOFU) для защиты от MITM', 'warn');
            return { valid: false };
          }
          const creds = {};
          if (passIn.value) {
            creds.password = passIn.value;
          }
          if (privKeyIn.value.trim()) {
            creds.private_key = privKeyIn.value.trim();
          }
          if (passphraseIn.value) {
            creds.passphrase = passphraseIn.value;
          }
          const cfgOut = {
            host: hostIn.value.trim(),
            port: String(Number(portIn.value) || 22),
            username: userIn.value.trim(),
            root_path: rootIn.value.trim(),
            host_key_fingerprint: fpIn.value.trim(),
          };
          if (cfgInit.allow_lan) {
            cfgOut.allow_lan = cfgInit.allow_lan;
          }
          return { valid: true, config: cfgOut, credentials: creds };
        };
        return;
      }

      if (kind === 'smb') {
        const hostIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.host || '', placeholder: '192.168.1.10 или synology.local' });
        const portIn = el('input', { className: 'input mono', type: 'number', value: cfgInit.port || '445' });
        const shareIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.share || '', placeholder: 'backups' });
        const domainIn = el('input', { className: 'input', type: 'text', value: cfgInit.domain || '', placeholder: 'WORKGROUP (опционально)' });
        const userIn = el('input', { className: 'input', type: 'text', value: cfgInit.username || '', placeholder: 'Логин (пусто = гость)' });
        const passIn = el('input', { className: 'input', type: 'password', placeholder: secretPlaceholder('Пароль SMB') });
        const rootIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.root_prefix || '', placeholder: 'Опционально: CloudDock' });
        const allowLanCb = el('input', {
          type: 'checkbox',
          checked: cfgInit.allow_lan === undefined ? true : cfgInit.allow_lan === 'true',
        });

        dynamicHost.appendChild(
          el(
            'div',
            { className: 'form-grid' },
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Хост / IP сервера SMB' }), hostIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Порт SMB' }), portIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Имя общей папки (Share)' }), shareIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Домен / рабочая группа' }), domainIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Пользователь' }), userIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Пароль' }), passIn),
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Подпапка внутри Share (root_prefix)' }), rootIn),
          ),
        );
        dynamicHost.appendChild(
          el('label', { className: 'checkbox-row' }, allowLanCb, el('span', { text: 'Разрешить частные LAN IP (RFC1918) в NetGuard для домашнего NAS' })),
        );

        fieldGetters = () => {
          if (!hostIn.value.trim()) {
            toast('Укажите хост или IP SMB-сервера', 'warn');
            return { valid: false };
          }
          if (!shareIn.value.trim()) {
            toast('Укажите имя общей папки (Share)', 'warn');
            return { valid: false };
          }
          const creds = {};
          if (passIn.value) {
            creds.password = passIn.value;
          }
          return {
            valid: true,
            config: {
              host: hostIn.value.trim(),
              port: String(Number(portIn.value) || 445),
              share: shareIn.value.trim(),
              domain: domainIn.value.trim(),
              username: userIn.value.trim(),
              root_prefix: rootIn.value.trim(),
              allow_lan: allowLanCb.checked ? 'true' : 'false',
            },
            credentials: creds,
          };
        };
        return;
      }

      if (kind === 's3') {
        const endpointIn = el('input', {
          className: 'input mono',
          type: 'text',
          value: cfgInit.endpoint_url || cfgInit.endpoint || '',
          placeholder: schemeUrl('https', 'storage.yandexcloud.net'),
        });
        const regionIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.region || 'us-east-1', placeholder: 'ru-central1' });
        const bucketIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.bucket || '', placeholder: 'my-backups' });
        const prefixIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.prefix || '', placeholder: 'Опционально: clouddock/' });
        const pathStyleCb = el('input', { type: 'checkbox', checked: cfgInit.path_style === 'true' });
        const accessKeyIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Access Key ID') });
        const secretKeyIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Secret Access Key') });

        const s3Presets = el(
          'div',
          { className: 'preset-row' },
          el('span', { className: 'form-hint', text: 'Пресеты S3:' }),
          ...[
            { label: 'Yandex Object Storage', ep: schemeUrl('https', 'storage.yandexcloud.net'), reg: 'ru-central1', ps: true },
            { label: 'VK Cloud S3', ep: schemeUrl('https', 'hb.ru-msk.vkcloud-storage.ru'), reg: 'ru-msk', ps: true },
            { label: 'Selectel S3', ep: schemeUrl('https', 's3.ru-1.storage.selcloud.ru'), reg: 'ru-1', ps: true },
            { label: 'MinIO (LAN)', ep: schemeUrl('http', '192.168.1.10:9000'), reg: 'us-east-1', ps: true },
            { label: 'AWS S3', ep: schemeUrl('https', 's3.amazonaws.com'), reg: 'us-east-1', ps: false },
            { label: 'Cloudflare R2', ep: schemeUrl('https', '<account>.r2.cloudflarestorage.com'), reg: 'auto', ps: true },
          ].map((p) =>
            el('button', {
              type: 'button',
              className: 'chip',
              text: p.label,
              on: {
                click: () => {
                  endpointIn.value = p.ep;
                  regionIn.value = p.reg;
                  pathStyleCb.checked = p.ps;
                  if (!nameInput.value.trim()) {
                    nameInput.value = p.label;
                  }
                },
              },
            }),
          ),
        );

        dynamicHost.appendChild(s3Presets);
        dynamicHost.appendChild(
          el(
            'div',
            { className: 'form-grid' },
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Endpoint URL' }), endpointIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Регион' }), regionIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Бакет (Bucket)' }), bucketIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Access Key ID' }), accessKeyIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Secret Access Key' }), secretKeyIn),
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Префикс (опционально)' }), prefixIn),
          ),
        );
        dynamicHost.appendChild(el('label', { className: 'checkbox-row' }, pathStyleCb, el('span', { text: 'Path-Style URL (рекомендуется для MinIO и локальных S3)' })));

        fieldGetters = () => {
          if (!endpointIn.value.trim() || !bucketIn.value.trim()) {
            toast('Укажите Endpoint и имя бакета S3', 'warn');
            return { valid: false };
          }
          const creds = {};
          if (accessKeyIn.value.trim()) {
            creds.access_key = accessKeyIn.value.trim();
          }
          if (secretKeyIn.value.trim()) {
            creds.secret_key = secretKeyIn.value.trim();
          }
          const cfgOut = {
            endpoint_url: endpointIn.value.trim(),
            region: regionIn.value.trim() || 'us-east-1',
            bucket: bucketIn.value.trim(),
            prefix: prefixIn.value.trim(),
            path_style: pathStyleCb.checked ? 'true' : 'false',
          };
          if (cfgInit.allow_lan) {
            cfgOut.allow_lan = cfgInit.allow_lan;
          }
          return { valid: true, config: cfgOut, credentials: creds };
        };
        return;
      }

      if (kind === 'yadisk') {
        const rootIn = el('input', {
          className: 'input mono',
          type: 'text',
          value: cfgInit.root_path || cfgInit.root_prefix || '/CloudDock',
          placeholder: '/CloudDock или app:/',
        });
        const clientIdIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.client_id || '', placeholder: 'OAuth Client ID (Яндекс ID)' });
        const tokenIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('OAuth-токен Яндекс.Диска') });
        const refreshIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Refresh Token (опционально)') });
        const secretIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Client Secret (опционально)') });

        dynamicHost.appendChild(
          buildOAuthPanel({
            kind: 'yadisk',
            getClientId: () => clientIdIn.value,
            getClientSecret: () => secretIn.value,
          }),
        );
        dynamicHost.appendChild(
          el(
            'div',
            { className: 'form-grid' },
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Корневая папка на диске' }), rootIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Client ID (для OAuth2)' }), clientIdIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Client Secret (опционально)' }), secretIn),
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'OAuth-токен Яндекс.Диска (Access Token)' }), tokenIn),
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Refresh Token (опционально)' }), refreshIn),
          ),
        );
        fieldGetters = () => {
          const creds = {};
          if (tokenIn.value.trim()) {
            creds.access_token = tokenIn.value.trim();
          }
          if (refreshIn.value.trim()) {
            creds.refresh_token = refreshIn.value.trim();
          }
          if (secretIn.value.trim()) {
            creds.client_secret = secretIn.value.trim();
          }
          const cfgOut = {
            root_path: rootIn.value.trim(),
            client_id: clientIdIn.value.trim(),
          };
          if (cfgInit.base_url) {
            cfgOut.base_url = cfgInit.base_url;
          }
          return { valid: true, config: cfgOut, credentials: creds };
        };
        return;
      }

      if (kind === 'onedrive') {
        const drivePathIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.drive_path || '/me/drive', placeholder: '/me/drive' });
        const rootIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.root_prefix || '', placeholder: 'Опционально: CloudDock' });
        const clientIdIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.client_id || '', placeholder: 'Application (Client) ID (Azure AD)' });
        const accessIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Access Token') });
        const refreshIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Refresh Token (опционально)') });
        const secretIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Client Secret (опционально)') });

        dynamicHost.appendChild(
          buildOAuthPanel({
            kind: 'onedrive',
            getClientId: () => clientIdIn.value,
            getClientSecret: () => secretIn.value,
          }),
        );
        dynamicHost.appendChild(
          el(
            'div',
            { className: 'form-grid' },
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Путь диска Graph API (drive_path)' }), drivePathIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Корневая папка (root_prefix)' }), rootIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Client ID' }), clientIdIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Client Secret (опционально)' }), secretIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Access Token' }), accessIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Refresh Token' }), refreshIn),
          ),
        );

        fieldGetters = () => {
          const creds = {};
          if (accessIn.value.trim()) {
            creds.access_token = accessIn.value.trim();
          }
          if (refreshIn.value.trim()) {
            creds.refresh_token = refreshIn.value.trim();
          }
          if (secretIn.value.trim()) {
            creds.client_secret = secretIn.value.trim();
          }
          return {
            valid: true,
            config: {
              drive_path: drivePathIn.value.trim() || '/me/drive',
              root_prefix: rootIn.value.trim(),
              client_id: clientIdIn.value.trim(),
            },
            credentials: creds,
          };
        };
        return;
      }

      if (kind === 'box') {
        const rootFolderIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.root_folder_id || '0', placeholder: '0 (корень Box)' });
        const rootPrefixIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.root_prefix || '', placeholder: 'Опционально: CloudDock' });
        const clientIdIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.client_id || '', placeholder: 'Box OAuth Client ID' });
        const accessIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Access Token') });
        const refreshIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Refresh Token (опционально)') });
        const secretIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Client Secret (опционально)') });

        dynamicHost.appendChild(
          buildOAuthPanel({
            kind: 'box',
            getClientId: () => clientIdIn.value,
            getClientSecret: () => secretIn.value,
          }),
        );
        dynamicHost.appendChild(
          el(
            'div',
            { className: 'form-grid' },
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'ID корневой папки (root_folder_id)' }), rootFolderIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Подпапка (root_prefix)' }), rootPrefixIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Client ID' }), clientIdIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Client Secret (опционально)' }), secretIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Access Token' }), accessIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Refresh Token' }), refreshIn),
          ),
        );

        fieldGetters = () => {
          const creds = {};
          if (accessIn.value.trim()) {
            creds.access_token = accessIn.value.trim();
          }
          if (refreshIn.value.trim()) {
            creds.refresh_token = refreshIn.value.trim();
          }
          if (secretIn.value.trim()) {
            creds.client_secret = secretIn.value.trim();
          }
          return {
            valid: true,
            config: {
              root_folder_id: rootFolderIn.value.trim() || '0',
              root_prefix: rootPrefixIn.value.trim(),
              client_id: clientIdIn.value.trim(),
            },
            credentials: creds,
          };
        };
        return;
      }

      if (kind === 'pcloud') {
        const regionSelect = el('select', { className: 'select' });
        regionSelect.appendChild(el('option', { value: 'eu', text: 'Европа (EU — eapi.pcloud.com)' }));
        regionSelect.appendChild(el('option', { value: 'us', text: 'США (US — api.pcloud.com)' }));
        regionSelect.value = cfgInit.region === 'us' ? 'us' : 'eu';

        const rootIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.root_prefix || '', placeholder: 'Опционально: CloudDock' });
        const clientIdIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.client_id || '', placeholder: 'pCloud OAuth Client ID' });
        const secretIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Client Secret (опционально для OAuth2)') });
        const accessIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Access Token pCloud') });

        dynamicHost.appendChild(
          buildOAuthPanel({
            kind: 'pcloud',
            getClientId: () => clientIdIn.value,
            getClientSecret: () => secretIn.value,
            getRegion: () => regionSelect.value,
          }),
        );
        dynamicHost.appendChild(
          el(
            'div',
            { className: 'form-grid' },
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Регион дата-центра pCloud' }), regionSelect),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Корневая папка (root_prefix)' }), rootIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Client ID' }), clientIdIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Client Secret (опционально)' }), secretIn),
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Access Token' }), accessIn),
          ),
        );

        fieldGetters = () => {
          const creds = {};
          if (accessIn.value.trim()) {
            creds.access_token = accessIn.value.trim();
          }
          if (secretIn.value.trim()) {
            creds.client_secret = secretIn.value.trim();
          }
          return {
            valid: true,
            config: {
              region: regionSelect.value,
              root_prefix: rootIn.value.trim(),
              client_id: clientIdIn.value.trim(),
            },
            credentials: creds,
          };
        };
        return;
      }

      if (kind === 'mega') {
        const userIn = el('input', { className: 'input', type: 'text', value: cfgInit.username || '', placeholder: 'email@example.com' });
        const passIn = el('input', { className: 'input', type: 'password', placeholder: secretPlaceholder('Пароль аккаунта MEGA.nz') });
        const rootIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.root_prefix || '', placeholder: 'Опционально: CloudDock' });
        const tfaIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.two_factor_code || '', placeholder: 'Опционально: 6-значный 2FA код' });

        dynamicHost.appendChild(
          el(
            'div',
            { className: 'form-grid' },
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Email аккаунта MEGA (username)' }), userIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Пароль' }), passIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Корневая папка (root_prefix)' }), rootIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Код 2FA (опционально)' }), tfaIn),
          ),
        );

        fieldGetters = () => {
          if (!userIn.value.trim()) {
            toast('Укажите email аккаунта MEGA.nz', 'warn');
            return { valid: false };
          }
          const creds = {};
          if (passIn.value) {
            creds.password = passIn.value;
          }
          return {
            valid: true,
            config: {
              username: userIn.value.trim(),
              root_prefix: rootIn.value.trim(),
              two_factor_code: tfaIn.value.trim(),
            },
            credentials: creds,
          };
        };
        return;
      }

      if (kind === 'b2') {
        const bucketIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.bucket || '', placeholder: 'my-b2-backups' });
        const bucketIdIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.bucket_id || '', placeholder: 'Опционально (ускоряет подключение)' });
        const rootIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.root_prefix || '', placeholder: 'Опционально: clouddock' });
        const keyIdIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Application Key ID (access_key)') });
        const appKeyIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Application Key (secret_key)') });

        dynamicHost.appendChild(
          el(
            'div',
            { className: 'form-grid' },
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Имя бакета (bucket)' }), bucketIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Bucket ID (опционально)' }), bucketIdIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Key ID (access_key)' }), keyIdIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Application Key (secret_key)' }), appKeyIn),
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Префикс (root_prefix)' }), rootIn),
          ),
        );

        fieldGetters = () => {
          if (!bucketIn.value.trim()) {
            toast('Укажите имя бакета Backblaze B2', 'warn');
            return { valid: false };
          }
          const creds = {};
          if (keyIdIn.value.trim()) {
            creds.access_key = keyIdIn.value.trim();
          }
          if (appKeyIn.value.trim()) {
            creds.secret_key = appKeyIn.value.trim();
          }
          return {
            valid: true,
            config: {
              bucket: bucketIn.value.trim(),
              bucket_id: bucketIdIn.value.trim(),
              root_prefix: rootIn.value.trim(),
            },
            credentials: creds,
          };
        };
        return;
      }

      if (kind === 'azureblob') {
        const accountIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.account_name || '', placeholder: 'mystorageaccount' });
        const containerIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.container || '', placeholder: 'backups' });
        const endpointIn = el('input', {
          className: 'input mono',
          type: 'text',
          value: cfgInit.endpoint_url || '',
          placeholder: `Опционально: ${schemeUrl('https', '<account>.blob.core.windows.net')}`,
        });
        const rootIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.root_prefix || '', placeholder: 'Опционально: clouddock' });
        const sharedKeyIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('SharedKey (base64 Access Key)') });
        const sasIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Или SAS-токен (sv=...&sig=...)') });

        dynamicHost.appendChild(
          el(
            'div',
            { className: 'form-grid' },
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Аккаунт хранения (account_name)' }), accountIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Контейнер (container)' }), containerIn),
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Endpoint URL (опционально, например Azurite)' }), endpointIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'SharedKey base64 (secret_key)' }), sharedKeyIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Или SAS-токен (access_token)' }), sasIn),
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Префикс (root_prefix)' }), rootIn),
          ),
        );

        fieldGetters = () => {
          if (!accountIn.value.trim() || !containerIn.value.trim()) {
            toast('Укажите account_name и container для Azure Blob Storage', 'warn');
            return { valid: false };
          }
          const creds = {};
          if (sharedKeyIn.value.trim()) {
            creds.secret_key = sharedKeyIn.value.trim();
          }
          if (sasIn.value.trim()) {
            creds.access_token = sasIn.value.trim();
          }
          return {
            valid: true,
            config: {
              account_name: accountIn.value.trim(),
              container: containerIn.value.trim(),
              endpoint_url: endpointIn.value.trim(),
              root_prefix: rootIn.value.trim(),
            },
            credentials: creds,
          };
        };
        return;
      }

      if (kind === 'gcs') {
        const bucketIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.bucket || '', placeholder: 'my-gcs-bucket' });
        const rootIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.root_prefix || '', placeholder: 'Опционально: clouddock' });
        const clientIdIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.client_id || '', placeholder: 'OAuth Client ID (опционально)' });
        const accessIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Access Token (OAuth2)') });
        const refreshIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Refresh Token (опционально)') });
        const secretIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Client Secret (опционально)') });
        const saJsonIn = el('textarea', {
          className: 'textarea',
          placeholder: secretPlaceholder('Опционально: JSON ключа Service Account Google Cloud'),
        });

        dynamicHost.appendChild(
          el(
            'div',
            { className: 'form-grid' },
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Имя бакета GCS (bucket)' }), bucketIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Префикс (root_prefix)' }), rootIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Client ID' }), clientIdIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Client Secret' }), secretIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Access Token' }), accessIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Refresh Token' }), refreshIn),
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Service Account JSON (private_key — опционально)' }), saJsonIn),
          ),
        );

        fieldGetters = () => {
          if (!bucketIn.value.trim()) {
            toast('Укажите имя бакета Google Cloud Storage', 'warn');
            return { valid: false };
          }
          const creds = {};
          if (accessIn.value.trim()) {
            creds.access_token = accessIn.value.trim();
          }
          if (refreshIn.value.trim()) {
            creds.refresh_token = refreshIn.value.trim();
          }
          if (secretIn.value.trim()) {
            creds.client_secret = secretIn.value.trim();
          }
          if (saJsonIn.value.trim()) {
            creds.private_key = saJsonIn.value.trim();
          }
          return {
            valid: true,
            config: {
              bucket: bucketIn.value.trim(),
              root_prefix: rootIn.value.trim(),
              client_id: clientIdIn.value.trim(),
            },
            credentials: creds,
          };
        };
        return;
      }

      if (kind === 'seafile') {
        const baseUrlIn = el('input', {
          className: 'input mono',
          type: 'text',
          value: cfgInit.base_url || '',
          placeholder: schemeUrl('https', 'seafile.example.com'),
        });
        const repoIdIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.repo_id || '', placeholder: 'UUID библиотеки (repo_id)' });
        const userIn = el('input', { className: 'input', type: 'text', value: cfgInit.username || '', placeholder: 'Email / логин (если без API-токена)' });
        const rootIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.root_prefix || '', placeholder: 'Опционально: CloudDock' });
        const tokenIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('API-токен Seafile (access_token)') });
        const passIn = el('input', { className: 'input', type: 'password', placeholder: secretPlaceholder('Или пароль пользователя') });

        dynamicHost.appendChild(
          el(
            'div',
            { className: 'form-grid' },
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'URL сервера Seafile (base_url)' }), baseUrlIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'ID библиотеки (repo_id)' }), repoIdIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Подпапка (root_prefix)' }), rootIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'API-токен (access_token)' }), tokenIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Логин (опционально)' }), userIn),
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Пароль (если не указан токен)' }), passIn),
          ),
        );

        fieldGetters = () => {
          if (!baseUrlIn.value.trim() || !repoIdIn.value.trim()) {
            toast('Укажите base_url и repo_id для Seafile', 'warn');
            return { valid: false };
          }
          const creds = {};
          if (tokenIn.value.trim()) {
            creds.access_token = tokenIn.value.trim();
          }
          if (passIn.value) {
            creds.password = passIn.value;
          }
          const cfgOut = {
            base_url: baseUrlIn.value.trim(),
            repo_id: repoIdIn.value.trim(),
            username: userIn.value.trim(),
            root_prefix: rootIn.value.trim(),
          };
          if (cfgInit.allow_lan) {
            cfgOut.allow_lan = cfgInit.allow_lan;
          }
          return { valid: true, config: cfgOut, credentials: creds };
        };
        return;
      }

      if (kind === 'koofr') {
        const baseUrlIn = el('input', {
          className: 'input mono',
          type: 'text',
          value: cfgInit.base_url || schemeUrl('https', 'app.koofr.net'),
          placeholder: schemeUrl('https', 'app.koofr.net'),
        });
        const userIn = el('input', { className: 'input', type: 'text', value: cfgInit.username || '', placeholder: 'email@example.com' });
        const rootIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.root_prefix || '', placeholder: 'Опционально: CloudDock' });
        const passIn = el('input', { className: 'input', type: 'password', placeholder: secretPlaceholder('Пароль приложения Koofr') });
        const tokenIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Или Bearer-токен (access_token)') });

        dynamicHost.appendChild(
          el(
            'div',
            { className: 'form-grid' },
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'URL сервера Koofr (base_url)' }), baseUrlIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Email / логин (username)' }), userIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Пароль приложения (password)' }), passIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Подпапка (root_prefix)' }), rootIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Bearer-токен (опционально)' }), tokenIn),
          ),
        );

        fieldGetters = () => {
          const creds = {};
          if (passIn.value) {
            creds.password = passIn.value;
          }
          if (tokenIn.value.trim()) {
            creds.access_token = tokenIn.value.trim();
          }
          return {
            valid: true,
            config: {
              base_url: baseUrlIn.value.trim() || schemeUrl('https', 'app.koofr.net'),
              username: userIn.value.trim(),
              root_prefix: rootIn.value.trim(),
            },
            credentials: creds,
          };
        };
        return;
      }

      if (kind === 'crypt') {
        const baseCandidates = endpoints.filter((ep) => ep.kind !== 'crypt' && ep.id !== currentEndpointId);
        const hasBaseCandidates = baseCandidates.length > 0;
        let baseSelect = null;
        let baseTextIn = null;

        if (hasBaseCandidates) {
          baseSelect = el('select', { className: 'select' });
          baseSelect.appendChild(el('option', { value: '', text: '— Выберите базовое хранилище —' }));
          let initFound = false;
          for (const ep of baseCandidates) {
            if (cfgInit.base_endpoint_id && ep.id === cfgInit.base_endpoint_id) {
              initFound = true;
            }
            baseSelect.appendChild(el('option', { value: ep.id, text: `${ep.name} (${providerLabel(ep.kind)})` }));
          }
          if (cfgInit.base_endpoint_id && !initFound) {
            baseSelect.appendChild(el('option', { value: cfgInit.base_endpoint_id, text: cfgInit.base_endpoint_id }));
          }
          baseSelect.value = cfgInit.base_endpoint_id || baseCandidates[0].id;
        } else {
          baseTextIn = el('input', {
            className: 'input mono',
            type: 'text',
            value: cfgInit.base_endpoint_id || '',
            placeholder: 'ID базового хранилища (ep-...)',
          });
        }

        const nameEncSelect = el('select', { className: 'select' });
        nameEncSelect.appendChild(el('option', { value: 'standard', text: 'Шифровать имена и содержимое (standard — рекомендуется)' }));
        nameEncSelect.appendChild(el('option', { value: 'off', text: 'Только содержимое файлов (off)' }));
        nameEncSelect.value = cfgInit.filename_encryption === 'off' ? 'off' : 'standard';

        const defaultSalt = !isEdit && !cfgInit.salt ? generateRandomHex(16) : cfgInit.salt || '';
        const saltIn = el('input', {
          className: 'input mono',
          type: 'text',
          value: defaultSalt,
          placeholder: 'Случайная 16-байтная hex-соль Argon2id',
        });
        const rootIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.root_prefix || '', placeholder: 'Опционально: vault-encrypted' });
        const passphraseIn = el('input', {
          className: 'input',
          type: 'password',
          placeholder: secretPlaceholder('Надёжная парольная фраза E2EE'),
        });

        dynamicHost.appendChild(
          el(
            'div',
            { className: 'alert alert-danger' },
            icon('lock'),
            el(
              'div',
              { className: 'stack-sm' },
              el('strong', { text: 'Важно: клиентское E2EE-шифрование с нулевым доверием (AES-256-GCM + Argon2id)' }),
              el('span', {
                text: 'Все данные шифруются на вашем ПК до отправки в облако. При утере парольной фразы или соли расшифровать файлы будет физически невозможно — обязательно сохраните резервную копию и парольной фразы, и соли в надёжном месте!',
              }),
            ),
          ),
        );

        if (!hasBaseCandidates) {
          dynamicHost.appendChild(
            el(
              'div',
              { className: 'alert alert-warn' },
              icon('alert', 'cd-icon-sm'),
              el('span', { text: 'Сначала подключите хотя бы одно обычное хранилище (облако, NAS или локальный диск), поверх которого будет работать Crypt, либо укажите его ID вручную.' }),
            ),
          );
        }

        dynamicHost.appendChild(
          el(
            'div',
            { className: 'form-grid' },
            el(
              'div',
              { className: 'form-field form-field-full' },
              el('label', { className: 'form-label', text: 'Базовое хранилище (base_endpoint_id)' }),
              baseSelect || baseTextIn,
            ),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Шифрование имён файлов' }), nameEncSelect),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Подпапка контейнера (root_prefix)' }), rootIn),
            el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Парольная фраза E2EE (passphrase)' }), passphraseIn),
            el(
              'div',
              { className: 'form-field' },
              el('label', { className: 'form-label', text: 'Соль Argon2id (salt)' }),
              saltIn,
              el('span', {
                className: 'form-hint',
                text: !isEdit
                  ? 'Сгенерирована случайная 16-байтная соль (можно изменить). Сохраните и парольную фразу, и соль — без них расшифровка невозможна.'
                  : 'Сохраните и парольную фразу, и соль — без обоих значений расшифровка невозможна.',
              }),
            ),
          ),
        );

        fieldGetters = () => {
          const baseId = (baseSelect ? baseSelect.value : baseTextIn.value).trim();
          if (!baseId) {
            toast('Выберите базовое хранилище для E2EE Crypt', 'warn');
            return { valid: false };
          }
          if (!isEdit && !passphraseIn.value) {
            toast('Укажите парольную фразу E2EE для создания шифрованного контейнера', 'warn');
            return { valid: false };
          }
          const creds = {};
          if (passphraseIn.value) {
            creds.passphrase = passphraseIn.value;
          }
          return {
            valid: true,
            config: {
              base_endpoint_id: baseId,
              filename_encryption: nameEncSelect.value,
              salt: saltIn.value.trim(),
              root_prefix: rootIn.value.trim(),
            },
            credentials: creds,
          };
        };
        return;
      }

      // gdrive / dropbox
      const rootLabel = kind === 'gdrive' ? 'ID корневой папки (опционально)' : 'Корневой путь (например: /CloudDock)';
      const rootKey = kind === 'gdrive' ? 'root_folder_id' : 'root_path';
      const rootIn = el('input', { className: 'input mono', type: 'text', value: cfgInit[rootKey] || '', placeholder: kind === 'gdrive' ? 'root' : '/CloudDock' });
      const clientIdIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.client_id || '', placeholder: 'OAuth Client ID (для OAuth2 и автообновления)' });
      const accessIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Access Token') });
      const refreshIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Refresh Token (опционально)') });
      const secretIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Client Secret (опционально)') });

      dynamicHost.appendChild(
        buildOAuthPanel({
          kind,
          getClientId: () => clientIdIn.value,
          getClientSecret: () => secretIn.value,
        }),
      );
      dynamicHost.appendChild(
        el(
          'div',
          { className: 'form-grid' },
          el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: rootLabel }), rootIn),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Client ID' }), clientIdIn),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Client Secret' }), secretIn),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Access Token' }), accessIn),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Refresh Token' }), refreshIn),
        ),
      );

      fieldGetters = () => {
        const creds = {};
        if (accessIn.value.trim()) {
          creds.access_token = accessIn.value.trim();
        }
        if (refreshIn.value.trim()) {
          creds.refresh_token = refreshIn.value.trim();
        }
        if (secretIn.value.trim()) {
          creds.client_secret = secretIn.value.trim();
        }
        return {
          valid: true,
          config: { [rootKey]: rootIn.value.trim(), client_id: clientIdIn.value.trim() },
          credentials: creds,
        };
      };
    }

    kindSelect.addEventListener('change', renderProviderFields);
    renderProviderFields();

    const saveBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-primary',
        on: {
          click: async () => {
            const epName = nameInput.value.trim();
            if (!epName) {
              toast('Введите название хранилища', 'warn');
              return;
            }
            const extracted = fieldGetters();
            if (!extracted.valid) {
              return;
            }
            const hosts = allowedHostsInput.value
              .split(/[,\s]+/)
              .map((s) => s.trim())
              .filter(Boolean);

            const payload = {
              name: epName,
              kind: extracted.kindOverride || kindSelect.value,
              config: extracted.config,
              allowed_hosts: hosts,
            };
            if (Object.keys(extracted.credentials).length > 0) {
              payload.credentials = extracted.credentials;
            }

            saveBtn.disabled = true;
            try {
              if (currentEndpointId) {
                await api.updateEndpoint(currentEndpointId, payload);
                toast(`Хранилище обновлено: ${epName}`, 'ok');
              } else {
                await api.createEndpoint(payload);
                toast(`Хранилище добавлено: ${epName}`, 'ok');
              }
              closeModal();
              loadEndpoints();
            } catch (err) {
              toast(err.message || 'Не удалось сохранить хранилище', 'danger');
              saveBtn.disabled = false;
            }
          },
        },
      },
      icon('check', 'cd-icon-sm'),
      isEdit ? 'Сохранить' : 'Подключить',
    );

    const modalTitle = isEdit
      ? `Настройка хранилища: ${existing.name}`
      : preset
        ? `Подключение пресета: ${preset.name}`
        : opts.nasMode
          ? 'Подключить личный NAS (SMB / SFTP / FTPS / WebDAV / Seafile)'
          : 'Подключить хранилище';

    openModal({
      title: modalTitle,
      body: [
        nasQuickBar,
        presetHintBanner,
        el(
          'div',
          { className: 'form-grid' },
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Название хранилища' }), nameInput),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Тип провайдера' }), kindSelect),
        ),
        dynamicHost,
        el(
          'div',
          { className: 'form-field' },
          el('label', { className: 'form-label', text: 'Разрешённые хосты для NetGuard (опционально)' }),
          allowedHostsInput,
          el('span', { className: 'form-hint', text: 'Оставьте пустым для автоматического определения по адресу хранилища.' }),
        ),
      ].filter(Boolean),
      footer: [
        el('button', { type: 'button', className: 'btn', text: 'Отмена', on: { click: closeModal } }),
        saveBtn,
      ],
      wide: true,
    });
  }

  return () => {
    destroyed = true;
  };
}
