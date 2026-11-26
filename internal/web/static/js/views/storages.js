// View 3: Облака и NAS (#/storages)
// Supports Local, WebDAV, FTP/FTPS (TLS default + plaintext warning), SFTP (TOFU host key probe),
// S3-compatible, Yandex Disk REST, Google Drive, Dropbox + Remote File Browser.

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

const PROVIDER_KINDS = [
  { value: 'local', label: 'Локальный диск / папка' },
  { value: 'webdav', label: 'WebDAV (Яндекс / Mail.ru / Nextcloud / NAS)' },
  { value: 'ftps', label: 'FTPS — FTP over TLS (рекомендуется для NAS)' },
  { value: 'ftp', label: 'FTP — открытый (только доверенная LAN)' },
  { value: 'sftp', label: 'SFTP (SSH — NAS / VPS)' },
  { value: 's3', label: 'S3-совместимое (AWS / Yandex OS / MinIO / B2 / R2)' },
  { value: 'yadisk', label: 'Яндекс.Диск REST API v1' },
  { value: 'gdrive', label: 'Google Drive REST API v3' },
  { value: 'dropbox', label: 'Dropbox API v2' },
];

export function renderStorages(root, app) {
  let destroyed = false;
  let endpoints = [];

  const gridHost = el('div');
  root.appendChild(gridHost);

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
      on: { click: () => openEndpointModal(null, { presetKind: 'sftp', nasMode: true }) },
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
  loadEndpoints().then(() => {
    if (!destroyed && hint && hint.openAdd) {
      openEndpointModal(null, hint);
    }
  });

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
            'Подключите локальный диск, облако (Яндекс.Диск, Mail.ru WebDAV, Google Drive, Dropbox, S3) или личный NAS (SFTP/FTPS/WebDAV).',
            el(
              'div',
              { className: 'btn-row' },
              el('button', { type: 'button', className: 'btn btn-primary', on: { click: () => openEndpointModal(null, {}) } }, icon('plus', 'cd-icon-sm'), 'Добавить облако'),
              el('button', { type: 'button', className: 'btn btn-cyan', on: { click: () => openEndpointModal(null, { presetKind: 'sftp', nasMode: true }) } }, icon('server', 'cd-icon-sm'), 'Подключить NAS'),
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
    const endpointSummary =
      cfg.root_path ||
      cfg.url ||
      cfg.endpoint_url ||
      cfg.endpoint ||
      (cfg.host ? `${cfg.host}:${cfg.port || (ep.kind === 'sftp' ? '22' : '21')}` : '') ||
      cfg.bucket ||
      '—';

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
          el('span', { className: 'storage-icon' }, icon(ep.kind === 'local' ? 'hardDrive' : ep.kind === 'sftp' || ep.kind === 'ftp' || ep.kind === 'ftps' ? 'server' : 'cloud')),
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
    const initialKind = existing ? existing.kind : opts.presetKind || 'webdav';
    const cfgInit = existing && existing.config ? { ...existing.config } : {};

    const nameInput = el('input', {
      className: 'input',
      type: 'text',
      value: existing ? existing.name || '' : '',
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

    const nasQuickBar = opts.nasMode && !isEdit
      ? el(
          'div',
          { className: 'preset-row' },
          el('span', { className: 'form-hint', text: 'Протокол NAS:' }),
          ...[
            { kind: 'sftp', label: 'SFTP (SSH + TOFU)' },
            { kind: 'ftps', label: 'FTPS (TLS)' },
            { kind: 'webdav', label: 'WebDAV (HTTPS)' },
          ].map((item) =>
            el('button', {
              type: 'button',
              className: 'chip',
              text: item.label,
              on: {
                click: () => {
                  kindSelect.value = item.kind;
                  renderProviderFields();
                },
              },
            }),
          ),
        )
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

        const presets = el(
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

        dynamicHost.appendChild(presets);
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
          return {
            valid: true,
            config: {
              url: urlIn.value.trim(),
              username: userIn.value.trim(),
              root_path: rootIn.value.trim(),
            },
            credentials: creds,
          };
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
          return {
            valid: true,
            kindOverride: isPlain ? 'ftp' : 'ftps',
            config: {
              host: hostIn.value.trim(),
              port: String(Number(portIn.value) || 21),
              username: userIn.value.trim(),
              root_path: rootIn.value.trim(),
              tls_mode: tlsSelect.value,
              allow_insecure_plaintext: isPlain ? 'true' : 'false',
            },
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
          return {
            valid: true,
            config: {
              host: hostIn.value.trim(),
              port: String(Number(portIn.value) || 22),
              username: userIn.value.trim(),
              root_path: rootIn.value.trim(),
              host_key_fingerprint: fpIn.value.trim(),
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

        const presets = el(
          'div',
          { className: 'preset-row' },
          el('span', { className: 'form-hint', text: 'Пресеты S3:' }),
          ...[
            { label: 'Yandex Object Storage', ep: schemeUrl('https', 'storage.yandexcloud.net'), reg: 'ru-central1', ps: false },
            { label: 'MinIO (LAN)', ep: schemeUrl('http', '192.168.1.10:9000'), reg: 'us-east-1', ps: true },
            { label: 'AWS S3', ep: schemeUrl('https', 's3.amazonaws.com'), reg: 'us-east-1', ps: false },
            { label: 'Backblaze B2', ep: schemeUrl('https', 's3.us-west-004.backblazeb2.com'), reg: 'us-west-004', ps: false },
            { label: 'Cloudflare R2', ep: schemeUrl('https', '<account>.r2.cloudflarestorage.com'), reg: 'auto', ps: false },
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

        dynamicHost.appendChild(presets);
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
          return {
            valid: true,
            config: {
              endpoint_url: endpointIn.value.trim(),
              region: regionIn.value.trim() || 'us-east-1',
              bucket: bucketIn.value.trim(),
              prefix: prefixIn.value.trim(),
              path_style: pathStyleCb.checked ? 'true' : 'false',
            },
            credentials: creds,
          };
        };
        return;
      }

      if (kind === 'yadisk') {
        const rootIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.root_path || '/CloudDock', placeholder: '/CloudDock или app:/' });
        const tokenIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('OAuth-токен Яндекс.Диска') });
        dynamicHost.appendChild(
          el(
            'div',
            { className: 'form-grid' },
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'OAuth-токен Яндекс.Диска' }), tokenIn),
            el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Корневая папка на диске' }), rootIn),
          ),
        );
        fieldGetters = () => {
          const creds = {};
          if (tokenIn.value.trim()) {
            creds.access_token = tokenIn.value.trim();
          }
          return { valid: true, config: { root_path: rootIn.value.trim() }, credentials: creds };
        };
        return;
      }

      // gdrive / dropbox
      const rootLabel = kind === 'gdrive' ? 'ID корневой папки (опционально)' : 'Корневой путь (например: /CloudDock)';
      const rootKey = kind === 'gdrive' ? 'root_folder_id' : 'root_path';
      const rootIn = el('input', { className: 'input mono', type: 'text', value: cfgInit[rootKey] || '', placeholder: kind === 'gdrive' ? 'root' : '/CloudDock' });
      const clientIdIn = el('input', { className: 'input mono', type: 'text', value: cfgInit.client_id || '', placeholder: 'OAuth Client ID (для автообновления токена)' });
      const accessIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Access Token') });
      const refreshIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Refresh Token (опционально)') });
      const secretIn = el('input', { className: 'input mono', type: 'password', placeholder: secretPlaceholder('Client Secret (опционально)') });

      dynamicHost.appendChild(
        el(
          'div',
          { className: 'form-grid' },
          el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: rootLabel }), rootIn),
          el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Access Token' }), accessIn),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Refresh Token' }), refreshIn),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Client ID' }), clientIdIn),
          el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Client Secret' }), secretIn),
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
              if (isEdit) {
                await api.updateEndpoint(existing.id, payload);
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

    openModal({
      title: isEdit ? `Настройка хранилища: ${existing.name}` : opts.nasMode ? 'Подключить личный NAS (SFTP / FTPS / WebDAV)' : 'Подключить хранилище',
      body: [
        nasQuickBar,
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
