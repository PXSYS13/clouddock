// View 7: Безопасность и сеть (#/security)
// Audit status cards (Vault AES-256-GCM, NetGuard Default-Deny, Telemetry 0),
// Outbound allowlist rules CRUD, Live NetGuard feed from logs/network.log + SSE netguard.entry.

import { api } from '../api.js';
import {
  badge,
  clear,
  closeModal,
  confirmModal,
  el,
  emptyState,
  formatDateTime,
  icon,
  loadingState,
  openModal,
  toast,
} from '../ui.js';

export function renderSecurity(root, app) {
  let destroyed = false;
  let secStatus = null;
  let settings = { bandwidth_limit_kbps: 0, preserve_versions_default: false };
  let settingsLoaded = false;
  let settingsLoadError = '';
  let rules = [];
  let logs = [];
  let decisionFilter = 'ALL';
  let livePaused = false;

  const kpiHost = el('section', { className: 'kpi-grid' });
  const settingsCard = el('section', { className: 'card stack' });
  const backupCard = el('section', { className: 'card stack' });
  const rulesCard = el('section', { className: 'card stack' });
  const logsCard = el('section', { className: 'card stack' });

  root.appendChild(kpiHost);
  root.appendChild(settingsCard);
  root.appendChild(backupCard);
  root.appendChild(rulesCard);
  root.appendChild(logsCard);

  const refreshBtn = el(
    'button',
    { type: 'button', className: 'btn', on: { click: () => loadAll() } },
    icon('refresh', 'cd-icon-sm'),
    'Обновить',
  );
  const addRuleBtn = el(
    'button',
    { type: 'button', className: 'btn btn-primary', on: { click: () => openAddRuleModal() } },
    icon('plus', 'cd-icon-sm'),
    'Добавить правило',
  );
  app.setTopbarActions([refreshBtn, addRuleBtn]);

  const unsub = app.subscribe((evType, payload) => {
    if (destroyed || livePaused) {
      return;
    }
    if (evType === 'netguard.entry' && payload && typeof payload === 'object') {
      logs.unshift(payload);
      if (logs.length > 300) {
        logs.length = 300;
      }
      renderStatusCards();
      renderLogsTable();
    }
  });

  renderBackupCard();
  loadAll();

  async function loadAll() {
    clear(settingsCard);
    clear(rulesCard);
    clear(logsCard);
    settingsCard.appendChild(loadingState('Загрузка настроек передачи…'));
    rulesCard.appendChild(loadingState('Загрузка правил NetGuard…'));
    logsCard.appendChild(loadingState('Чтение журнала logs/network.log…'));

    const [stRes, rulesRes, logsRes, settingsRes] = await Promise.allSettled([
      api.getSecurityStatus(),
      api.listSecurityRules(),
      api.listSecurityLogs(decisionFilter, 200),
      api.getSettings(),
    ]);
    if (destroyed) {
      return;
    }

    const failed = [
      ['статус безопасности', stRes],
      ['правила NetGuard', rulesRes],
      ['журнал сети', logsRes],
      ['настройки передачи', settingsRes],
    ].filter(([, r]) => r.status === 'rejected');

    if (failed.length > 0) {
      const names = failed.map(([label]) => label).join(', ');
      const firstReason = failed[0][1].reason?.message || 'ошибка запроса';
      toast(`Не удалось загрузить данные (${names}): ${firstReason}`, 'danger', 6000);
    }

    secStatus = stRes.status === 'fulfilled' ? stRes.value : null;
    rules = rulesRes.status === 'fulfilled' ? rulesRes.value : [];
    logs = logsRes.status === 'fulfilled' ? logsRes.value : [];
    if (settingsRes.status === 'fulfilled' && settingsRes.value) {
      settingsLoaded = true;
      settingsLoadError = '';
      settings = {
        bandwidth_limit_kbps: Number(settingsRes.value.bandwidth_limit_kbps) || 0,
        preserve_versions_default: Boolean(settingsRes.value.preserve_versions_default),
      };
    } else {
      settingsLoaded = false;
      settingsLoadError =
        settingsRes.status === 'rejected'
          ? settingsRes.reason?.message || 'ошибка запроса'
          : 'сервер вернул пустой ответ';
    }

    renderStatusCards();
    renderSettingsCard();
    renderRulesTable();
    renderLogsTable();
  }

  function renderSettingsCard() {
    clear(settingsCard);
    if (!settingsLoaded) {
      settingsCard.appendChild(
        el(
          'div',
          { className: 'card-header' },
          el(
            'div',
            {},
            el('h2', { className: 'card-title' }, icon('jobs', 'cd-icon-sm'), 'Лимит скорости и версионирование'),
            el('p', {
              className: 'card-subtitle',
              text: 'Глобальное ограничение канала для всех загрузок/скачиваний и защита от перезаписи старых версий файлов',
            }),
          ),
          badge('Ошибка загрузки', 'danger'),
        ),
      );
      settingsCard.appendChild(
        el(
          'div',
          { className: 'alert alert-danger' },
          icon('alert', 'cd-icon-sm'),
          el('span', {
            text: `Не удалось загрузить настройки передачи (${settingsLoadError || 'ошибка запроса'}). Сохранение отключено, чтобы не перезаписать текущие значения нулями.`,
          }),
        ),
      );
      settingsCard.appendChild(
        el(
          'div',
          { className: 'btn-row' },
          el(
            'button',
            { type: 'button', className: 'btn btn-primary', on: { click: () => loadAll() } },
            icon('refresh', 'cd-icon-sm'),
            'Повторить',
          ),
        ),
      );
      return;
    }
    const currentKbps = Math.max(0, Number(settings.bandwidth_limit_kbps) || 0);
    const preserveVersions = Boolean(settings.preserve_versions_default);

    const limitInput = el('input', {
      className: 'input mono',
      type: 'number',
      min: '0',
      step: '64',
      value: String(currentKbps),
      placeholder: '0 = без лимита',
    });

    const versionsCb = el('input', {
      type: 'checkbox',
      checked: preserveVersions,
    });

    const quickOptions = [
      { kbps: 0, label: 'Без лимита' },
      { kbps: 1024, label: '1 МБ/с (1024)' },
      { kbps: 5120, label: '5 МБ/с (5120)' },
      { kbps: 20480, label: '20 МБ/с (20480)' },
    ];

    const chipButtons = [];
    const syncChipStates = () => {
      const val = Math.max(0, Math.round(Number(limitInput.value) || 0));
      for (const item of chipButtons) {
        item.btn.classList.toggle('is-active', val === item.kbps);
      }
    };

    const chipsBar = el('div', { className: 'chip-bar' });
    for (const opt of quickOptions) {
      const btn = el('button', {
        type: 'button',
        className: currentKbps === opt.kbps ? 'chip is-active' : 'chip',
        text: opt.label,
        on: {
          click: () => {
            limitInput.value = String(opt.kbps);
            syncChipStates();
          },
        },
      });
      chipButtons.push({ kbps: opt.kbps, btn });
      chipsBar.appendChild(btn);
    }
    limitInput.addEventListener('input', syncChipStates);

    const saveBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-primary',
        on: {
          click: async () => {
            const rawVal = Number(limitInput.value);
            if (!Number.isFinite(rawVal) || rawVal < 0) {
              toast('Лимит скорости должен быть неотрицательным числом (КБ/с)', 'warn');
              return;
            }
            const nextKbps = Math.round(rawVal);
            const nextVersions = Boolean(versionsCb.checked);
            saveBtn.disabled = true;
            try {
              const updated = await api.updateSettings({
                bandwidth_limit_kbps: nextKbps,
                preserve_versions_default: nextVersions,
              });
              settings = {
                bandwidth_limit_kbps: Number(updated?.bandwidth_limit_kbps ?? nextKbps) || 0,
                preserve_versions_default: Boolean(updated?.preserve_versions_default ?? nextVersions),
              };
              toast('Настройки передачи и версионирования сохранены', 'ok');
              renderSettingsCard();
            } catch (err) {
              toast(err.message || 'Не удалось сохранить настройки', 'danger');
              saveBtn.disabled = false;
            }
          },
        },
      },
      icon('check', 'cd-icon-sm'),
      'Сохранить настройки',
    );

    settingsCard.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('jobs', 'cd-icon-sm'), 'Лимит скорости и версионирование'),
          el('p', {
            className: 'card-subtitle',
            text: 'Глобальное ограничение канала для всех загрузок/скачиваний и защита от перезаписи старых версий файлов',
          }),
        ),
        el(
          'div',
          { className: 'tags-row' },
          badge(currentKbps > 0 ? `Лимит: ${currentKbps} КБ/с` : 'Без лимита скорости', currentKbps > 0 ? 'cyan' : 'ok'),
          badge(preserveVersions ? 'Версии: вкл' : 'Версии: выкл', preserveVersions ? 'ok' : ''),
        ),
      ),
    );

    settingsCard.appendChild(
      el(
        'div',
        { className: 'form-grid' },
        el(
          'div',
          { className: 'form-field' },
          el('label', { className: 'form-label', text: 'Ограничение скорости (КБ/с, 0 = без лимита)' }),
          limitInput,
        ),
        el(
          'div',
          { className: 'form-field' },
          el('label', { className: 'form-label', text: 'Быстрый выбор лимита' }),
          chipsBar,
        ),
      ),
    );

    settingsCard.appendChild(
      el(
        'label',
        { className: 'checkbox-row' },
        versionsCb,
        el('span', { text: 'Сохранять старые версии файлов (.clouddock_versions)' }),
      ),
    );

    settingsCard.appendChild(el('div', { className: 'btn-row' }, saveBtn));
  }

  function renderBackupCard() {
    clear(backupCard);

    const exportPassIn = el('input', {
      className: 'input',
      type: 'password',
      placeholder: 'Минимум 8 символов (Argon2id + AES-256-GCM)',
    });
    const exportConfirmIn = el('input', {
      className: 'input',
      type: 'password',
      placeholder: 'Повторите парольную фразу',
    });
    const exportBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-primary',
        on: {
          click: async () => {
            const pass = exportPassIn.value;
            const confirmPass = exportConfirmIn.value;
            if (!pass || pass.length < 8) {
              toast('Парольная фраза должна содержать не менее 8 символов', 'warn');
              return;
            }
            if (pass !== confirmPass) {
              toast('Парольные фразы не совпадают', 'warn');
              return;
            }

            exportBtn.disabled = true;
            try {
              const res = await api.exportConfig(pass);
              const filename = (res && res.filename) || 'clouddock-backup.cdbackup';
              const bundleText =
                typeof res?.bundle === 'string'
                  ? res.bundle
                  : JSON.stringify(res && res.bundle !== undefined ? res.bundle : res, null, 2);

              const blob = new Blob([bundleText], { type: 'application/json;charset=utf-8' });
              const objUrl = URL.createObjectURL(blob);
              const link = el('a', {
                href: objUrl,
                attrs: { download: filename },
              });
              document.body.appendChild(link);
              link.click();
              link.remove();
              window.setTimeout(() => URL.revokeObjectURL(objUrl), 10000);

              exportPassIn.value = '';
              exportConfirmIn.value = '';
              toast(`Зашифрованный бэкап экспортирован: ${filename}`, 'ok', 6000);
            } catch (err) {
              toast(err.message || 'Не удалось экспортировать конфигурацию', 'danger', 6000);
            } finally {
              exportBtn.disabled = false;
            }
          },
        },
      },
      icon('download', 'cd-icon-sm'),
      'Экспортировать .cdbackup',
    );

    const importFileIn = el('input', {
      className: 'input',
      type: 'file',
      attrs: { accept: '.cdbackup,.json,application/json' },
    });
    const importPassIn = el('input', {
      className: 'input',
      type: 'password',
      placeholder: 'Парольная фраза от файла .cdbackup',
    });
    const overwriteCb = el('input', {
      type: 'checkbox',
      checked: false,
    });
    const importBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-cyan',
        on: {
          click: async () => {
            const file = importFileIn.files && importFileIn.files[0];
            if (!file) {
              toast('Выберите файл резервной копии (.cdbackup)', 'warn');
              return;
            }
            const passphrase = importPassIn.value;
            if (!passphrase) {
              toast('Введите парольную фразу для расшифровки файла бэкапа', 'warn');
              return;
            }

            importBtn.disabled = true;
            try {
              const rawText = await file.text();
              let bundle;
              try {
                bundle = JSON.parse(rawText);
              } catch (_) {
                toast('Выбранный файл не является корректным JSON (.cdbackup)', 'danger', 6000);
                return;
              }

              const res = await api.importConfig({
                passphrase,
                bundle,
                overwrite: Boolean(overwriteCb.checked),
              });
              const epCnt = res?.endpoints_imported || 0;
              const pinCnt = res?.pinned_imported || 0;
              const jobCnt = res?.jobs_imported || 0;
              const ruleCnt = res?.rules_imported || 0;
              const setCnt = res?.settings_imported || 0;

              importPassIn.value = '';
              importFileIn.value = '';
              toast(
                `Импорт завершён: хранилищ ${epCnt}, папок ПК ${pinCnt}, заданий ${jobCnt}, правил NetGuard ${ruleCnt}, настроек ${setCnt}`,
                'ok',
                8000,
              );
              loadAll();
            } catch (err) {
              toast(err.message || 'Не удалось импортировать конфигурацию', 'danger', 6500);
            } finally {
              importBtn.disabled = false;
            }
          },
        },
      },
      icon('upload', 'cd-icon-sm'),
      'Импортировать .cdbackup',
    );

    backupCard.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('archive', 'cd-icon-sm'), 'Портативный зашифрованный бэкап (.cdbackup)'),
          el('p', {
            className: 'card-subtitle',
            text: 'Экспорт и перенос всех хранилищ, токенов, папок ПК, заданий, правил NetGuard и настроек с шифрованием Argon2id + AES-256-GCM',
          }),
        ),
        badge('Argon2id + AES-256-GCM', 'cyan'),
      ),
    );

    backupCard.appendChild(
      el(
        'div',
        { className: 'split-grid' },
        el(
          'div',
          { className: 'pinned-card' },
          el('strong', { text: 'Экспорт конфигурации' }),
          el('span', {
            className: 'form-hint',
            text: 'Все сохранённые пароли и OAuth-токены перешифровываются заданной парольной фразой в единый портативный файл.',
          }),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Парольная фраза (от 8 символов)' }), exportPassIn),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Подтверждение парольной фразы' }), exportConfirmIn),
          el('div', { className: 'btn-row' }, exportBtn),
        ),
        el(
          'div',
          { className: 'pinned-card' },
          el('strong', { text: 'Импорт конфигурации' }),
          el('span', {
            className: 'form-hint',
            text: 'Восстановление конфигурации на новом ПК. По умолчанию существующие записи с теми же ID пропускаются.',
          }),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Файл бэкапа (.cdbackup)' }), importFileIn),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Парольная фраза' }), importPassIn),
          el(
            'label',
            { className: 'checkbox-row' },
            overwriteCb,
            el('span', { text: 'Перезаписывать существующие хранилища/задания (overwrite)' }),
          ),
          el('div', { className: 'btn-row' }, importBtn),
        ),
      ),
    );
  }

  function renderStatusCards() {
    clear(kpiHost);
    const st = secStatus || {};
    const vaultCipher = st.vault_cipher || st.vault?.cipher || 'AES-256-GCM';
    const vaultLocked = Boolean(st.vault_locked ?? st.vault?.locked);
    const ngMode = st.netguard_mode || st.netguard?.mode || 'Default-Deny';
    const allowCount =
      st.allowed_count ??
      st.netguard?.allowed ??
      logs.filter((l) => String(l.decision).toUpperCase() === 'ALLOW').length;
    const blockCount =
      st.blocked_count ??
      st.netguard?.blocked ??
      logs.filter((l) => String(l.decision).toUpperCase() === 'BLOCK').length;

    kpiHost.appendChild(
      el(
        'div',
        { className: 'kpi-card' },
        el('div', { className: 'kpi-top' }, el('span', { text: 'Шифрование Vault' }), icon('lock', 'cd-icon-sm')),
        el('div', { className: 'kpi-value', text: vaultCipher }),
        el('div', { className: 'kpi-meta', text: vaultLocked ? 'Статус: Заблокирован' : 'HKDF-подключи · AAD привязка к эндпоинту' }),
      ),
    );

    kpiHost.appendChild(
      el(
        'div',
        { className: 'kpi-card' },
        el('div', { className: 'kpi-top' }, el('span', { text: 'Сетевой замок (NetGuard)' }), icon('shield', 'cd-icon-sm')),
        el('div', { className: 'kpi-value', text: ngMode }),
        el('div', { className: 'kpi-meta', text: `Правил: ${rules.length} · ALLOW: ${allowCount} · BLOCK: ${blockCount}` }),
      ),
    );

    kpiHost.appendChild(
      el(
        'div',
        { className: 'kpi-card' },
        el('div', { className: 'kpi-top' }, el('span', { text: 'Телеметрия и внешние CDN' }), icon('check', 'cd-icon-sm')),
        el('div', { className: 'kpi-value text-ok', text: '0 — отключена' }),
        el('div', { className: 'kpi-meta', text: 'Локальный интерфейс 127.0.0.1 · Strict CSP · Ноль фоновых запросов' }),
      ),
    );
  }

  function renderRulesTable() {
    clear(rulesCard);
    rulesCard.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('shield', 'cd-icon-sm'), `Белый список исходящих подключений (${rules.length})`),
          el('p', { className: 'card-subtitle', text: 'Любое подключение вне этого списка немедленно блокируется NetGuard и фиксируется в журнале' }),
        ),
        el(
          'button',
          { type: 'button', className: 'btn btn-sm btn-primary', on: { click: () => openAddRuleModal() } },
          icon('plus', 'cd-icon-sm'),
          'Новое правило',
        ),
      ),
    );

    if (rules.length === 0) {
      rulesCard.appendChild(
        emptyState('shield', 'Пользовательских правил пока нет', 'Правила для подключённых хранилищ создаются автоматически, либо добавьте правило вручную.'),
      );
      return;
    }

    const tbody = el('tbody');
    for (const rule of rules) {
      const portsTxt = Array.isArray(rule.ports) && rule.ports.length > 0 ? rule.ports.join(', ') : 'Все';
      const delBtn = el(
        'button',
        {
          type: 'button',
          className: 'btn btn-danger-soft btn-sm',
          on: {
            click: async () => {
              const ok = await confirmModal({
                title: `Удалить правило «${rule.host_pattern}»?`,
                message: 'Исходящие соединения к этому хосту будут заблокированы NetGuard, если нет другого разрешающего правила.',
                confirmText: 'Удалить правило',
                confirmTone: 'danger',
              });
              if (!ok) {
                return;
              }
              try {
                await api.deleteSecurityRule(rule.id);
                toast('Правило NetGuard удалено', 'ok');
                loadAll();
              } catch (err) {
                toast(err.message || 'Ошибка удаления правила', 'danger');
              }
            },
          },
        },
        icon('trash', 'cd-icon-sm'),
        'Удалить',
      );

      tbody.appendChild(
        el(
          'tr',
          {},
          el('td', { className: 'cell-path', text: rule.host_pattern || '' }),
          el('td', { className: 'mono tabular', text: portsTxt }),
          el('td', {}, rule.allow_lan_ip ? badge('LAN разрешён', 'warn') : badge('Только публичные IP', 'ok')),
          el('td', { className: 'text-secondary', text: rule.reason || '—' }),
          el('td', {}, badge(rule.enabled === false ? 'Выкл' : 'Активно', rule.enabled === false ? '' : 'ok')),
          el('td', { className: 'tabular cell-nowrap', text: formatDateTime(rule.created_at) }),
          el('td', {}, delBtn),
        ),
      );
    }

    rulesCard.appendChild(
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
              el('th', { text: 'Шаблон хоста' }),
              el('th', { text: 'Порты' }),
              el('th', { text: 'Локальная сеть' }),
              el('th', { text: 'Причина' }),
              el('th', { text: 'Статус' }),
              el('th', { text: 'Создано' }),
              el('th', { text: 'Действия' }),
            ),
          ),
          tbody,
        ),
      ),
    );
  }

  function renderLogsTable() {
    clear(logsCard);

    const chips = el(
      'div',
      { className: 'chip-bar' },
      ...[
        { id: 'ALL', label: 'ALL (Все)' },
        { id: 'ALLOW', label: 'ALLOW (Разрешено)' },
        { id: 'BLOCK', label: 'BLOCK (Заблокировано)' },
      ].map((f) =>
        el('button', {
          type: 'button',
          className: decisionFilter === f.id ? 'chip is-active' : 'chip',
          text: f.label,
          on: {
            click: async () => {
              decisionFilter = f.id;
              try {
                logs = await api.listSecurityLogs(decisionFilter, 200);
              } catch (err) {
                toast(err?.message || 'Не удалось загрузить журнал сети', 'danger', 6000);
              }
              if (!destroyed) {
                renderLogsTable();
              }
            },
          },
        }),
      ),
    );

    const pauseBtn = el(
      'button',
      {
        type: 'button',
        className: livePaused ? 'btn btn-cyan btn-sm' : 'btn btn-sm',
        text: livePaused ? 'Возобновить поток SSE' : 'Пауза потока',
        on: {
          click: () => {
            livePaused = !livePaused;
            renderLogsTable();
          },
        },
      },
    );

    logsCard.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('shield', 'cd-icon-sm'), 'Живой журнал NetGuard (logs/network.log)'),
          el('p', { className: 'card-subtitle', text: 'Каждое TCP/HTTP подключение обновляется в реальном времени по SSE (netguard.entry)' }),
        ),
        el('div', { className: 'btn-row' }, chips, pauseBtn),
      ),
    );

    const visible = logs.filter((entry) => {
      if (decisionFilter === 'ALL') {
        return true;
      }
      return String(entry.decision || '').toUpperCase() === decisionFilter;
    });

    if (visible.length === 0) {
      logsCard.appendChild(emptyState('shield', 'Сетевых записей по выбранному фильтру нет', 'Журнал наполняется при любом исходящем соединении провайдеров.'));
      return;
    }

    const tbody = el('tbody');
    for (const entry of visible.slice(0, 200)) {
      const dec = String(entry.decision || '').toUpperCase();
      const target = entry.port ? `${entry.host || ''}:${entry.port}` : entry.host || '—';
      const detail = [entry.method, entry.path].filter(Boolean).join(' ') || '—';
      const note = entry.reason || entry.rule || '—';

      tbody.appendChild(
        el(
          'tr',
          {},
          el('td', { className: 'tabular cell-nowrap', text: formatDateTime(entry.ts) }),
          el('td', {}, badge(dec || 'INFO', dec === 'BLOCK' ? 'danger' : dec === 'ALLOW' ? 'ok' : '')),
          el('td', { className: 'mono cell-nowrap', text: entry.proto || 'tcp' }),
          el('td', { className: 'cell-path', text: target }),
          el('td', { className: 'mono cell-nowrap muted', text: entry.ip || '—' }),
          el('td', { className: 'cell-path text-secondary', text: detail }),
          el('td', { className: dec === 'BLOCK' ? 'text-danger' : 'text-secondary', text: note }),
          el('td', { className: 'tabular cell-nowrap', text: entry.duration_ms ? `${entry.duration_ms} мс` : '—' }),
        ),
      );
    }

    logsCard.appendChild(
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
              el('th', { text: 'Время' }),
              el('th', { text: 'Решение' }),
              el('th', { text: 'Протокол' }),
              el('th', { text: 'Хост:Порт' }),
              el('th', { text: 'IP' }),
              el('th', { text: 'Запрос' }),
              el('th', { text: 'Правило / Причина' }),
              el('th', { text: 'Время откл.' }),
            ),
          ),
          tbody,
        ),
      ),
    );
  }

  function openAddRuleModal() {
    const hostIn = el('input', {
      className: 'input mono',
      type: 'text',
      placeholder: 'Например: webdav.yandex.ru или 192.168.1.10',
    });
    const portsIn = el('input', {
      className: 'input mono',
      type: 'text',
      value: '443',
      placeholder: 'Через запятую: 443, 22, 21',
    });
    const reasonIn = el('input', {
      className: 'input',
      type: 'text',
      placeholder: 'Например: Домашний Synology NAS',
    });
    const lanCb = el('input', { type: 'checkbox', checked: false });
    const enabledCb = el('input', { type: 'checkbox', checked: true });

    const saveBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-primary',
        on: {
          click: async () => {
            const hp = hostIn.value.trim();
            if (!hp) {
              toast('Укажите шаблон хоста или IP-адрес', 'warn');
              return;
            }
            const rawPorts = portsIn.value.trim();
            const ports = [];
            if (rawPorts) {
              const tokens = rawPorts.split(/[,\s]+/).filter(Boolean);
              if (tokens.length === 0) {
                toast('Некорректный порт: укажите числа от 1 до 65535 через запятую', 'warn');
                return;
              }
              for (const token of tokens) {
                if (!/^\d+$/.test(token)) {
                  toast('Некорректный порт: укажите числа от 1 до 65535 через запятую', 'warn');
                  return;
                }
                const n = Number(token);
                if (!Number.isInteger(n) || n < 1 || n > 65535) {
                  toast('Некорректный порт: укажите числа от 1 до 65535 через запятую', 'warn');
                  return;
                }
                if (!ports.includes(n)) {
                  ports.push(n);
                }
              }
            }

            saveBtn.disabled = true;
            try {
              await api.createSecurityRule({
                host_pattern: hp,
                ports,
                allow_lan_ip: lanCb.checked,
                enabled: enabledCb.checked,
                reason: reasonIn.value.trim(),
              });
              toast(`Правило NetGuard добавлено: ${hp}`, 'ok');
              closeModal();
              loadAll();
            } catch (err) {
              toast(err.message || 'Не удалось создать правило', 'danger');
              saveBtn.disabled = false;
            }
          },
        },
      },
      icon('check', 'cd-icon-sm'),
      'Сохранить правило',
    );

    openModal({
      title: 'Новое правило NetGuard (Allowlist)',
      body: [
        el(
          'div',
          { className: 'form-grid' },
          el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Шаблон хоста / IP' }), hostIn),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Разрешённые порты' }), portsIn),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Комментарий / причина' }), reasonIn),
        ),
        el('label', { className: 'checkbox-row' }, lanCb, el('span', { text: 'Разрешить частные LAN IP (RFC1918 — нужно для локального NAS)' })),
        el('label', { className: 'checkbox-row' }, enabledCb, el('span', { text: 'Правило активно' })),
      ],
      footer: [
        el('button', { type: 'button', className: 'btn', text: 'Отмена', on: { click: closeModal } }),
        saveBtn,
      ],
    });
  }

  return () => {
    destroyed = true;
    unsub();
  };
}
