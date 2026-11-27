// View 1: Центр Бэкапов (#/) — KPIs, Quotas, 4 One-Click Operations, Live Tasks, Recent Runs.

import { api } from '../api.js';
import {
  badge,
  clear,
  closeModal,
  el,
  emptyState,
  endpointStatusLabel,
  formatBytes,
  formatDateTime,
  formatDuration,
  formatSpeed,
  icon,
  isTaskActive,
  loadingState,
  openModal,
  progressBar,
  providerLabel,
  taskStateInfo,
  toast,
} from '../ui.js';
import {
  findCleanCompletedRun,
  noteCompletedRunVisit,
  renderAuthorFlagCard,
  renderAuthorPennant,
} from '../support_nudge.js';

export function renderDashboard(root, app) {
  let destroyed = false;
  let visitNotedForRun = null;
  let state = {
    status: null,
    endpoints: [],
    pinned: [],
    runs: [],
    secStatus: null,
    secLogs: [],
    settings: null,
  };

  const kpiHost = el('section', { className: 'kpi-grid' });
  const flagHost = el('div', { className: 'is-hidden' });
  const quickHost = el('section', { className: 'card' });
  const activeHost = el('section', { className: 'card' });
  const quotaHost = el('section', { className: 'card' });
  const runsHost = el('section', { className: 'card' });

  const refreshBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn',
      on: { click: () => loadAll(true) },
    },
    icon('refresh', 'cd-icon-sm'),
    'Обновить',
  );
  app.setTopbarActions([refreshBtn]);

  root.appendChild(kpiHost);
  root.appendChild(flagHost);
  root.appendChild(quickHost);
  root.appendChild(activeHost);
  root.appendChild(quotaHost);
  root.appendChild(runsHost);

  renderQuickActions();
  renderActiveTasks();

  const unsub = app.subscribe((evType) => {
    if (destroyed) {
      return;
    }
    if (evType.startsWith('task.') || evType === 'tasks.updated') {
      renderActiveTasks();
      if (
        evType === 'task.done' ||
        evType === 'task.completed' ||
        evType === 'task.failed' ||
        evType === 'task.canceled'
      ) {
        loadAll(false);
      }
    } else if (evType === 'netguard.entry') {
      renderKPIs();
    }
  });

  loadAll(false);

  async function loadAll(showSpinner) {
    if (showSpinner) {
      refreshBtn.disabled = true;
    }
    if (state.endpoints.length === 0) {
      clear(quotaHost);
      quotaHost.appendChild(loadingState('Загрузка хранилищ и квот…'));
    }

    const [statusRes, endpointsRes, pinnedRes, runsRes, secStatusRes, secLogsRes, settingsRes] = await Promise.allSettled([
      api.status(),
      api.listEndpoints(),
      api.listPinned(),
      api.listRuns(12),
      api.getSecurityStatus(),
      api.listSecurityLogs('ALL', 200),
      api.getSettings(),
    ]);

    if (destroyed) {
      return;
    }

    const failed = [
      ['статус', statusRes],
      ['хранилища', endpointsRes],
      ['папки с ПК', pinnedRes],
      ['история запусков', runsRes],
      ['безопасность', secStatusRes],
      ['журнал сети', secLogsRes],
      ['настройки передачи', settingsRes],
    ].filter(([, r]) => r.status === 'rejected');

    if (failed.length > 0) {
      const names = failed.map(([label]) => label).join(', ');
      const firstReason = failed[0][1].reason?.message || 'ошибка запроса';
      toast(`Не удалось загрузить данные (${names}): ${firstReason}`, 'danger', 6000);
    }

    state.status = statusRes.status === 'fulfilled' ? statusRes.value : null;
    state.endpoints = endpointsRes.status === 'fulfilled' ? endpointsRes.value : [];
    state.pinned = pinnedRes.status === 'fulfilled' ? pinnedRes.value : [];
    state.runs = runsRes.status === 'fulfilled' ? runsRes.value : [];
    state.secStatus = secStatusRes.status === 'fulfilled' ? secStatusRes.value : null;
    state.secLogs = secLogsRes.status === 'fulfilled' ? secLogsRes.value : [];
    state.settings = settingsRes.status === 'fulfilled' ? settingsRes.value : null;

    await app.refreshTasks();
    if (destroyed) {
      return;
    }

    renderKPIs();
    renderAuthorSection();
    renderActiveTasks();
    renderQuotaCards();
    renderRecentRuns();

    refreshBtn.disabled = false;
  }

  function renderAuthorSection() {
    clear(flagHost);
    const cleanRun = findCleanCompletedRun(state.runs, app.getActiveTasks());
    if (!cleanRun) {
      flagHost.classList.add('is-hidden');
      app.setTopbarActions([refreshBtn]);
      return;
    }
    if (visitNotedForRun !== cleanRun.id) {
      visitNotedForRun = cleanRun.id;
      noteCompletedRunVisit(cleanRun);
    }
    const pennant = renderAuthorPennant(cleanRun, () => renderAuthorSection());
    app.setTopbarActions(pennant ? [pennant, refreshBtn] : [refreshBtn]);

    const card = renderAuthorFlagCard(cleanRun, () => renderAuthorSection());
    if (card) {
      flagHost.classList.remove('is-hidden');
      flagHost.appendChild(card);
    } else {
      flagHost.classList.add('is-hidden');
    }
  }

  function renderKPIs() {
    clear(kpiHost);

    const totalEndpoints = state.endpoints.length;
    const okEndpoints = state.endpoints.filter((e) => {
      const st = String(e.status || '').toLowerCase();
      return !e.last_error && (!st || st === 'ok' || st === 'online' || st === 'connected' || st === 'ready');
    }).length;

    const totalPinned = state.pinned.length;
    const watchingPinned = state.pinned.filter((p) => p.enabled && p.watch_fs).length;

    const st = state.status || {};
    const indexedFiles =
      st.indexed_files ??
      st.total_indexed_files ??
      st.index?.files ??
      0;
    const indexedBytes =
      st.indexed_bytes ??
      st.total_indexed_bytes ??
      st.index?.bytes ??
      state.endpoints.reduce((acc, e) => acc + Math.max(0, Number(e.quota?.used_bytes) || 0), 0);

    const sec = state.secStatus || {};
    const allowedCount =
      sec.allowed_count ??
      sec.netguard?.allowed ??
      state.secLogs.filter((l) => String(l.decision).toUpperCase() === 'ALLOW').length;
    const blockedCount =
      sec.blocked_count ??
      sec.netguard?.blocked ??
      state.secLogs.filter((l) => String(l.decision).toUpperCase() === 'BLOCK').length;

    const limitKbps = Number(state.settings?.bandwidth_limit_kbps ?? st.bandwidth_limit_kbps ?? 0);
    const limitBadge = limitKbps > 0 ? badge(`Лимит скорости: ${formatBytes(limitKbps * 1024)}/с`, 'cyan') : null;

    const cards = [
      {
        label: 'Хранилищ',
        iconName: 'cloud',
        value: String(totalEndpoints),
        meta: `Доступно: ${okEndpoints} · Облака и локальные NAS`,
      },
      {
        label: 'Папок с ПК',
        iconName: 'folder',
        value: String(totalPinned),
        meta: `Мониторинг fsnotify: ${watchingPinned}`,
      },
      {
        label: 'Проиндексировано',
        iconName: 'hardDrive',
        value: formatBytes(indexedBytes),
        meta: `Файлов в индексе: ${Number(indexedFiles).toLocaleString('ru-RU')}`,
        extra: limitBadge,
      },
      {
        label: 'Сетевой замок',
        iconName: 'shield',
        value: `${allowedCount} / ${blockedCount}`,
        meta: `Разрешено: ${allowedCount} · Заблокировано: ${blockedCount}`,
      },
    ];

    for (const c of cards) {
      kpiHost.appendChild(
        el(
          'div',
          { className: 'kpi-card' },
          el('div', { className: 'kpi-top' }, el('span', { text: c.label }), icon(c.iconName, 'cd-icon-sm')),
          el('div', { className: 'kpi-value', text: c.value }),
          el('div', { className: 'kpi-meta', text: c.meta }),
          c.extra ? el('div', { className: 'tags-row' }, c.extra) : null,
        ),
      );
    }
  }

  function renderQuickActions() {
    clear(quickHost);
    quickHost.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('play', 'cd-icon-sm'), 'Быстрые операции в 1 клик'),
          el('p', { className: 'card-subtitle', text: 'Типовые сценарии бэкапа 3-2-1, архивации облаков и подключения NAS' }),
        ),
      ),
    );

    const grid = el('div', { className: 'quick-actions-grid' });

    const actions = [
      {
        title: 'Скачать облака на локальный диск',
        desc: 'Полная или инкрементальная архивация выбранных облаков на ваш ПК/диск',
        iconName: 'download',
        iconTone: '',
        onClick: () => openArchivePullModal(),
      },
      {
        title: 'Размножить по облакам (3-2-1 Fan-Out)',
        desc: 'Чтение и SHA-256 хэширование один раз с потоковой записью сразу на N хранилищ',
        iconName: 'fanout',
        iconTone: 'quick-action-icon-cyan',
        onClick: () => openFanoutModal(),
      },
      {
        title: 'Сравнить и очистить дубли',
        desc: 'Найти кросс-облачные дубликаты и освободить место с защитой последней копии',
        iconName: 'dedup',
        iconTone: 'quick-action-icon-warn',
        onClick: () => app.navigate('#/dedup'),
      },
      {
        title: 'Подключить личный NAS (SMB / SFTP / FTPS / WebDAV / Seafile)',
        desc: 'Мастер подключения домашнего сервера или NAS по SMB, SFTP (TOFU), FTPS, WebDAV или Seafile',
        iconName: 'server',
        iconTone: 'quick-action-icon-cyan',
        onClick: () => app.navigate('#/storages', { openAdd: true, presetKind: 'smb', nasMode: true }),
      },
    ];

    for (const a of actions) {
      grid.appendChild(
        el(
          'button',
          {
            type: 'button',
            className: 'quick-action-btn',
            on: { click: a.onClick },
          },
          el('span', { className: `quick-action-icon ${a.iconTone}`.trim() }, icon(a.iconName)),
          el(
            'span',
            { className: 'quick-action-body' },
            el('span', { className: 'quick-action-title', text: a.title }),
            el('span', { className: 'quick-action-desc', text: a.desc }),
          ),
        ),
      );
    }

    quickHost.appendChild(grid);
  }

  function renderActiveTasks() {
    clear(activeHost);
    const active = app.getActiveTasks();

    const limitKbps = Number(state.settings?.bandwidth_limit_kbps ?? state.status?.bandwidth_limit_kbps ?? 0);
    activeHost.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('jobs', 'cd-icon-sm'), 'Активные задачи'),
          el('p', { className: 'card-subtitle', text: 'Живой прогресс операций синхронизации, индексации и Fan-Out репликации' }),
        ),
        el(
          'div',
          { className: 'btn-row' },
          limitKbps > 0 ? badge(`Лимит: ${formatBytes(limitKbps * 1024)}/с`, 'cyan') : null,
          badge(active.length > 0 ? `Выполняется: ${active.length}` : 'Нет активных задач', active.length > 0 ? 'cyan' : ''),
        ),
      ),
    );

    if (active.length === 0) {
      activeHost.appendChild(
        emptyState('check', 'Все операции завершены', 'Запустите синхронизацию, индексацию или быструю операцию выше.'),
      );
      return;
    }

    const list = el('div', { className: 'stack' });
    for (const t of active) {
      const st = taskStateInfo(t.state);
      const pct =
        t.bytes_total > 0
          ? Math.round((t.bytes_done / t.bytes_total) * 100)
          : t.files_total > 0
            ? Math.round((t.files_done / t.files_total) * 100)
            : 0;

      const cancelBtn = el(
        'button',
        {
          type: 'button',
          className: 'btn btn-danger-soft btn-sm',
          on: {
            click: async () => {
              cancelBtn.disabled = true;
              try {
                await api.cancelTask(t.task_id);
                toast('Отмена задачи запрошена', 'warn');
              } catch (err) {
                toast(err.message || 'Ошибка отмены', 'danger');
                cancelBtn.disabled = false;
              }
            },
          },
        },
        icon('x', 'cd-icon-sm'),
        'Отменить',
      );

      const card = el(
        'div',
        { className: 'pinned-card' },
        el(
          'div',
          { className: 'pinned-head' },
          el(
            'div',
            { className: 'stack-sm' },
            el('div', { className: 'btn-row' }, badge(st.label, st.tone), el('strong', { text: t.phase || t.kind || t.task_id }), badge(`${pct}%`, 'cyan')),
            t.current_item ? el('div', { className: 'cell-path text-secondary', text: t.current_item }) : null,
          ),
          cancelBtn,
        ),
        progressBar(pct, 100, 'cyan'),
        el(
          'div',
          { className: 'quota-row' },
          el('span', { text: `Файлы: ${t.files_done || 0} / ${t.files_total || 0} · Объём: ${formatBytes(t.bytes_done || 0)} / ${formatBytes(t.bytes_total || 0)}` }),
          el('span', { text: `${formatSpeed(t.speed_bps || 0)}${t.eta_seconds > 0 ? ` · ETA ${formatDuration(t.eta_seconds)}` : ''}` }),
        ),
      );

      if (t.target_states && typeof t.target_states === 'object') {
        const targets = Object.values(t.target_states);
        if (targets.length > 0) {
          const tRow = el('div', { className: 'tags-row' });
          for (const ts of targets) {
            const info = taskStateInfo(ts.state);
            const txt = `${ts.endpoint_name || ts.endpoint_id}: ${formatBytes(ts.bytes_done || 0)} (${ts.files_done || 0}/${ts.files_total || 0})${ts.verified ? ' · SHA-256 OK' : ''}`;
            tRow.appendChild(badge(txt, ts.error ? 'danger' : info.tone));
          }
          card.appendChild(tRow);
        }
      }

      list.appendChild(card);
    }
    activeHost.appendChild(list);
  }

  function renderQuotaCards() {
    clear(quotaHost);
    quotaHost.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('hardDrive', 'cd-icon-sm'), 'Квоты и состояние хранилищ'),
          el('p', { className: 'card-subtitle', text: 'Заполненность подключённых облаков, локальных дисков и домашних NAS' }),
        ),
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-sm',
            on: { click: () => app.navigate('#/storages', { openAdd: true }) },
          },
          icon('plus', 'cd-icon-sm'),
          'Добавить хранилище',
        ),
      ),
    );

    if (state.endpoints.length === 0) {
      quotaHost.appendChild(
        emptyState(
          'cloud',
          'Хранилища ещё не подключены',
          'Добавьте локальный диск, Яндекс.Диск, S3, WebDAV, SFTP или домашний NAS.',
          el(
            'button',
            {
              type: 'button',
              className: 'btn btn-primary',
              on: { click: () => app.navigate('#/storages', { openAdd: true }) },
            },
            icon('plus', 'cd-icon-sm'),
            'Подключить первое хранилище',
          ),
        ),
      );
      return;
    }

    const grid = el('div', { className: 'cards-grid' });
    for (const ep of state.endpoints) {
      const q = ep.quota || {};
      const total = Number(q.total_bytes) || 0;
      const used = Math.max(0, Number(q.used_bytes) || 0);
      const free = Number(q.free_bytes);
      const hasTotal = total > 0;
      const pct = hasTotal ? Math.min(100, Math.round((used / total) * 100)) : 0;
      const barTone = pct >= 90 ? 'danger' : pct >= 75 ? 'warn' : '';
      const statusTone = ep.last_error ? 'danger' : 'ok';

      const idxBtn = el(
        'button',
        {
          type: 'button',
          className: 'btn btn-sm',
          on: {
            click: async () => {
              idxBtn.disabled = true;
              try {
                await api.indexEndpoint(ep.id);
                toast(`Индексация запущена: ${ep.name}`, 'ok');
              } catch (err) {
                toast(err.message || 'Ошибка запуска индексации', 'danger');
              } finally {
                idxBtn.disabled = false;
              }
            },
          },
        },
        icon('refresh', 'cd-icon-sm'),
        'Индекс',
      );

      grid.appendChild(
        el(
          'div',
          { className: 'storage-card' },
          el(
            'div',
            { className: 'storage-head' },
            el(
              'div',
              { className: 'storage-title-wrap' },
              el(
                'span',
                { className: 'storage-icon' },
                icon(
                  ep.kind === 'local'
                    ? 'hardDrive'
                    : ep.kind === 'crypt'
                      ? 'lock'
                      : ep.kind === 'smb' || ep.kind === 'sftp' || ep.kind === 'ftp' || ep.kind === 'ftps' || ep.kind === 'seafile'
                        ? 'server'
                        : 'cloud',
                ),
              ),
              el(
                'div',
                {},
                el('div', { className: 'storage-name', text: ep.name }),
                el('div', { className: 'storage-kind', text: providerLabel(ep.kind) }),
              ),
            ),
            badge(endpointStatusLabel(ep), statusTone),
          ),
          el(
            'div',
            { className: 'quota-block' },
            progressBar(hasTotal ? pct : 0, 100, barTone),
            el(
              'div',
              { className: 'quota-row' },
              el('span', { text: hasTotal ? `Занято ${formatBytes(used)} из ${formatBytes(total)} (${pct}%)` : `Занято: ${formatBytes(used)} (квота не ограничена)` }),
              el('span', { text: Number.isFinite(free) && free >= 0 ? `Свободно: ${formatBytes(free)}` : '' }),
            ),
          ),
          ep.last_error ? el('div', { className: 'alert alert-danger' }, icon('alert', 'cd-icon-sm'), el('span', { text: ep.last_error })) : null,
          el(
            'div',
            { className: 'quota-row' },
            el('span', { className: 'muted', text: `Индекс: ${formatDateTime(ep.last_indexed_at)}` }),
            idxBtn,
          ),
        ),
      );
    }

    quotaHost.appendChild(grid);
  }

  function renderRecentRuns() {
    clear(runsHost);
    runsHost.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('jobs', 'cd-icon-sm'), 'Последние запуски'),
          el('p', { className: 'card-subtitle', text: 'Журнал недавних операций бэкапа, синхронизации и репликации' }),
        ),
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-sm',
            on: { click: () => app.navigate('#/jobs') },
          },
          'Вся история',
        ),
      ),
    );

    if (state.runs.length === 0) {
      runsHost.appendChild(emptyState('jobs', 'История запусков пока пуста', 'После первого бэкапа или синхронизации здесь появятся отчёты.'));
      return;
    }

    const tbody = el('tbody');
    for (const r of state.runs.slice(0, 10)) {
      const info = taskStateInfo(r.status);
      tbody.appendChild(
        el(
          'tr',
          {},
          el('td', { text: r.task_type || 'sync' }),
          el('td', {}, badge(info.label, info.tone), r.dry_run ? badge('Dry-Run', 'warn') : null),
          el('td', { className: 'tabular', text: `${r.files_done || 0} / ${r.files_total || 0}` }),
          el('td', { className: 'tabular', text: formatBytes(r.bytes_done || 0) }),
          el('td', {}, r.errors_count > 0 ? badge(String(r.errors_count), 'danger') : badge('0', 'ok')),
          el('td', { className: 'tabular cell-nowrap', text: formatDateTime(r.started_at) }),
        ),
      );
    }

    runsHost.appendChild(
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
              el('th', { text: 'Операция' }),
              el('th', { text: 'Статус' }),
              el('th', { text: 'Файлы' }),
              el('th', { text: 'Объём' }),
              el('th', { text: 'Ошибки' }),
              el('th', { text: 'Запуск' }),
            ),
          ),
          tbody,
        ),
      ),
    );
  }

  // 1-Click Modal 1: Archive Pull (Скачать облака на локальный диск)
  function openArchivePullModal() {
    const cloudEndpoints = state.endpoints.filter((e) => e.kind !== 'local');
    const localEndpoints = state.endpoints.filter((e) => e.kind === 'local');

    if (state.endpoints.length === 0) {
      toast('Сначала подключите хотя бы одно хранилище в разделе «Облака и NAS»', 'warn');
      app.navigate('#/storages', { openAdd: true });
      return;
    }

    const selectedSources = new Set(cloudEndpoints.map((e) => e.id));
    if (selectedSources.size === 0 && state.endpoints[0]) {
      selectedSources.add(state.endpoints[0].id);
    }

    const sourceList = el('div', { className: 'selector-list' });
    for (const ep of state.endpoints) {
      const cb = el('input', {
        type: 'checkbox',
        checked: selectedSources.has(ep.id),
        on: {
          change: () => {
            if (cb.checked) {
              selectedSources.add(ep.id);
            } else {
              selectedSources.delete(ep.id);
            }
          },
        },
      });
      sourceList.appendChild(
        el(
          'label',
          { className: 'selector-item' },
          cb,
          el('span', { text: `${ep.name} (${ep.kind})` }),
        ),
      );
    }

    const targetSelect = el('select', { className: 'select' });
    targetSelect.appendChild(el('option', { value: '', text: '— Указать локальный путь вручную —' }));
    for (const ep of localEndpoints) {
      targetSelect.appendChild(el('option', { value: ep.id, text: `${ep.name} (${ep.config?.root_path || 'local'})` }));
    }
    if (localEndpoints.length > 0) {
      targetSelect.value = localEndpoints[0].id;
    }

    const localPathInput = el('input', {
      className: 'input mono',
      type: 'text',
      placeholder: 'Например: D:\\CloudDock_Archive',
    });
    const prefixInput = el('input', {
      className: 'input mono',
      type: 'text',
      placeholder: 'Опционально: archive-2026',
    });
    const concurrencyInput = el('input', {
      className: 'input',
      type: 'number',
      min: '1',
      max: '16',
      value: '4',
    });
    const verifyCb = el('input', { type: 'checkbox', checked: true });

    const submitBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-primary',
        on: {
          click: async () => {
            if (selectedSources.size === 0) {
              toast('Выберите хотя бы одно исходное облако', 'warn');
              return;
            }
            const targetId = targetSelect.value;
            const localPath = localPathInput.value.trim();
            if (!targetId && !localPath) {
              toast('Выберите локальное хранилище или укажите путь к папке на диске', 'warn');
              return;
            }
            submitBtn.disabled = true;
            try {
              const sources = Array.from(selectedSources).map((id) => ({ endpoint_id: id, prefix: '' }));
              const payload = {
                sources,
                target: { endpoint_id: targetId, prefix: prefixInput.value.trim() },
                local_path: localPath,
                verify_sha256: verifyCb.checked,
                concurrency: Math.max(1, Number(concurrencyInput.value) || 4),
              };
              await api.archivePull(payload);
              toast('Архивация облаков на локальный диск запущена', 'ok');
              closeModal();
              app.refreshTasks();
            } catch (err) {
              toast(err.message || 'Не удалось запустить архивацию', 'danger');
              submitBtn.disabled = false;
            }
          },
        },
      },
      icon('download', 'cd-icon-sm'),
      'Запустить архивацию',
    );

    openModal({
      title: 'Скачать облака на локальный диск',
      body: [
        el('div', { className: 'alert alert-cyan' }, icon('download'), el('span', { text: 'Файлы из выбранных облаков будут скачаны в единый локальный архив с сохранением структуры папок и проверкой целостности.' })),
        el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Исходные облака / NAS' }), sourceList),
        el(
          'div',
          { className: 'form-grid' },
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Локальное хранилище назначения' }), targetSelect),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Или локальный путь на ПК' }), localPathInput),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Подпапка архива (префикс)' }), prefixInput),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Потоков загрузки' }), concurrencyInput),
        ),
        el('label', { className: 'checkbox-row' }, verifyCb, el('span', { text: 'Проверять целостность SHA-256 после записи на диск' })),
      ],
      footer: [
        el('button', { type: 'button', className: 'btn', text: 'Отмена', on: { click: closeModal } }),
        submitBtn,
      ],
      wide: true,
    });
  }

  // 1-Click Modal 2: 3-2-1 Fan-Out Replication
  function openFanoutModal() {
    if (state.endpoints.length < 2) {
      toast('Для репликации 3-2-1 нужно минимум 2 подключённых хранилища', 'warn');
      app.navigate('#/storages', { openAdd: true });
      return;
    }

    const sourceSelect = el('select', { className: 'select' });
    for (const ep of state.endpoints) {
      sourceSelect.appendChild(el('option', { value: ep.id, text: `${ep.name} (${ep.kind})` }));
    }
    const sourcePrefixInput = el('input', {
      className: 'input mono',
      type: 'text',
      placeholder: 'Корень или подпапка, например: Documents',
    });
    const targetPrefixInput = el('input', {
      className: 'input mono',
      type: 'text',
      placeholder: 'Например: backups/fanout',
    });

    const selectedTargets = new Set();
    const targetList = el('div', { className: 'selector-list' });

    const rebuildTargets = () => {
      clear(targetList);
      selectedTargets.delete(sourceSelect.value);
      for (const ep of state.endpoints) {
        if (ep.id === sourceSelect.value) {
          continue;
        }
        const cb = el('input', {
          type: 'checkbox',
          checked: selectedTargets.has(ep.id),
          on: {
            change: () => {
              if (cb.checked) {
                selectedTargets.add(ep.id);
              } else {
                selectedTargets.delete(ep.id);
              }
            },
          },
        });
        targetList.appendChild(
          el('label', { className: 'selector-item' }, cb, el('span', { text: `${ep.name} (${ep.kind})` })),
        );
      }
    };

    sourceSelect.addEventListener('change', rebuildTargets);
    for (const ep of state.endpoints.slice(1)) {
      selectedTargets.add(ep.id);
    }
    rebuildTargets();

    const concurrencyInput = el('input', {
      className: 'input',
      type: 'number',
      min: '1',
      max: '16',
      value: '4',
    });
    const verifyCb = el('input', { type: 'checkbox', checked: true });

    const submitBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-primary',
        on: {
          click: async () => {
            if (selectedTargets.size === 0) {
              toast('Выберите хотя бы одно целевое хранилище для репликации', 'warn');
              return;
            }
            submitBtn.disabled = true;
            try {
              const targetPrefix = targetPrefixInput.value.trim();
              const payload = {
                source: { endpoint_id: sourceSelect.value, prefix: sourcePrefixInput.value.trim() },
                targets: Array.from(selectedTargets).map((id) => ({ endpoint_id: id, prefix: targetPrefix })),
                verify_sha256: verifyCb.checked,
                concurrency: Math.max(1, Number(concurrencyInput.value) || 4),
              };
              await api.fanout(payload);
              toast('Репликация 3-2-1 Fan-Out запущена', 'ok');
              closeModal();
              app.refreshTasks();
            } catch (err) {
              toast(err.message || 'Не удалось запустить репликацию', 'danger');
              submitBtn.disabled = false;
            }
          },
        },
      },
      icon('fanout', 'cd-icon-sm'),
      'Запустить 3-2-1 Fan-Out',
    );

    openModal({
      title: 'Размножить по облакам (3-2-1 Fan-Out)',
      body: [
        el('div', { className: 'alert alert-ok' }, icon('fanout'), el('span', { text: 'Источник читается и хэшируется (SHA-256) один раз, после чего поток параллельно записывается во все выбранные целевые облака и NAS.' })),
        el(
          'div',
          { className: 'form-grid' },
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Источник (1 копия)' }), sourceSelect),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Префикс в источнике' }), sourcePrefixInput),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Целевой префикс в облаках' }), targetPrefixInput),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Параллельных потоков' }), concurrencyInput),
        ),
        el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Целевые хранилища (минимум 1, рекомендуется 2+)' }), targetList),
        el('label', { className: 'checkbox-row' }, verifyCb, el('span', { text: 'Обязательная проверка SHA-256 на каждом целевом хранилище' })),
      ],
      footer: [
        el('button', { type: 'button', className: 'btn', text: 'Отмена', on: { click: closeModal } }),
        submitBtn,
      ],
      wide: true,
    });
  }

  return () => {
    destroyed = true;
    unsub();
  };
}
