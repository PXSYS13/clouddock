// View 4: Задания и история (#/jobs)
// Create/edit Sync, Fan-Out Replication, Archive Pull jobs + Dry-Run plan + Run history + expandable per-file drawer.

import { api, asList } from '../api.js';
import {
  badge,
  clear,
  closeModal,
  confirmModal,
  conflictPolicyLabel,
  el,
  emptyState,
  formatBytes,
  formatDateTime,
  icon,
  jobTypeLabel,
  loadingState,
  openModal,
  showSyncPlanModal,
  syncModeLabel,
  taskStateInfo,
  toast,
} from '../ui.js';

export function renderJobs(root, app) {
  let destroyed = false;
  let jobs = [];
  let runs = [];
  let endpoints = [];
  let selectedRunId = null;
  let selectedRunDetails = null;
  let runItemsFilter = 'all';

  const jobsCard = el('section', { className: 'card' });
  const runsCard = el('section', { className: 'card' });
  const drawerCard = el('section', { className: 'card is-hidden' });

  root.appendChild(jobsCard);
  root.appendChild(runsCard);
  root.appendChild(drawerCard);

  const refreshBtn = el(
    'button',
    { type: 'button', className: 'btn', on: { click: () => loadAll() } },
    icon('refresh', 'cd-icon-sm'),
    'Обновить',
  );
  const createBtn = el(
    'button',
    { type: 'button', className: 'btn btn-primary', on: { click: () => openJobModal(null) } },
    icon('plus', 'cd-icon-sm'),
    'Создать задание',
  );
  app.setTopbarActions([refreshBtn, createBtn]);

  const unsub = app.subscribe((evType) => {
    if (destroyed) {
      return;
    }
    if (
      evType === 'task.done' ||
      evType === 'task.completed' ||
      evType === 'task.failed' ||
      evType === 'task.canceled'
    ) {
      loadAll();
    }
  });

  loadAll();

  async function loadAll() {
    clear(jobsCard);
    clear(runsCard);
    jobsCard.appendChild(loadingState('Загрузка заданий…'));
    runsCard.appendChild(loadingState('Загрузка истории запусков…'));

    const [jobsRes, runsRes, epRes] = await Promise.allSettled([
      api.listJobs(),
      api.listRuns(50),
      api.listEndpoints(),
    ]);
    if (destroyed) {
      return;
    }

    const failed = [
      ['задания', jobsRes],
      ['история запусков', runsRes],
      ['хранилища', epRes],
    ].filter(([, r]) => r.status === 'rejected');

    if (failed.length > 0) {
      const names = failed.map(([label]) => label).join(', ');
      const firstReason = failed[0][1].reason?.message || 'ошибка запроса';
      toast(`Не удалось загрузить данные (${names}): ${firstReason}`, 'danger', 6000);
    }

    jobs = jobsRes.status === 'fulfilled' ? jobsRes.value : [];
    runs = runsRes.status === 'fulfilled' ? runsRes.value : [];
    endpoints = epRes.status === 'fulfilled' ? epRes.value : [];

    renderJobsTable();
    renderRunsTable();
  }

  function epName(id) {
    const found = endpoints.find((e) => e.id === id);
    return found ? found.name : id || '—';
  }

  function renderJobsTable() {
    clear(jobsCard);
    jobsCard.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('jobs', 'cd-icon-sm'), `Задания (${jobs.length})`),
          el('p', { className: 'card-subtitle', text: 'Синхронизация, 3-2-1 репликация (Fan-Out) и архивация по расписанию или вручную' }),
        ),
      ),
    );

    if (jobs.length === 0) {
      jobsCard.appendChild(
        emptyState(
          'jobs',
          'Задания ещё не созданы',
          'Создайте регулярное задание синхронизации, репликации 3-2-1 или архивации облаков.',
          el('button', { type: 'button', className: 'btn btn-primary', on: { click: () => openJobModal(null) } }, icon('plus', 'cd-icon-sm'), 'Создать первое задание'),
        ),
      );
      return;
    }

    const tbody = el('tbody');
    for (const job of jobs) {
      const targetNames = (job.targets || []).map((t) => `${epName(t.endpoint_id)}${t.prefix ? `/${t.prefix}` : ''}`).join(', ');
      const sourceTxt = job.source && job.source.endpoint_id
        ? `${epName(job.source.endpoint_id)}${job.source.prefix ? `/${job.source.prefix}` : ''}`
        : '—';

      const planBtn = el(
        'button',
        {
          type: 'button',
          className: 'btn btn-sm',
          on: {
            click: async () => {
              planBtn.disabled = true;
              try {
                const planRes = await api.planJob(job.id);
                showSyncPlanModal({
                  title: `План (Dry-Run): ${job.name}`,
                  planRes,
                  executeLabel: 'Запустить задание',
                  onExecute: () => triggerRunJob(job),
                });
              } catch (err) {
                toast(err.message || 'Ошибка построения плана', 'danger');
              } finally {
                planBtn.disabled = false;
              }
            },
          },
        },
        icon('eye', 'cd-icon-sm'),
        'План',
      );

      const runBtn = el(
        'button',
        {
          type: 'button',
          className: 'btn btn-primary btn-sm',
          on: {
            click: async () => {
              runBtn.disabled = true;
              try {
                await triggerRunJob(job);
              } finally {
                runBtn.disabled = false;
              }
            },
          },
        },
        icon('play', 'cd-icon-sm'),
        'Запустить',
      );

      const editBtn = el(
        'button',
        { type: 'button', className: 'btn btn-sm', on: { click: () => openJobModal(job) } },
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
                title: `Удалить задание «${job.name}»?`,
                message: 'Задание будет удалено из расписания. Существующие файлы и история запусков сохранятся.',
                confirmText: 'Удалить',
                confirmTone: 'danger',
              });
              if (!ok) {
                return;
              }
              try {
                await api.deleteJob(job.id);
                toast('Задание удалено', 'ok');
                loadAll();
              } catch (err) {
                toast(err.message || 'Ошибка удаления', 'danger');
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
          el(
            'td',
            {},
            el('div', { className: 'stack-sm' }, el('strong', { text: job.name }), el('div', { className: 'tags-row' }, badge(jobTypeLabel(job.type), 'cyan'), job.verify_sha256 ? badge('SHA-256', 'ok') : null, job.enabled === false ? badge('Выкл', 'warn') : null)),
          ),
          el('td', { className: 'cell-path', text: `${sourceTxt} -> ${targetNames || '—'}` }),
          el('td', {}, el('div', { className: 'stack-sm' }, el('span', { className: 'mono', text: job.schedule_cron || 'Вручную' }), el('span', { className: 'form-hint', text: `Потоков: ${job.concurrency || 4}` }))),
          el('td', {}, el('div', { className: 'btn-row' }, planBtn, runBtn, editBtn, delBtn)),
        ),
      );
    }

    jobsCard.appendChild(
      el(
        'div',
        { className: 'table-wrap' },
        el(
          'table',
          { className: 'cd-table' },
          el(
            'thead',
            {},
            el('tr', {}, el('th', { text: 'Задание' }), el('th', { text: 'Маршрут' }), el('th', { text: 'Расписание' }), el('th', { text: 'Действия' })),
          ),
          tbody,
        ),
      ),
    );
  }

  async function triggerRunJob(job) {
    try {
      await api.runJob(job.id);
      toast(`Задание запущено: ${job.name}`, 'ok');
      app.refreshTasks();
    } catch (err) {
      toast(err.message || 'Ошибка запуска задания', 'danger');
    }
  }

  function renderRunsTable() {
    clear(runsCard);
    runsCard.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('jobs', 'cd-icon-sm'), `История запусков (${runs.length})`),
          el('p', { className: 'card-subtitle', text: 'Нажмите «Детали», чтобы увидеть пофайловый отчёт и точные причины ошибок' }),
        ),
      ),
    );

    if (runs.length === 0) {
      runsCard.appendChild(emptyState('jobs', 'Запусков ещё не было', 'Запустите любое задание или синхронизацию папки.'));
      return;
    }

    const tbody = el('tbody');
    for (const r of runs) {
      const st = taskStateInfo(r.status);
      const isSelected = selectedRunId === r.id;

      const detailsBtn = el(
        'button',
        {
          type: 'button',
          className: isSelected ? 'btn btn-cyan btn-sm' : 'btn btn-sm',
          on: { click: () => toggleRunDrawer(r.id) },
        },
        icon('eye', 'cd-icon-sm'),
        isSelected ? 'Скрыть детали' : 'Детали',
      );

      tbody.appendChild(
        el(
          'tr',
          {},
          el('td', { className: 'mono', text: r.task_type || 'sync' }),
          el('td', {}, badge(st.label, st.tone), r.dry_run ? badge('Dry-Run', 'warn') : null),
          el('td', { className: 'text-secondary', text: r.trigger_source || 'manual' }),
          el('td', { className: 'tabular', text: `${r.files_done || 0} / ${r.files_total || 0}` }),
          el('td', { className: 'tabular', text: formatBytes(r.bytes_done || 0) }),
          el('td', {}, r.errors_count > 0 ? badge(String(r.errors_count), 'danger') : badge('0', 'ok')),
          el('td', { className: 'tabular cell-nowrap', text: formatDateTime(r.started_at) }),
          el('td', { className: 'tabular cell-nowrap', text: formatDateTime(r.finished_at) }),
          el('td', {}, detailsBtn),
        ),
      );
    }

    runsCard.appendChild(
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
              el('th', { text: 'Тип' }),
              el('th', { text: 'Статус' }),
              el('th', { text: 'Источник' }),
              el('th', { text: 'Файлы' }),
              el('th', { text: 'Объём' }),
              el('th', { text: 'Ошибки' }),
              el('th', { text: 'Старт' }),
              el('th', { text: 'Финиш' }),
              el('th', { text: 'Отчёт' }),
            ),
          ),
          tbody,
        ),
      ),
    );
  }

  async function toggleRunDrawer(runId) {
    if (selectedRunId === runId) {
      selectedRunId = null;
      selectedRunDetails = null;
      drawerCard.classList.add('is-hidden');
      renderRunsTable();
      return;
    }

    selectedRunId = runId;
    runItemsFilter = 'all';
    renderRunsTable();

    drawerCard.classList.remove('is-hidden');
    clear(drawerCard);
    drawerCard.appendChild(loadingState('Загрузка пофайлового отчёта запуска…'));

    try {
      selectedRunDetails = await api.getRun(runId);
      if (destroyed) {
        return;
      }
      renderRunDrawer();
    } catch (err) {
      if (destroyed) {
        return;
      }
      clear(drawerCard);
      drawerCard.appendChild(
        el('div', { className: 'alert alert-danger' }, icon('alert'), el('span', { text: err.message || 'Не удалось загрузить детали запуска' })),
      );
    }
  }

  function renderRunDrawer() {
    clear(drawerCard);
    if (!selectedRunDetails) {
      drawerCard.classList.add('is-hidden');
      return;
    }

    const runObj = selectedRunDetails.run || selectedRunDetails;
    const items = asList(selectedRunDetails, 'items');
    const st = taskStateInfo(runObj.status);

    const filtered = items.filter((it) => {
      if (runItemsFilter === 'errors') {
        return Boolean(it.error_text) || String(it.status).toLowerCase() === 'failed' || String(it.status).toLowerCase() === 'error';
      }
      if (runItemsFilter === 'ok') {
        return !it.error_text && String(it.status).toLowerCase() !== 'failed' && String(it.status).toLowerCase() !== 'error';
      }
      return true;
    });

    drawerCard.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('file', 'cd-icon-sm'), `Детали запуска ${runObj.id || selectedRunId}`, badge(st.label, st.tone)),
          el('p', { className: 'card-subtitle', text: `Файлы: ${runObj.files_done || 0}/${runObj.files_total || 0} · Объём: ${formatBytes(runObj.bytes_done || 0)} · Ошибок: ${runObj.errors_count || 0}` }),
        ),
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-sm',
            on: {
              click: () => {
                selectedRunId = null;
                selectedRunDetails = null;
                drawerCard.classList.add('is-hidden');
                renderRunsTable();
              },
            },
          },
          icon('x', 'cd-icon-sm'),
          'Закрыть',
        ),
      ),
    );

    if (runObj.error_message) {
      drawerCard.appendChild(
        el('div', { className: 'alert alert-danger' }, icon('alert'), el('span', { text: runObj.error_message })),
      );
    }

    const chips = el(
      'div',
      { className: 'chip-bar' },
      ...[
        { id: 'all', label: `Все (${items.length})` },
        { id: 'errors', label: `Ошибки (${items.filter((i) => i.error_text || i.status === 'failed' || i.status === 'error').length})` },
        { id: 'ok', label: 'Успешно' },
      ].map((c) =>
        el('button', {
          type: 'button',
          className: runItemsFilter === c.id ? 'chip is-active' : 'chip',
          text: c.label,
          on: {
            click: () => {
              runItemsFilter = c.id;
              renderRunDrawer();
            },
          },
        }),
      ),
    );
    drawerCard.appendChild(chips);

    if (filtered.length === 0) {
      drawerCard.appendChild(emptyState('file', 'Записей по выбранному фильтру нет', ''));
      return;
    }

    const tbody = el('tbody');
    for (const it of filtered.slice(0, 300)) {
      const itSt = taskStateInfo(it.status);
      tbody.appendChild(
        el(
          'tr',
          {},
          el('td', { className: 'cell-path', text: it.rel_path || '' }),
          el('td', { className: 'cell-nowrap', text: it.action || '' }),
          el('td', { className: 'cell-nowrap', text: it.target_endpoint_id ? epName(it.target_endpoint_id) : '—' }),
          el('td', {}, badge(itSt.label, it.error_text ? 'danger' : itSt.tone)),
          el('td', { className: 'tabular cell-nowrap', text: formatBytes(it.bytes || 0) }),
          el('td', { className: 'cell-path muted', text: it.sha256 ? it.sha256.slice(0, 12) : '—' }),
          el('td', { className: it.error_text ? 'text-danger' : 'muted', text: it.error_text || '—' }),
        ),
      );
    }

    drawerCard.appendChild(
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
              el('th', { text: 'Файл' }),
              el('th', { text: 'Действие' }),
              el('th', { text: 'Назначение' }),
              el('th', { text: 'Статус' }),
              el('th', { text: 'Размер' }),
              el('th', { text: 'SHA-256' }),
              el('th', { text: 'Ошибка' }),
            ),
          ),
          tbody,
        ),
      ),
    );
  }

  function openJobModal(existing) {
    if (endpoints.length === 0) {
      toast('Сначала подключите хранилища в разделе «Облака и NAS»', 'warn');
      return;
    }

    const isEdit = Boolean(existing);
    const nameIn = el('input', {
      className: 'input',
      type: 'text',
      value: existing ? existing.name || '' : '',
      placeholder: 'Например: Ночная 3-2-1 репликация фото',
    });

    const typeSel = el('select', { className: 'select' });
    for (const jt of ['cloud_sync', 'fanout_replicate', 'archive_pull']) {
      typeSel.appendChild(el('option', { value: jt, text: jobTypeLabel(jt) }));
    }
    typeSel.value = existing ? existing.type || 'cloud_sync' : 'cloud_sync';

    const sourceSel = el('select', { className: 'select' });
    for (const ep of endpoints) {
      sourceSel.appendChild(el('option', { value: ep.id, text: `${ep.name} (${ep.kind})` }));
    }
    if (existing && existing.source && existing.source.endpoint_id) {
      sourceSel.value = existing.source.endpoint_id;
    }

    const sourcePrefixIn = el('input', {
      className: 'input mono',
      type: 'text',
      value: existing && existing.source ? existing.source.prefix || '' : '',
      placeholder: 'Опционально: photos/',
    });

    const targetPrefixIn = el('input', {
      className: 'input mono',
      type: 'text',
      value: existing && existing.targets && existing.targets[0] ? existing.targets[0].prefix || '' : '',
      placeholder: 'Опционально: backups/photos',
    });

    const selectedTargets = new Set(
      existing && Array.isArray(existing.targets)
        ? existing.targets.map((t) => t.endpoint_id)
        : endpoints.length > 1
          ? [endpoints[1].id]
          : [],
    );

    const targetsList = el('div', { className: 'selector-list' });
    const renderTargetChecks = () => {
      clear(targetsList);
      for (const ep of endpoints) {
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
        targetsList.appendChild(el('label', { className: 'selector-item' }, cb, el('span', { text: `${ep.name} (${ep.kind})` })));
      }
    };
    renderTargetChecks();

    const modeSel = el('select', { className: 'select' });
    for (const m of ['two_way', 'mirror_up', 'mirror_down', 'backup_append']) {
      modeSel.appendChild(el('option', { value: m, text: syncModeLabel(m) }));
    }
    modeSel.value = existing ? existing.sync_mode || 'mirror_up' : 'mirror_up';

    const conflictSel = el('select', { className: 'select' });
    for (const c of ['keep_both', 'newest_wins', 'local_wins', 'remote_wins', 'manual']) {
      conflictSel.appendChild(el('option', { value: c, text: conflictPolicyLabel(c) }));
    }
    conflictSel.value = existing ? existing.conflict_policy || 'keep_both' : 'keep_both';

    const cronIn = el('input', {
      className: 'input mono',
      type: 'text',
      value: existing ? existing.schedule_cron || '' : '@daily',
      placeholder: '@every 1h, @daily или 0 3 * * *',
    });

    const cronPresets = el(
      'div',
      { className: 'preset-row' },
      ...[
        { label: 'Вручную', val: '' },
        { label: 'Каждый час (@every 1h)', val: '@every 1h' },
        { label: 'Каждые 6 ч (@every 6h)', val: '@every 6h' },
        { label: 'Ежедневно (@daily)', val: '@daily' },
        { label: 'В 03:00 (0 3 * * *)', val: '0 3 * * *' },
      ].map((p) =>
        el('button', {
          type: 'button',
          className: 'chip',
          text: p.label,
          on: { click: () => { cronIn.value = p.val; } },
        }),
      ),
    );

    const concurrencyIn = el('input', {
      className: 'input',
      type: 'number',
      min: '1',
      max: '16',
      value: String(existing ? existing.concurrency || 4 : 4),
    });

    const ignoreIn = el('textarea', {
      className: 'textarea',
      value: existing && Array.isArray(existing.ignore_rules) ? existing.ignore_rules.join('\n') : '',
      placeholder: '*.tmp\nnode_modules/',
    });

    const shaCb = el('input', { type: 'checkbox', checked: existing ? existing.verify_sha256 !== false : true });
    const preserveDelCb = el('input', { type: 'checkbox', checked: existing ? Boolean(existing.preserve_deletes) : false });
    const enabledCb = el('input', { type: 'checkbox', checked: existing ? existing.enabled !== false : true });

    const saveBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-primary',
        on: {
          click: async () => {
            if (!nameIn.value.trim()) {
              toast('Введите название задания', 'warn');
              return;
            }
            if (selectedTargets.size === 0) {
              toast('Выберите хотя бы одно целевое хранилище', 'warn');
              return;
            }
            const tPref = targetPrefixIn.value.trim();
            const payload = {
              name: nameIn.value.trim(),
              type: typeSel.value,
              source: { endpoint_id: sourceSel.value, prefix: sourcePrefixIn.value.trim() },
              targets: Array.from(selectedTargets).map((id) => ({ endpoint_id: id, prefix: tPref })),
              sync_mode: modeSel.value,
              conflict_policy: conflictSel.value,
              ignore_rules: ignoreIn.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
              verify_sha256: shaCb.checked,
              preserve_deletes: preserveDelCb.checked,
              schedule_cron: cronIn.value.trim(),
              concurrency: Math.max(1, Number(concurrencyIn.value) || 4),
              enabled: enabledCb.checked,
            };

            saveBtn.disabled = true;
            try {
              if (isEdit) {
                await api.updateJob(existing.id, payload);
                toast('Задание обновлено', 'ok');
              } else {
                await api.createJob(payload);
                toast('Задание создано', 'ok');
              }
              closeModal();
              loadAll();
            } catch (err) {
              toast(err.message || 'Ошибка сохранения задания', 'danger');
              saveBtn.disabled = false;
            }
          },
        },
      },
      icon('check', 'cd-icon-sm'),
      isEdit ? 'Сохранить' : 'Создать задание',
    );

    openModal({
      title: isEdit ? `Редактировать задание: ${existing.name}` : 'Новое задание бэкапа / синхронизации',
      body: [
        el(
          'div',
          { className: 'form-grid' },
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Название задания' }), nameIn),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Тип задания' }), typeSel),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Источник' }), sourceSel),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Префикс источника' }), sourcePrefixIn),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Режим синхронизации' }), modeSel),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Политика конфликтов' }), conflictSel),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Расписание (cron / @every)' }), cronIn),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Потоков (concurrency)' }), concurrencyIn),
        ),
        cronPresets,
        el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Целевые хранилища' }), targetsList),
        el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Целевой префикс (общий)' }), targetPrefixIn),
        el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Исключения (ignore globs)' }), ignoreIn),
        el(
          'div',
          { className: 'btn-row' },
          el('label', { className: 'checkbox-row' }, shaCb, el('span', { text: 'Проверять SHA-256 после копирования' })),
          el('label', { className: 'checkbox-row' }, preserveDelCb, el('span', { text: 'Не удалять отсутствующие файлы' })),
          el('label', { className: 'checkbox-row' }, enabledCb, el('span', { text: 'Включено в расписании' })),
        ),
      ],
      footer: [
        el('button', { type: 'button', className: 'btn', text: 'Отмена', on: { click: closeModal } }),
        saveBtn,
      ],
      wide: true,
    });
  }

  return () => {
    destroyed = true;
    unsub();
  };
}
