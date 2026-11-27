// View 6: Дубликаты (#/dedup)
// Cross-cloud duplicate finder, reclaimable space counter, "min 1 copy kept" protection,
// two-step safe delete: delete-plan (dry-run modal) -> delete-execute (plan_id, plan_hash, confirm_delete_count).

import { api, asList } from '../api.js';
import { maybeNotifySupportMilestone } from '../support_nudge.js';
import {
  badge,
  clear,
  closeModal,
  el,
  emptyState,
  formatBytes,
  formatDateTime,
  icon,
  loadingState,
  openModal,
  toast,
} from '../ui.js';

export function renderDedup(root, app) {
  let destroyed = false;
  let endpoints = [];
  const selectedEndpoints = new Set();
  let scanResult = null;
  let groups = [];
  const selectedCopies = new Map(); // copyKey -> DuplicateCopy

  const controlsCard = el('section', { className: 'card stack' });
  const summaryHost = el('section');
  const groupsHost = el('section', { className: 'stack' });

  root.appendChild(controlsCard);
  root.appendChild(summaryHost);
  root.appendChild(groupsHost);

  const refreshBtn = el(
    'button',
    { type: 'button', className: 'btn', on: { click: () => loadEndpoints() } },
    icon('refresh', 'cd-icon-sm'),
    'Обновить хранилища',
  );
  app.setTopbarActions([refreshBtn]);

  loadEndpoints();

  function copyKey(c) {
    return c.copy_id || `${c.endpoint_id}::${c.path}::${c.file_index_id || ''}`;
  }

  async function loadEndpoints() {
    clear(controlsCard);
    controlsCard.appendChild(loadingState('Загрузка списка хранилищ…'));
    try {
      endpoints = await api.listEndpoints();
      if (destroyed) {
        return;
      }
      if (selectedEndpoints.size === 0) {
        for (const ep of endpoints) {
          selectedEndpoints.add(ep.id);
        }
      }
      renderControls();
      renderSummaryAndGroups();
    } catch (err) {
      if (destroyed) {
        return;
      }
      clear(controlsCard);
      controlsCard.appendChild(
        el('div', { className: 'alert alert-danger' }, icon('alert'), el('span', { text: err.message || 'Ошибка загрузки хранилищ' })),
      );
    }
  }

  let lastScanParams = null;

  async function runScan(params, { silentSuccess = false, triggerBtn = null } = {}) {
    if (triggerBtn) {
      triggerBtn.disabled = true;
    }
    clear(groupsHost);
    groupsHost.appendChild(loadingState('Анализ индекса и поиск дубликатов…'));
    try {
      const res = await api.scanDedup(params);
      if (destroyed) {
        return;
      }
      scanResult = res;
      groups = asList(res, 'groups', 'duplicates');
      selectedCopies.clear();
      renderSummaryAndGroups();
      if (!silentSuccess) {
        toast(`Найдено групп дубликатов: ${groups.length}`, 'ok');
      }
    } catch (err) {
      if (destroyed) {
        return;
      }
      clear(groupsHost);
      groupsHost.appendChild(
        el('div', { className: 'alert alert-danger' }, icon('alert'), el('span', { text: err.message || 'Ошибка поиска дубликатов' })),
      );
    } finally {
      if (triggerBtn) {
        triggerBtn.disabled = false;
      }
    }
  }

  function renderControls() {
    clear(controlsCard);
    controlsCard.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('dedup', 'cd-icon-sm'), 'Параметры поиска дубликатов'),
          el('p', { className: 'card-subtitle', text: 'Поиск одинаковых файлов внутри одного или сразу между несколькими облаками и NAS' }),
        ),
      ),
    );

    if (endpoints.length === 0) {
      controlsCard.appendChild(
        emptyState(
          'dedup',
          'Нет подключённых хранилищ',
          'Подключите и проиндексируйте хранилища, чтобы найти дубликаты.',
          el('button', { type: 'button', className: 'btn btn-primary', on: { click: () => app.navigate('#/storages', { openAdd: true }) } }, 'Подключить хранилище'),
        ),
      );
      return;
    }

    const epList = el('div', { className: 'selector-list' });
    for (const ep of endpoints) {
      const cb = el('input', {
        type: 'checkbox',
        checked: selectedEndpoints.has(ep.id),
        on: {
          change: () => {
            if (cb.checked) {
              selectedEndpoints.add(ep.id);
            } else {
              selectedEndpoints.delete(ep.id);
            }
          },
        },
      });
      epList.appendChild(el('label', { className: 'selector-item' }, cb, el('span', { text: `${ep.name} (${ep.kind})` })));
    }

    const modeSel = el('select', { className: 'select' });
    modeSel.appendChild(el('option', { value: 'exact', text: 'Точные (SHA-256 / MD5 / нативный хэш)' }));
    modeSel.appendChild(el('option', { value: 'probable', text: 'Вероятные (одинаковое имя и размер)' }));
    modeSel.appendChild(el('option', { value: 'both', text: 'Оба режима (точные + вероятные)' }));
    modeSel.value = 'both';

    const minSizeSel = el('select', { className: 'select' });
    minSizeSel.appendChild(el('option', { value: '1', text: 'От 1 байта (все непустые)' }));
    minSizeSel.appendChild(el('option', { value: '1024', text: 'От 1 КБ' }));
    minSizeSel.appendChild(el('option', { value: '102400', text: 'От 100 КБ' }));
    minSizeSel.appendChild(el('option', { value: '1048576', text: 'От 1 МБ' }));
    minSizeSel.appendChild(el('option', { value: '10485760', text: 'От 10 МБ' }));
    minSizeSel.value = '1024';

    const lazyHashCb = el('input', { type: 'checkbox', checked: false });

    const scanBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-primary',
        on: {
          click: async () => {
            if (selectedEndpoints.size === 0) {
              toast('Выберите хотя бы одно хранилище', 'warn');
              return;
            }
            lastScanParams = {
              endpoint_ids: Array.from(selectedEndpoints),
              mode: modeSel.value,
              min_size: Number(minSizeSel.value) || 0,
              lazy_hash: lazyHashCb.checked,
            };
            await runScan(lastScanParams, { triggerBtn: scanBtn });
          },
        },
      },
      icon('search', 'cd-icon-sm'),
      'Найти дубликаты',
    );

    controlsCard.appendChild(el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Хранилища для сканирования' }), epList));
    controlsCard.appendChild(
      el(
        'div',
        { className: 'form-grid' },
        el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Режим сопоставления' }), modeSel),
        el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Минимальный размер файла' }), minSizeSel),
      ),
    );
    controlsCard.appendChild(
      el(
        'div',
        { className: 'quota-row' },
        el('label', { className: 'checkbox-row' }, lazyHashCb, el('span', { text: 'Ленивое дохэширование (lazy hashing) для файлов без нативного хэша' })),
        scanBtn,
      ),
    );
  }

  function renderSummaryAndGroups() {
    clear(summaryHost);
    clear(groupsHost);

    if (!scanResult) {
      groupsHost.appendChild(
        el(
          'div',
          { className: 'card' },
          emptyState('dedup', 'Сканирование ещё не запускалось', 'Выберите хранилища выше и нажмите «Найти дубликаты».'),
        ),
      );
      return;
    }

    const totalWasted =
      scanResult.total_wasted_bytes ??
      scanResult.reclaimable_bytes ??
      groups.reduce((acc, g) => acc + Math.max(0, Number(g.wasted_bytes) || 0), 0);

    let selectedBytes = 0;
    for (const c of selectedCopies.values()) {
      selectedBytes += Math.max(0, Number(c.size) || 0);
    }

    const autoSelectBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-sm',
        disabled: groups.length === 0,
        on: {
          click: () => {
            selectedCopies.clear();
            for (const g of groups) {
              const copies = g.copies || [];
              if (copies.length < 2) {
                continue;
              }
              let keepIdx = copies.findIndex((c) => c.recommended_keep);
              if (keepIdx < 0) {
                keepIdx = 0;
              }
              copies.forEach((c, idx) => {
                if (idx !== keepIdx) {
                  selectedCopies.set(copyKey(c), c);
                }
              });
            }
            renderSummaryAndGroups();
            toast(`Отмечены лишние копии (${selectedCopies.size} шт.) — минимум 1 копия сохранена в каждой группе`, 'ok');
          },
        },
      },
      icon('check', 'cd-icon-sm'),
      'Выбрать лишние копии',
    );

    const clearSelBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-sm',
        disabled: selectedCopies.size === 0,
        on: {
          click: () => {
            selectedCopies.clear();
            renderSummaryAndGroups();
          },
        },
      },
      'Сбросить выбор',
    );

    const previewDeleteBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-danger',
        disabled: selectedCopies.size === 0,
        on: { click: () => runDeletePlanStep1() },
      },
      icon('eye', 'cd-icon-sm'),
      `Предпросмотр удаления (${selectedCopies.size} · ${formatBytes(selectedBytes)})`,
    );

    summaryHost.appendChild(
      el(
        'div',
        { className: 'card stack' },
        el(
          'div',
          { className: 'kpi-grid' },
          el('div', { className: 'kpi-card' }, el('div', { className: 'kpi-top' }, el('span', { text: 'Групп дубликатов' })), el('div', { className: 'kpi-value', text: String(groups.length) })),
          el('div', { className: 'kpi-card' }, el('div', { className: 'kpi-top' }, el('span', { text: 'Сколько места можно освободить' })), el('div', { className: 'kpi-value text-ok', text: formatBytes(totalWasted) })),
          el('div', { className: 'kpi-card' }, el('div', { className: 'kpi-top' }, el('span', { text: 'Выбрано к удалению' })), el('div', { className: 'kpi-value', text: `${selectedCopies.size} (${formatBytes(selectedBytes)})` })),
        ),
        el(
          'div',
          { className: 'alert alert-ok' },
          icon('shield'),
          el('strong', { text: 'Защита: минимум 1 копия всегда сохраняется' }),
          el('span', { text: ' — перед удалением выполняется dry-run план с HMAC-подписью и проверка наличия выживающей копии.' }),
        ),
        el('div', { className: 'btn-row' }, autoSelectBtn, clearSelBtn, previewDeleteBtn),
      ),
    );

    if (groups.length === 0) {
      groupsHost.appendChild(
        el(
          'div',
          { className: 'card' },
          emptyState('check', 'Дубликаты не обнаружены', 'Все файлы в выбранных хранилищах уникальны.'),
        ),
      );
      return;
    }

    for (const g of groups) {
      const copies = Array.isArray(g.copies) ? g.copies : [];
      const selectedInGroup = copies.filter((c) => selectedCopies.has(copyKey(c))).length;
      const isExact = g.match_type === 'exact_hash';

      const rows = el('div', { className: 'dedup-copies' });
      for (const c of copies) {
        const key = copyKey(c);
        const isSelected = selectedCopies.has(key);
        const wouldDeleteLast = !isSelected && selectedInGroup >= copies.length - 1;

        const cb = el('input', {
          type: 'checkbox',
          checked: isSelected,
          disabled: wouldDeleteLast,
          title: wouldDeleteLast ? 'Защита: минимум 1 копия всегда сохраняется' : 'Выбрать эту копию для удаления',
          on: {
            change: () => {
              if (cb.checked) {
                if (selectedInGroup >= copies.length - 1) {
                  cb.checked = false;
                  toast('Защита: минимум 1 копия всегда сохраняется', 'warn');
                  return;
                }
                selectedCopies.set(key, c);
              } else {
                selectedCopies.delete(key);
              }
              renderSummaryAndGroups();
            },
          },
        });

        rows.appendChild(
          el(
            'div',
            { className: c.recommended_keep ? 'dedup-copy-row is-recommended' : 'dedup-copy-row' },
            cb,
            el(
              'div',
              { className: 'dedup-copy-main' },
              el(
                'div',
                { className: 'btn-row' },
                el('strong', { text: c.endpoint_name || c.endpoint_id }),
                badge(c.provider_kind || 'storage'),
                c.recommended_keep ? badge('Рекомендуется оставить', 'ok') : null,
                wouldDeleteLast ? badge('Последняя копия защищена', 'cyan') : null,
              ),
              el('div', { className: 'cell-path text-secondary', text: c.path }),
            ),
            el(
              'div',
              { className: 'stack-sm cell-nowrap' },
              el('span', { className: 'tabular', text: formatBytes(c.size) }),
              el('span', { className: 'form-hint tabular', text: formatDateTime(c.mod_time) }),
            ),
          ),
        );
      }

      groupsHost.appendChild(
        el(
          'div',
          { className: 'dedup-group' },
          el(
            'div',
            { className: 'dedup-group-head' },
            el(
              'div',
              { className: 'btn-row' },
              badge(isExact ? 'Точный хэш' : 'Вероятный дубль', isExact ? 'ok' : 'warn'),
              el('strong', { className: 'tabular', text: `Размер: ${formatBytes(g.file_size)}` }),
              badge(`Копий: ${copies.length}`),
              badge(`Освободится: ${formatBytes(g.wasted_bytes)}`, 'cyan'),
            ),
            g.hash_value ? el('span', { className: 'tag-mono', text: `${g.hash_algo || 'hash'}: ${String(g.hash_value).slice(0, 16)}…` }) : null,
          ),
          rows,
        ),
      );
    }
  }

  // Step 1: POST /api/v1/dedup/delete-plan -> dry-run modal -> Step 2: POST /api/v1/dedup/delete-execute
  async function runDeletePlanStep1() {
    const chosen = Array.from(selectedCopies.values());
    if (chosen.length === 0) {
      return;
    }

    const copyIds = chosen.map((c) => c.copy_id).filter(Boolean);
    const fileIndexIds = chosen.map((c) => c.file_index_id).filter((n) => Number.isFinite(Number(n)) && Number(n) > 0);

    try {
      const plan = await api.planDedupDelete({
        copy_ids: copyIds,
        file_index_ids: fileIndexIds,
        min_keep: 1,
      });

      const deleteCount = Number(plan.delete_count ?? (Array.isArray(plan.items) ? plan.items.length : chosen.length));
      const reclaimBytes = Number(plan.reclaim_bytes ?? plan.reclaimable_bytes ?? 0);
      const blockedGroups = asList(plan, 'blocked_groups', 'blocked');
      const items = asList(plan, 'items', 'deletions');

      const bodyNodes = [
        el(
          'div',
          { className: 'alert alert-warn' },
          icon('alert'),
          el('span', { text: `Шаг 1 из 2 (Dry-Run): к удалению запланировано ${deleteCount} копий, будет освобождено ${formatBytes(reclaimBytes)}.` }),
        ),
        el(
          'div',
          { className: 'alert alert-ok' },
          icon('shield'),
          el('span', { text: 'Защита: минимум 1 копия всегда сохраняется. Перед физическим удалением сервер проверит существование выживающей копии (Stat).' }),
        ),
      ];

      if (blockedGroups.length > 0) {
        bodyNodes.push(
          el(
            'div',
            { className: 'alert alert-danger' },
            icon('lock'),
            el('span', { text: `Заблокировано защитой последней копии групп: ${blockedGroups.length}. Эти файлы удалены не будут.` }),
          ),
        );
      }

      const previewList = items.length > 0 ? items : chosen;
      const tbody = el('tbody');
      for (const it of previewList.slice(0, 150)) {
        tbody.appendChild(
          el(
            'tr',
            {},
            el('td', { text: it.endpoint_name || it.endpoint_id || '—' }),
            el('td', { className: 'cell-path', text: it.path || '' }),
            el('td', { className: 'tabular cell-nowrap', text: formatBytes(it.size || 0) }),
          ),
        );
      }
      bodyNodes.push(
        el(
          'div',
          { className: 'table-wrap' },
          el(
            'table',
            { className: 'cd-table' },
            el('thead', {}, el('tr', {}, el('th', { text: 'Хранилище' }), el('th', { text: 'Удаляемый путь' }), el('th', { text: 'Размер' }))),
            tbody,
          ),
        ),
      );

      const confirmBtn = el(
        'button',
        {
          type: 'button',
          className: 'btn btn-danger',
          disabled: deleteCount <= 0,
          on: {
            click: async () => {
              confirmBtn.disabled = true;
              try {
                const execPayload = {
                  plan_id: plan.plan_id,
                  plan_hash: plan.plan_hash,
                  confirm_delete_count: deleteCount,
                };
                if (plan.confirm_token) {
                  execPayload.confirm_token = plan.confirm_token;
                }
                const res = await api.executeDedupDelete(execPayload);
                const errors = Array.isArray(res?.errors) ? res.errors : [];
                const hasDeletedCount = typeof res?.deleted_count === 'number' && Number.isFinite(res.deleted_count);
                const deletedCount = hasDeletedCount ? res.deleted_count : 0;
                const hasFreedBytes = typeof res?.freed_bytes === 'number' && Number.isFinite(res.freed_bytes);

                selectedCopies.clear();
                closeModal();

                if (errors.length > 0) {
                  const first = errors[0];
                  const firstMsg =
                    typeof first === 'string'
                      ? first
                      : [first?.path, first?.error || first?.message].filter(Boolean).join(': ') || 'неизвестная ошибка';
                  if (deletedCount === 0) {
                    toast(
                      `Удаление не выполнено: удалено 0, ошибок: ${errors.length} (${firstMsg})`,
                      'danger',
                      7500,
                    );
                  } else {
                    toast(
                      `Удаление завершено с ошибками: удалено ${deletedCount}, ошибок: ${errors.length} (${firstMsg})`,
                      'warn',
                      7500,
                    );
                  }
                  if (lastScanParams) {
                    await runScan(lastScanParams, { silentSuccess: true });
                  } else {
                    await loadEndpoints();
                  }
                } else {
                  const actualDeleted = hasDeletedCount ? deletedCount : deleteCount;
                  const actualFreed = hasFreedBytes ? res.freed_bytes : reclaimBytes;
                  toast(
                    `Удаление дубликатов выполнено (${actualDeleted} копий, освобождено ${formatBytes(actualFreed)})`,
                    'ok',
                  );
                  if (actualDeleted > 0) {
                    maybeNotifySupportMilestone({
                      title: `Освобождено ${formatBytes(actualFreed)}`,
                      detail:
                        'Дубликаты безопасно очищены с защитой последней копии. CloudDock бесплатен и поддерживается донатами.',
                      hasError: false,
                    });
                  }
                  // Remove deleted copies from current view cleanly until next scan
                  const deletedKeys = new Set(chosen.map((c) => copyKey(c)));
                  groups = groups
                    .map((g) => ({
                      ...g,
                      copies: (g.copies || []).filter((c) => !deletedKeys.has(copyKey(c))),
                    }))
                    .filter((g) => g.copies.length >= 2);
                  renderSummaryAndGroups();
                }
              } catch (err) {
                toast(err.message || 'Ошибка подтверждения удаления', 'danger', 6500);
                confirmBtn.disabled = false;
              }
            },
          },
        },
        icon('trash', 'cd-icon-sm'),
        `Подтвердить удаление (${deleteCount})`,
      );

      openModal({
        title: 'Предпросмотр удаления дубликатов (Dry-Run)',
        body: bodyNodes,
        footer: [
          el('button', { type: 'button', className: 'btn', text: 'Отмена', on: { click: closeModal } }),
          confirmBtn,
        ],
        wide: true,
      });
    } catch (err) {
      toast(err.message || 'Не удалось построить план удаления', 'danger');
    }
  }

  return () => {
    destroyed = true;
  };
}
