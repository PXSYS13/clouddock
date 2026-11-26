// View 5: Сравнение (#/diff)
// Multi-storage 2..N comparator + status filters + cherry-pick Copy/Delete via /api/v1/diff/apply.

import { api, asList } from '../api.js';
import {
  badge,
  clear,
  closeModal,
  confirmModal,
  diffStatusInfo,
  el,
  emptyState,
  formatBytes,
  formatDateTime,
  icon,
  loadingState,
  openModal,
  toast,
} from '../ui.js';

export function renderDiff(root, app) {
  let destroyed = false;
  let endpoints = [];
  let selectedRefs = []; // [{ endpoint_id, prefix }]
  let diffItems = [];
  let activeFilter = 'all';
  let searchQuery = '';
  const selectedPaths = new Set();

  const controlsCard = el('section', { className: 'card stack' });
  const resultsCard = el('section', { className: 'card stack' });

  root.appendChild(controlsCard);
  root.appendChild(resultsCard);

  const refreshBtn = el(
    'button',
    { type: 'button', className: 'btn', on: { click: () => loadEndpoints() } },
    icon('refresh', 'cd-icon-sm'),
    'Обновить хранилища',
  );
  app.setTopbarActions([refreshBtn]);

  loadEndpoints();

  async function loadEndpoints() {
    clear(controlsCard);
    controlsCard.appendChild(loadingState('Загрузка хранилищ для сравнения…'));
    try {
      endpoints = await api.listEndpoints();
      if (destroyed) {
        return;
      }
      if (selectedRefs.length === 0 && endpoints.length >= 2) {
        selectedRefs = [
          { endpoint_id: endpoints[0].id, prefix: '' },
          { endpoint_id: endpoints[1].id, prefix: '' },
        ];
      }
      renderControls();
      renderResults();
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

  function epName(id) {
    const found = endpoints.find((e) => e.id === id);
    return found ? found.name : id;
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
          el('h2', { className: 'card-title' }, icon('diff', 'cd-icon-sm'), 'Выбор хранилищ для сравнения (2..N)'),
          el('p', { className: 'card-subtitle', text: 'Выберите два или более хранилищ и при необходимости укажите подпапку (префикс) в каждом' }),
        ),
      ),
    );

    if (endpoints.length < 2) {
      controlsCard.appendChild(
        emptyState(
          'diff',
          'Нужно минимум 2 хранилища',
          'Подключите не менее двух облаков, локальных дисков или NAS для сравнения.',
          el('button', { type: 'button', className: 'btn btn-primary', on: { click: () => app.navigate('#/storages', { openAdd: true }) } }, 'Перейти к «Облака и NAS»'),
        ),
      );
      return;
    }

    const list = el('div', { className: 'stack-sm' });
    const refMap = new Map(selectedRefs.map((r) => [r.endpoint_id, r]));

    for (const ep of endpoints) {
      const existing = refMap.get(ep.id);
      const isChecked = Boolean(existing);

      const prefInput = el('input', {
        className: 'input mono',
        type: 'text',
        value: existing ? existing.prefix : '',
        placeholder: 'Префикс (опционально, например: photos/)',
        disabled: !isChecked,
        on: {
          input: () => {
            const target = selectedRefs.find((r) => r.endpoint_id === ep.id);
            if (target) {
              target.prefix = prefInput.value.trim();
            }
          },
        },
      });

      const cb = el('input', {
        type: 'checkbox',
        checked: isChecked,
        on: {
          change: () => {
            if (cb.checked) {
              selectedRefs.push({ endpoint_id: ep.id, prefix: prefInput.value.trim() });
              prefInput.disabled = false;
            } else {
              selectedRefs = selectedRefs.filter((r) => r.endpoint_id !== ep.id);
              prefInput.disabled = true;
            }
          },
        },
      });

      list.appendChild(
        el(
          'div',
          { className: 'target-item' },
          el('label', { className: 'checkbox-row' }, cb, el('strong', { text: ep.name }), badge(ep.kind)),
          prefInput,
        ),
      );
    }

    const useIndexCb = el('input', { type: 'checkbox', checked: true });
    const compareBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-primary',
        on: {
          click: async () => {
            if (selectedRefs.length < 2) {
              toast('Выберите минимум 2 хранилища для сравнения', 'warn');
              return;
            }
            compareBtn.disabled = true;
            clear(resultsCard);
            resultsCard.appendChild(loadingState('Выполняется сравнение файлов между хранилищами…'));
            try {
              const res = await api.computeDiff({
                refs: selectedRefs.map((r) => ({ endpoint_id: r.endpoint_id, prefix: r.prefix || '' })),
                use_index: useIndexCb.checked,
              });
              if (destroyed) {
                return;
              }
              diffItems = asList(res, 'items', 'diff');
              selectedPaths.clear();
              renderResults();
              toast(`Сравнение завершено: найдено ${diffItems.length} позиций`, 'ok');
            } catch (err) {
              if (destroyed) {
                return;
              }
              clear(resultsCard);
              resultsCard.appendChild(
                el('div', { className: 'alert alert-danger' }, icon('alert'), el('span', { text: err.message || 'Ошибка сравнения' })),
              );
            } finally {
              compareBtn.disabled = false;
            }
          },
        },
      },
      icon('diff', 'cd-icon-sm'),
      'Сравнить',
    );

    controlsCard.appendChild(list);
    controlsCard.appendChild(
      el(
        'div',
        { className: 'quota-row' },
        el('label', { className: 'checkbox-row' }, useIndexCb, el('span', { text: 'Использовать локальный SQLite-индекс (быстро для 100k+ файлов)' })),
        compareBtn,
      ),
    );
  }

  function getFilteredItems() {
    const q = searchQuery.trim().toLowerCase();
    return diffItems.filter((it) => {
      if (activeFilter !== 'all' && it.status !== activeFilter) {
        return false;
      }
      if (q && !String(it.rel_path || '').toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }

  function renderResults() {
    clear(resultsCard);
    if (diffItems.length === 0) {
      resultsCard.appendChild(
        emptyState('diff', 'Результаты сравнения появятся здесь', 'Выберите 2 или более хранилища выше и нажмите «Сравнить».'),
      );
      return;
    }

    const counts = {
      all: diffItems.length,
      modified: diffItems.filter((i) => i.status === 'modified').length,
      missing_some: diffItems.filter((i) => i.status === 'missing_some').length,
      conflict: diffItems.filter((i) => i.status === 'conflict' || i.status === 'type_mismatch').length,
      identical: diffItems.filter((i) => i.status === 'identical').length,
    };

    const filterChips = el(
      'div',
      { className: 'chip-bar' },
      ...[
        { id: 'all', label: `Все (${counts.all})` },
        { id: 'modified', label: `Изменены (${counts.modified})` },
        { id: 'missing_some', label: `Отсутствуют (${counts.missing_some})` },
        { id: 'conflict', label: `Конфликт (${counts.conflict})` },
        { id: 'identical', label: `Идентичны (${counts.identical})` },
      ].map((f) =>
        el('button', {
          type: 'button',
          className: activeFilter === f.id ? 'chip is-active' : 'chip',
          text: f.label,
          on: {
            click: () => {
              activeFilter = f.id;
              renderResults();
            },
          },
        }),
      ),
    );

    const searchIn = el('input', {
      className: 'input',
      type: 'search',
      value: searchQuery,
      placeholder: 'Фильтр по пути файла…',
      on: {
        input: () => {
          searchQuery = searchIn.value;
          renderResults();
        },
      },
    });

    const filtered = getFilteredItems();

    const copyBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-primary btn-sm',
        disabled: selectedPaths.size === 0,
        on: { click: () => openApplyModal('copy') },
      },
      icon('copy', 'cd-icon-sm'),
      `Скопировать (${selectedPaths.size})`,
    );

    const deleteBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-danger-soft btn-sm',
        disabled: selectedPaths.size === 0,
        on: { click: () => openApplyModal('delete') },
      },
      icon('trash', 'cd-icon-sm'),
      `Удалить (${selectedPaths.size})`,
    );

    resultsCard.appendChild(
      el(
        'div',
        { className: 'card-header' },
        filterChips,
        el('div', { className: 'btn-row' }, copyBtn, deleteBtn),
      ),
    );
    resultsCard.appendChild(searchIn);

    if (filtered.length === 0) {
      resultsCard.appendChild(emptyState('search', 'Нет файлов по выбранному фильтру', 'Измените фильтр статуса или строку поиска.'));
      return;
    }

    const activeRefIds = selectedRefs.map((r) => r.endpoint_id);
    const selectAllCb = el('input', {
      type: 'checkbox',
      checked: filtered.length > 0 && filtered.every((it) => selectedPaths.has(it.rel_path)),
      on: {
        change: () => {
          if (selectAllCb.checked) {
            for (const it of filtered) {
              selectedPaths.add(it.rel_path);
            }
          } else {
            for (const it of filtered) {
              selectedPaths.delete(it.rel_path);
            }
          }
          renderResults();
        },
      },
    });

    const headRow = el(
      'tr',
      {},
      el('th', {}, selectAllCb),
      el('th', { text: 'Путь файла' }),
      el('th', { text: 'Статус' }),
      ...activeRefIds.map((id) => el('th', { text: epName(id) })),
    );

    const tbody = el('tbody');
    const visible = filtered.slice(0, 300);

    for (const item of visible) {
      const st = diffStatusInfo(item.status);
      const rowCb = el('input', {
        type: 'checkbox',
        checked: selectedPaths.has(item.rel_path),
        on: {
          change: () => {
            if (rowCb.checked) {
              selectedPaths.add(item.rel_path);
            } else {
              selectedPaths.delete(item.rel_path);
            }
            renderResults();
          },
        },
      });

      const sideCells = activeRefIds.map((id) => {
        const side = item.sides && item.sides[id];
        if (!side || !side.exists) {
          return el('td', {}, badge('Отсутствует', 'danger'));
        }
        const h = side.hashes?.sha256 || side.hashes?.md5 || side.hashes?.native_hash || '';
        return el(
          'td',
          {},
          el(
            'div',
            { className: 'stack-sm' },
            el('span', { className: 'tabular', text: side.is_dir ? 'Папка' : formatBytes(side.size) }),
            el('span', { className: 'form-hint tabular', text: formatDateTime(side.mod_time) }),
            h ? el('span', { className: 'tag-mono', text: h.slice(0, 10) }) : null,
          ),
        );
      });

      tbody.appendChild(
        el(
          'tr',
          {},
          el('td', {}, rowCb),
          el('td', { className: 'cell-path', text: item.rel_path }),
          el(
            'td',
            { className: 'cell-nowrap' },
            el('div', { className: 'stack-sm' }, badge(st.label, st.tone), item.hash_verified ? badge('Хэш сверен', 'ok') : null),
          ),
          ...sideCells,
        ),
      );
    }

    resultsCard.appendChild(
      el(
        'div',
        { className: 'table-wrap' },
        el('table', { className: 'cd-table' }, el('thead', {}, headRow), tbody),
      ),
    );

    if (filtered.length > visible.length) {
      resultsCard.appendChild(
        el('span', { className: 'form-hint', text: `Показаны первые ${visible.length} из ${filtered.length} строк. Используйте фильтр пути для уточнения.` }),
      );
    }
  }

  function openApplyModal(action) {
    const paths = Array.from(selectedPaths);
    if (paths.length === 0) {
      return;
    }

    const activeRefs = selectedRefs;
    const srcSel = el('select', { className: 'select' });
    const dstSel = el('select', { className: 'select' });
    for (const r of activeRefs) {
      srcSel.appendChild(el('option', { value: r.endpoint_id, text: epName(r.endpoint_id) }));
      dstSel.appendChild(el('option', { value: r.endpoint_id, text: epName(r.endpoint_id) }));
    }
    if (activeRefs.length > 1) {
      dstSel.value = activeRefs[1].endpoint_id;
    }

    const bodyNodes = [
      el('p', {
        text:
          action === 'copy'
            ? `Будет скопировано выбранных объектов: ${paths.length}. Выберите хранилище-источник и хранилище-назначение.`
            : `Будет удалено выбранных объектов: ${paths.length}. Выберите хранилище, из которого нужно удалить файлы.`,
      }),
    ];

    if (action === 'copy') {
      bodyNodes.push(
        el(
          'div',
          { className: 'form-grid' },
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Скопировать ИЗ' }), srcSel),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Скопировать В' }), dstSel),
        ),
      );
    } else {
      bodyNodes.push(
        el('div', { className: 'alert alert-danger' }, icon('alert'), el('span', { text: 'Удаление необратимо для хранилищ без корзины. Проверьте выбранное хранилище!' })),
        el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Удалить ИЗ хранилища' }), dstSel),
      );
    }

    const execBtn = el(
      'button',
      {
        type: 'button',
        className: action === 'copy' ? 'btn btn-primary' : 'btn btn-danger',
        on: {
          click: async () => {
            if (action === 'copy' && srcSel.value === dstSel.value) {
              toast('Источник и назначение должны различаться', 'warn');
              return;
            }
            const srcRef = activeRefs.find((r) => r.endpoint_id === srcSel.value) || { prefix: '' };
            const dstRef = activeRefs.find((r) => r.endpoint_id === dstSel.value) || { prefix: '' };

            if (action === 'delete') {
              const ok = await confirmModal({
                title: 'Подтвердить удаление из хранилища?',
                message: `Удалить ${paths.length} файлов из «${epName(dstSel.value)}»?`,
                confirmText: 'Удалить',
                confirmTone: 'danger',
              });
              if (!ok) {
                return;
              }
            }

            execBtn.disabled = true;
            try {
              const operations = paths.map((relPath) => ({
                action,
                rel_path: relPath,
                source_endpoint_id: action === 'copy' ? srcSel.value : '',
                source_prefix: action === 'copy' ? srcRef.prefix || '' : '',
                target_endpoint_id: dstSel.value,
                target_prefix: dstRef.prefix || '',
              }));
              await api.applyDiff({ operations });
              toast(action === 'copy' ? 'Копирование запущено' : 'Удаление выполнено', 'ok');
              selectedPaths.clear();
              closeModal();
              app.refreshTasks();
            } catch (err) {
              toast(err.message || 'Ошибка выполнения операции diff', 'danger');
              execBtn.disabled = false;
            }
          },
        },
      },
      action === 'copy' ? 'Скопировать' : 'Удалить выбранные',
    );

    openModal({
      title: action === 'copy' ? 'Выборочное копирование' : 'Выборочное удаление',
      body: bodyNodes,
      footer: [
        el('button', { type: 'button', className: 'btn', text: 'Отмена', on: { click: closeModal } }),
        execBtn,
      ],
    });
  }

  return () => {
    destroyed = true;
  };
}
