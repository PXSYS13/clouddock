// View: Поиск по облакам (#/search)
// Unified cross-cloud full-index search with Cyrillic support, extension chips,
// endpoint/type/min-size filters, sorting, and 50-item pagination.

import { api } from '../api.js';
import {
  badge,
  clear,
  el,
  emptyState,
  formatBytes,
  formatDateTime,
  icon,
  loadingState,
  providerLabel,
  toast,
} from '../ui.js';

const PAGE_LIMIT = 50;

const QUICK_EXTS = [
  { id: '', label: 'Все' },
  { id: 'pdf', label: 'pdf' },
  { id: 'docx', label: 'docx' },
  { id: 'xlsx', label: 'xlsx' },
  { id: 'jpg', label: 'jpg' },
  { id: 'png', label: 'png' },
  { id: 'mp4', label: 'mp4' },
  { id: 'zip', label: 'zip' },
];

const SORT_OPTIONS = [
  { value: 'mod_time:desc', label: 'Новые сверху' },
  { value: 'mod_time:asc', label: 'Старые сверху' },
  { value: 'size:desc', label: 'Крупные сверху' },
  { value: 'size:asc', label: 'Мелкие сверху' },
  { value: 'name:asc', label: 'Имя А→Я' },
  { value: 'name:desc', label: 'Имя Я→А' },
];

export function renderSearch(root, app) {
  let destroyed = false;
  let endpoints = [];
  let searchSeq = 0;

  const state = {
    q: '',
    ext: '',
    endpointId: '',
    typeFilter: 'all',
    minSizeKb: '',
    sortOption: 'mod_time:desc',
    offset: 0,
  };

  const controlsCard = el('section', { className: 'card stack' });
  const resultsCard = el('section', { className: 'card stack' });
  root.appendChild(controlsCard);
  root.appendChild(resultsCard);

  const refreshBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn',
      on: {
        click: async () => {
          await loadEndpoints();
          await runSearch();
        },
      },
    },
    icon('refresh', 'cd-icon-sm'),
    'Обновить',
  );
  app.setTopbarActions([refreshBtn]);

  const queryInput = el('input', {
    className: 'input',
    type: 'text',
    placeholder: 'Имя файла или фрагмент пути (кириллица поддерживается)...',
  });
  const customExtInput = el('input', {
    className: 'input mono',
    type: 'text',
    placeholder: 'Своё расширение (например: txt, mkv, psd)',
  });
  const endpointSelect = el('select', { className: 'select' });
  const typeSelect = el('select', { className: 'select' });
  typeSelect.appendChild(el('option', { value: 'all', text: 'Все (файлы и папки)' }));
  typeSelect.appendChild(el('option', { value: 'files', text: 'Только файлы' }));
  typeSelect.appendChild(el('option', { value: 'dirs', text: 'Только папки' }));

  const minSizeInput = el('input', {
    className: 'input mono',
    type: 'number',
    min: '0',
    step: '1',
    placeholder: '0 (без ограничения)',
  });

  const sortSelect = el('select', { className: 'select' });
  for (const opt of SORT_OPTIONS) {
    sortSelect.appendChild(el('option', { value: opt.value, text: opt.label }));
  }
  sortSelect.value = state.sortOption;

  const extChipNodes = [];

  function syncExtChips() {
    const active = state.ext.trim().replace(/^\.+/, '').toLowerCase();
    for (const item of extChipNodes) {
      item.btn.classList.toggle('is-active', active === item.id);
    }
  }

  function hasActiveFilters() {
    return Boolean(
      state.q.trim() ||
        state.ext.trim() ||
        state.endpointId ||
        state.typeFilter !== 'all' ||
        Number(state.minSizeKb) > 0,
    );
  }

  function readControlsIntoState() {
    state.q = queryInput.value;
    state.ext = customExtInput.value;
    state.endpointId = endpointSelect.value;
    state.typeFilter = typeSelect.value;
    state.minSizeKb = minSizeInput.value;
    state.sortOption = sortSelect.value;
  }

  function resetFilters() {
    state.q = '';
    state.ext = '';
    state.endpointId = '';
    state.typeFilter = 'all';
    state.minSizeKb = '';
    state.sortOption = 'mod_time:desc';
    state.offset = 0;

    queryInput.value = '';
    customExtInput.value = '';
    endpointSelect.value = '';
    typeSelect.value = 'all';
    minSizeInput.value = '';
    sortSelect.value = state.sortOption;
    syncExtChips();
    runSearch();
  }

  function submitNewSearch() {
    readControlsIntoState();
    state.offset = 0;
    runSearch();
  }

  queryInput.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      submitNewSearch();
    }
  });

  customExtInput.addEventListener('input', () => {
    state.ext = customExtInput.value;
    syncExtChips();
  });
  customExtInput.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      submitNewSearch();
    }
  });

  minSizeInput.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      submitNewSearch();
    }
  });

  endpointSelect.addEventListener('change', submitNewSearch);
  typeSelect.addEventListener('change', submitNewSearch);
  sortSelect.addEventListener('change', submitNewSearch);

  function buildControls() {
    clear(controlsCard);
    extChipNodes.length = 0;

    const searchBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-primary',
        on: { click: submitNewSearch },
      },
      icon('search', 'cd-icon-sm'),
      'Найти',
    );
    const resetBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn',
        on: { click: resetFilters },
      },
      icon('x', 'cd-icon-sm'),
      'Сбросить',
    );

    const chipsBar = el('div', { className: 'chip-bar' });
    for (const item of QUICK_EXTS) {
      const btn = el('button', {
        type: 'button',
        className: item.id === '' ? 'chip is-active' : 'chip',
        text: item.label,
        on: {
          click: () => {
            state.ext = item.id;
            customExtInput.value = item.id;
            syncExtChips();
            submitNewSearch();
          },
        },
      });
      extChipNodes.push({ id: item.id, btn });
      chipsBar.appendChild(btn);
    }

    controlsCard.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('search', 'cd-icon-sm'), 'Параметры поиска'),
          el('p', {
            className: 'card-subtitle',
            text: 'Поиск выполняется по локальному SQLite-индексу всех проиндексированных облаков и NAS без сетевых запросов',
          }),
        ),
      ),
    );

    controlsCard.appendChild(
      el(
        'div',
        { className: 'form-field' },
        el('label', { className: 'form-label', text: 'Поисковый запрос' }),
        el('div', { className: 'input-inline' }, queryInput, searchBtn, resetBtn),
      ),
    );

    controlsCard.appendChild(
      el(
        'div',
        { className: 'form-grid' },
        el(
          'div',
          { className: 'form-field' },
          el('label', { className: 'form-label', text: 'Быстрый фильтр по расширению' }),
          chipsBar,
        ),
        el(
          'div',
          { className: 'form-field' },
          el('label', { className: 'form-label', text: 'Произвольное расширение' }),
          customExtInput,
        ),
      ),
    );

    controlsCard.appendChild(
      el(
        'div',
        { className: 'form-grid' },
        el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Хранилище' }), endpointSelect),
        el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Тип объектов' }), typeSelect),
        el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Минимальный размер (КБ)' }), minSizeInput),
        el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Сортировка' }), sortSelect),
      ),
    );

    syncExtChips();
  }

  function populateEndpointSelect() {
    const prev = state.endpointId;
    clear(endpointSelect);
    endpointSelect.appendChild(el('option', { value: '', text: 'Все хранилища' }));
    for (const ep of endpoints) {
      endpointSelect.appendChild(
        el('option', { value: ep.id, text: `${ep.name} (${providerLabel(ep.kind)})` }),
      );
    }
    const stillExists = prev && endpoints.some((ep) => ep.id === prev);
    endpointSelect.value = stillExists ? prev : '';
    state.endpointId = endpointSelect.value;
  }

  async function loadEndpoints() {
    try {
      endpoints = await api.listEndpoints();
      if (destroyed) {
        return;
      }
      populateEndpointSelect();
    } catch (err) {
      if (destroyed) {
        return;
      }
      toast(err.message || 'Не удалось загрузить список хранилищ', 'danger');
    }
  }

  async function runSearch({ allowOffsetReset = true } = {}) {
    const cleanExt = state.ext.trim().replace(/^\.+/, '');
    if (cleanExt.includes('/')) {
      toast('Расширение не может содержать символ «/»', 'warn');
      return;
    }

    let minSizeBytes = '';
    const rawMinKb = String(state.minSizeKb || '').trim();
    if (rawMinKb !== '') {
      const kbNum = Number(rawMinKb);
      if (!Number.isFinite(kbNum) || kbNum < 0) {
        toast('Минимальный размер (КБ) должен быть неотрицательным числом', 'warn');
        return;
      }
      if (kbNum > 0) {
        minSizeBytes = Math.round(kbNum * 1024);
      }
    }

    const [sortBy, order] = String(state.sortOption || 'mod_time:desc').split(':');
    const params = {
      limit: PAGE_LIMIT,
      offset: state.offset,
      sort: sortBy || 'mod_time',
      order: order || 'desc',
    };
    if (state.q.trim()) {
      params.q = state.q.trim();
    }
    if (cleanExt) {
      params.ext = cleanExt;
    }
    if (state.endpointId) {
      params.endpoint_id = state.endpointId;
    }
    if (state.typeFilter === 'files') {
      params.only_files = 'true';
    } else if (state.typeFilter === 'dirs') {
      params.only_dirs = 'true';
    }
    if (minSizeBytes !== '') {
      params.min_size = minSizeBytes;
    }

    const seq = ++searchSeq;
    clear(resultsCard);
    resultsCard.appendChild(loadingState('Поиск по индексу хранилищ…'));

    try {
      const res = await api.searchFiles(params);
      if (destroyed || seq !== searchSeq) {
        return;
      }
      const normalized = res || { hits: [], total_count: 0, limit: PAGE_LIMIT, offset: state.offset };
      const hits = Array.isArray(normalized.hits) ? normalized.hits : [];
      const totalCount = Number(normalized.total_count) || 0;
      if (allowOffsetReset && hits.length === 0 && totalCount > 0 && state.offset > 0) {
        state.offset = 0;
        await runSearch({ allowOffsetReset: false });
        return;
      }
      renderResults(normalized);
    } catch (err) {
      if (destroyed || seq !== searchSeq) {
        return;
      }
      clear(resultsCard);
      resultsCard.appendChild(
        el(
          'div',
          { className: 'alert alert-danger' },
          icon('alert'),
          el('span', { text: err.message || 'Ошибка выполнения поиска' }),
        ),
      );
    }
  }

  function renderResults(res) {
    clear(resultsCard);

    const hits = Array.isArray(res.hits) ? res.hits : [];
    const totalCount = Number(res.total_count) || 0;
    const limit = Number(res.limit) || PAGE_LIMIT;
    const offset = Number(res.offset) || 0;

    const rangeFrom = hits.length > 0 ? offset + 1 : 0;
    const rangeTo = hits.length > 0 ? offset + hits.length : 0;
    const rangeText =
      hits.length > 0
        ? `Показаны ${rangeFrom}–${rangeTo} из ${totalCount.toLocaleString('ru-RU')}`
        : 'Совпадений не найдено';

    const prevBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-sm',
        disabled: offset <= 0,
        on: {
          click: () => {
            state.offset = Math.max(0, offset - limit);
            runSearch();
          },
        },
      },
      'Назад',
    );
    const nextBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-sm',
        disabled: offset + hits.length >= totalCount,
        on: {
          click: () => {
            state.offset = offset + limit;
            runSearch();
          },
        },
      },
      'Вперёд',
    );

    resultsCard.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el(
            'h2',
            { className: 'card-title' },
            icon('file', 'cd-icon-sm'),
            `Найдено: ${totalCount.toLocaleString('ru-RU')}`,
          ),
          el('p', { className: 'card-subtitle', text: rangeText }),
        ),
        el('div', { className: 'btn-row' }, prevBtn, nextBtn),
      ),
    );

    if (hits.length === 0) {
      if (hasActiveFilters()) {
        resultsCard.appendChild(
          emptyState(
            'search',
            'По заданным фильтрам ничего не найдено',
            'Измените запрос, расширение или сбросьте фильтры. Если файлы добавились недавно, запустите «Индексировать» в разделе «Облака и NAS».',
            el(
              'button',
              { type: 'button', className: 'btn btn-primary', on: { click: resetFilters } },
              'Сбросить фильтры',
            ),
          ),
        );
      } else {
        resultsCard.appendChild(
          emptyState(
            'search',
            'Индекс файлов пока пуст',
            'Перейдите в раздел «Облака и NAS» и нажмите «Индексировать» на подключённых хранилищах, чтобы наполнить локальный поисковый индекс.',
            el(
              'button',
              {
                type: 'button',
                className: 'btn btn-primary',
                on: { click: () => app.navigate('#/storages') },
              },
              icon('cloud', 'cd-icon-sm'),
              'Перейти к «Облака и NAS»',
            ),
          ),
        );
      }
      return;
    }

    const tbody = el('tbody');
    for (const hit of hits) {
      const storageBadges = el(
        'div',
        { className: 'tags-row' },
        badge(hit.endpoint_name || hit.endpoint_id || 'Хранилище', 'cyan'),
        hit.provider_kind ? badge(String(hit.provider_kind)) : null,
      );

      const pathCell = el(
        'div',
        { className: 'btn-row' },
        icon(hit.is_dir ? 'folder' : 'file', 'cd-icon-sm'),
        el('span', { className: 'cell-path', text: hit.path || hit.name || '' }),
      );

      const shaNode = hit.sha256
        ? el('span', { className: 'tag-mono', text: String(hit.sha256).slice(0, 12), title: hit.sha256 })
        : el('span', { className: 'muted', text: '—' });

      tbody.appendChild(
        el(
          'tr',
          {},
          el('td', { className: 'cell-nowrap' }, storageBadges),
          el('td', {}, pathCell),
          el('td', {
            className: 'tabular cell-nowrap',
            text: hit.is_dir ? 'Папка' : formatBytes(hit.size),
          }),
          el('td', { className: 'tabular cell-nowrap', text: formatDateTime(hit.mod_time) }),
          el('td', { className: 'cell-nowrap' }, shaNode),
        ),
      );
    }

    resultsCard.appendChild(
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
              el('th', { text: 'Хранилище' }),
              el('th', { text: 'Файл / Путь' }),
              el('th', { text: 'Размер' }),
              el('th', { text: 'Изменён' }),
              el('th', { text: 'SHA-256' }),
            ),
          ),
          tbody,
        ),
      ),
    );
  }

  buildControls();
  populateEndpointSelect();
  loadEndpoints();
  runSearch();

  return () => {
    destroyed = true;
  };
}
