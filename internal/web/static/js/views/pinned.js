// View 2: Папки с ПК — SugarSync (#/pinned)
// Interactive local drive & folder tree with checkboxes + pinned folder bindings.

import { api } from '../api.js';
import {
  badge,
  clear,
  closeModal,
  confirmModal,
  conflictPolicyLabel,
  el,
  emptyState,
  formatBytes,
  icon,
  loadingState,
  openModal,
  showSyncPlanModal,
  syncModeLabel,
  toast,
} from '../ui.js';

function normalizePathKey(p) {
  return String(p || '')
    .replace(/\\/g, '/')
    .replace(/\/+$/, '')
    .toLowerCase();
}

function joinLocalPath(parent, childName) {
  if (!parent) {
    return childName;
  }
  const sep = parent.includes('\\') ? '\\' : '/';
  if (parent.endsWith('\\') || parent.endsWith('/')) {
    return `${parent}${childName}`;
  }
  return `${parent}${sep}${childName}`;
}

function baseName(p) {
  const cleaned = String(p || '').replace(/[\\/]+$/, '');
  const parts = cleaned.split(/[\\/]/);
  return parts[parts.length - 1] || cleaned || 'Папка';
}

export function renderPinned(root, app) {
  let destroyed = false;
  let roots = [];
  let pinned = [];
  let endpoints = [];
  const childrenCache = new Map();
  const expandedPaths = new Set();

  const layout = el('div', { className: 'two-col-grid' });
  const treeCard = el('section', { className: 'card' });
  const pinnedCard = el('section', { className: 'card' });

  layout.appendChild(treeCard);
  layout.appendChild(pinnedCard);
  root.appendChild(layout);

  const refreshBtn = el(
    'button',
    { type: 'button', className: 'btn', on: { click: () => loadAll() } },
    icon('refresh', 'cd-icon-sm'),
    'Обновить',
  );
  const manualPinBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn-primary',
      on: { click: () => openPinModal(null, '', '') },
    },
    icon('plus', 'cd-icon-sm'),
    'Закрепить папку вручную',
  );
  app.setTopbarActions([refreshBtn, manualPinBtn]);

  loadAll();

  async function loadAll() {
    clear(treeCard);
    clear(pinnedCard);
    treeCard.appendChild(loadingState('Чтение дисков ПК…'));
    pinnedCard.appendChild(loadingState('Загрузка закреплённых папок…'));

    const [rootsRes, pinnedRes, endpointsRes] = await Promise.allSettled([
      api.listFsRoots(),
      api.listPinned(),
      api.listEndpoints(),
    ]);
    if (destroyed) {
      return;
    }

    const failed = [
      ['диски ПК', rootsRes],
      ['закреплённые папки', pinnedRes],
      ['хранилища', endpointsRes],
    ].filter(([, r]) => r.status === 'rejected');

    if (failed.length > 0) {
      const names = failed.map(([label]) => label).join(', ');
      const firstReason = failed[0][1].reason?.message || 'ошибка запроса';
      toast(`Не удалось загрузить данные (${names}): ${firstReason}`, 'danger', 6000);
    }

    roots = rootsRes.status === 'fulfilled' ? rootsRes.value : [];
    pinned = pinnedRes.status === 'fulfilled' ? pinnedRes.value : [];
    endpoints = endpointsRes.status === 'fulfilled' ? endpointsRes.value : [];

    renderTree();
    renderPinnedList();
  }

  function findPinnedByPath(localPath) {
    const key = normalizePathKey(localPath);
    return pinned.find((p) => normalizePathKey(p.local_path) === key) || null;
  }

  function renderTree() {
    clear(treeCard);
    treeCard.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('hardDrive', 'cd-icon-sm'), 'Диски и папки ПК'),
          el('p', { className: 'card-subtitle', text: 'Отметьте галочкой любую папку на любом диске — без переноса файлов' }),
        ),
      ),
    );

    if (roots.length === 0) {
      treeCard.appendChild(
        emptyState('hardDrive', 'Локальные диски не обнаружены', 'Укажите путь к папке вручную через кнопку «Закрепить папку вручную».'),
      );
      return;
    }

    const treeContainer = el('div', { className: 'tree-root' });
    for (const r of roots) {
      treeContainer.appendChild(
        buildTreeNode({
          path: r.path,
          driveRoot: r.path,
          label: r.label ? `${r.path} (${r.label})` : r.path,
          meta: r.total_bytes > 0 ? `Свободно ${formatBytes(r.free_bytes)} / ${formatBytes(r.total_bytes)}` : r.drive_type || '',
          isRoot: true,
        }),
      );
    }
    treeCard.appendChild(treeContainer);
  }

  function buildTreeNode({ path, driveRoot, label, meta, isRoot }) {
    const nodeWrap = el('div', { className: 'tree-node' });
    const isExpanded = expandedPaths.has(path);
    const existingPin = findPinnedByPath(path);

    const toggleBtn = el(
      'button',
      {
        type: 'button',
        className: 'tree-toggle',
        ariaLabel: isExpanded ? 'Свернуть папку' : 'Раскрыть папку',
        on: {
          click: async () => {
            if (expandedPaths.has(path)) {
              expandedPaths.delete(path);
              renderTree();
              return;
            }
            expandedPaths.add(path);
            if (!childrenCache.has(path)) {
              toggleBtn.disabled = true;
              try {
                const res = await api.browseFs(path);
                const dirs = (res.entries || []).filter((e) => e.is_dir);
                childrenCache.set(path, dirs);
              } catch (err) {
                expandedPaths.delete(path);
                toast(err.message || `Не удалось открыть ${path}`, 'danger');
              }
            }
            renderTree();
          },
        },
      },
      icon(isExpanded ? 'chevronDown' : 'chevronRight', 'cd-icon-sm'),
    );

    const cb = el('input', {
      type: 'checkbox',
      className: 'tree-check',
      checked: Boolean(existingPin),
      title: existingPin ? 'Папка закреплена (нажмите для редактирования)' : 'Закрепить папку для синхронизации',
      on: {
        change: () => {
          if (existingPin) {
            cb.checked = true;
            openPinModal(existingPin, existingPin.local_path, existingPin.drive_root || driveRoot);
          } else {
            cb.checked = false;
            openPinModal(null, path, driveRoot);
          }
        },
      },
    });

    const row = el(
      'div',
      { className: 'tree-row' },
      toggleBtn,
      cb,
      icon(isRoot ? 'hardDrive' : 'folder', 'cd-icon-sm'),
      el('span', { className: 'tree-label', text: label, title: path }),
      existingPin ? badge('Закреплена', 'ok') : null,
      meta ? el('span', { className: 'tree-meta', text: meta }) : null,
    );
    nodeWrap.appendChild(row);

    if (isExpanded) {
      const kids = childrenCache.get(path) || [];
      const kidsBox = el('div', { className: 'tree-children' });
      if (kids.length === 0) {
        kidsBox.appendChild(el('span', { className: 'form-hint', text: 'Подпапок нет' }));
      } else {
        for (const entry of kids) {
          const fullChild = entry.path && (entry.path.includes(':') || entry.path.startsWith('/'))
            ? entry.path
            : joinLocalPath(path, entry.name);
          kidsBox.appendChild(
            buildTreeNode({
              path: fullChild,
              driveRoot,
              label: entry.name || baseName(fullChild),
              meta: '',
              isRoot: false,
            }),
          );
        }
      }
      nodeWrap.appendChild(kidsBox);
    }

    return nodeWrap;
  }

  function renderPinnedList() {
    clear(pinnedCard);
    pinnedCard.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('folder', 'cd-icon-sm'), `Закреплённые папки (${pinned.length})`),
          el('p', { className: 'card-subtitle', text: 'Каждая папка синхронизируется с выбранными облаками/NAS по собственным правилам' }),
        ),
      ),
    );

    if (pinned.length === 0) {
      pinnedCard.appendChild(
        emptyState(
          'folder',
          'Пока нет закреплённых папок',
          'Отметьте нужную папку в дереве дисков слева — файлы останутся на своём месте.',
        ),
      );
      return;
    }

    const list = el('div', { className: 'stack' });
    for (const pf of pinned) {
      const watchCb = el('input', {
        type: 'checkbox',
        checked: Boolean(pf.watch_fs),
        on: {
          change: async () => {
            watchCb.disabled = true;
            try {
              const updated = { ...pf, watch_fs: watchCb.checked };
              await api.updatePinned(pf.id, updated);
              pf.watch_fs = watchCb.checked;
              toast(pf.watch_fs ? 'Режим fsnotify включён' : 'Режим fsnotify выключен', 'ok');
            } catch (err) {
              watchCb.checked = !watchCb.checked;
              toast(err.message || 'Не удалось обновить fsnotify', 'danger');
            } finally {
              watchCb.disabled = false;
            }
          },
        },
      });

      const planBtn = el(
        'button',
        {
          type: 'button',
          className: 'btn btn-sm',
          on: {
            click: async () => {
              planBtn.disabled = true;
              try {
                const planRes = await api.planPinned(pf.id);
                showSyncPlanModal({
                  title: `Предпросмотр (Dry-Run): ${pf.label || pf.local_path}`,
                  planRes,
                  executeLabel: 'Синхронизировать сейчас',
                  onExecute: async () => {
                    await triggerPinnedSync(pf);
                  },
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
        'Предпросмотр (Dry-Run)',
      );

      const syncBtn = el(
        'button',
        {
          type: 'button',
          className: 'btn btn-primary btn-sm',
          on: {
            click: async () => {
              syncBtn.disabled = true;
              try {
                await triggerPinnedSync(pf);
              } finally {
                syncBtn.disabled = false;
              }
            },
          },
        },
        icon('play', 'cd-icon-sm'),
        'Синхронизировать',
      );

      const editBtn = el(
        'button',
        {
          type: 'button',
          className: 'btn btn-sm',
          on: { click: () => openPinModal(pf, pf.local_path, pf.drive_root || '') },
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
                title: 'Убрать папку из закреплённых?',
                message: `Папка «${pf.label || pf.local_path}» перестанет синхронизироваться. Локальные файлы на диске НЕ будут удалены.`,
                confirmText: 'Удалить привязку',
                confirmTone: 'danger',
              });
              if (!ok) {
                return;
              }
              try {
                await api.deletePinned(pf.id);
                toast('Закреплённая папка удалена', 'ok');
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

      const ignoreRow = el('div', { className: 'tags-row' });
      const ignores = Array.isArray(pf.ignore_rules) ? pf.ignore_rules : [];
      if (ignores.length > 0) {
        ignoreRow.appendChild(el('span', { className: 'form-hint', text: 'Игнорировать:' }));
        for (const rule of ignores) {
          ignoreRow.appendChild(el('span', { className: 'tag-mono', text: rule }));
        }
      } else {
        ignoreRow.appendChild(el('span', { className: 'form-hint', text: 'Игнор-правила: стандартные системные' }));
      }

      const targetsBox = el('div', { className: 'target-list' });
      const targets = Array.isArray(pf.targets) ? pf.targets : [];
      if (targets.length === 0) {
        targetsBox.appendChild(
          el('div', { className: 'alert alert-warn' }, icon('alert', 'cd-icon-sm'), el('span', { text: 'Не привязано ни одного облака или NAS. Нажмите «Изменить», чтобы добавить назначение.' })),
        );
      } else {
        for (const t of targets) {
          const ep = endpoints.find((e) => e.id === t.endpoint_id);
          const epName = t.endpoint_name || (ep ? ep.name : t.endpoint_id);
          targetsBox.appendChild(
            el(
              'div',
              { className: 'target-item' },
              el(
                'div',
                { className: 'stack-sm' },
                el('div', { className: 'btn-row' }, icon('cloud', 'cd-icon-sm'), el('strong', { text: epName }), t.remote_prefix ? el('span', { className: 'tag-mono', text: t.remote_prefix }) : null),
                el(
                  'div',
                  { className: 'tags-row' },
                  badge(syncModeLabel(t.sync_mode), 'cyan'),
                  badge(conflictPolicyLabel(t.conflict_policy)),
                  t.delete_to_trash ? badge('Корзина', 'ok') : null,
                ),
              ),
              badge(t.enabled === false ? 'Выкл' : 'Активно', t.enabled === false ? '' : 'ok'),
            ),
          );
        }
      }

      list.appendChild(
        el(
          'div',
          { className: 'pinned-card' },
          el(
            'div',
            { className: 'pinned-head' },
            el(
              'div',
              { className: 'stack-sm' },
              el(
                'div',
                { className: 'btn-row' },
                el('strong', { text: pf.label || baseName(pf.local_path) }),
                badge(pf.enabled === false ? 'На паузе' : 'Активна', pf.enabled === false ? 'warn' : 'ok'),
                pf.schedule_cron ? badge(`Расписание: ${pf.schedule_cron}`, 'cyan') : null,
              ),
              el('div', { className: 'cell-path text-secondary', text: pf.local_path }),
            ),
            el('label', { className: 'checkbox-row' }, watchCb, el('span', { text: 'Авто (fsnotify)' })),
          ),
          ignoreRow,
          targetsBox,
          el('div', { className: 'btn-row' }, planBtn, syncBtn, editBtn, delBtn),
        ),
      );
    }
    pinnedCard.appendChild(list);
  }

  async function triggerPinnedSync(pf) {
    try {
      await api.syncPinned(pf.id);
      toast(`Синхронизация запущена: ${pf.label || pf.local_path}`, 'ok');
      app.refreshTasks();
    } catch (err) {
      toast(err.message || 'Не удалось запустить синхронизацию', 'danger');
    }
  }

  function openPinModal(existing, initialPath, driveRoot) {
    const isEdit = Boolean(existing);
    const labelInput = el('input', {
      className: 'input',
      type: 'text',
      value: existing ? existing.label || '' : baseName(initialPath),
      placeholder: 'Например: Рабочие проекты',
    });
    const pathInput = el('input', {
      className: 'input mono',
      type: 'text',
      value: existing ? existing.local_path || '' : initialPath || '',
      placeholder: 'C:\\Users\\Name\\Documents',
    });
    const ignoreInput = el('textarea', {
      className: 'textarea',
      placeholder: 'По одному шаблону на строку:\nnode_modules/\n*.tmp\n.git/',
      value: existing && Array.isArray(existing.ignore_rules) ? existing.ignore_rules.join('\n') : 'node_modules/\n*.tmp',
    });
    const cronInput = el('input', {
      className: 'input mono',
      type: 'text',
      value: existing ? existing.schedule_cron || '' : '',
      placeholder: 'Опционально: @every 30m или 0 */2 * * *',
    });
    const watchCb = el('input', { type: 'checkbox', checked: existing ? Boolean(existing.watch_fs) : true });
    const enabledCb = el('input', { type: 'checkbox', checked: existing ? existing.enabled !== false : true });

    const draftTargets =
      existing && Array.isArray(existing.targets) && existing.targets.length > 0
        ? existing.targets.map((t) => ({ ...t }))
        : endpoints.length > 0
          ? [
              {
                endpoint_id: endpoints[0].id,
                remote_prefix: baseName(initialPath),
                sync_mode: 'two_way',
                conflict_policy: 'keep_both',
                delete_to_trash: true,
                enabled: true,
              },
            ]
          : [];

    const targetsContainer = el('div', { className: 'stack-sm' });

    const renderDraftTargets = () => {
      clear(targetsContainer);
      if (endpoints.length === 0) {
        targetsContainer.appendChild(
          el('div', { className: 'alert alert-warn' }, icon('alert'), el('span', { text: 'Нет подключённых облаков/NAS. Вы можете сохранить папку сейчас и привязать хранилище позже.' })),
        );
        return;
      }
      if (draftTargets.length === 0) {
        targetsContainer.appendChild(el('span', { className: 'form-hint', text: 'Нажмите «Добавить облако/NAS», чтобы привязать назначение.' }));
      }
      draftTargets.forEach((t, idx) => {
        const epSel = el('select', { className: 'select' });
        for (const ep of endpoints) {
          epSel.appendChild(el('option', { value: ep.id, text: `${ep.name} (${ep.kind})` }));
        }
        epSel.value = t.endpoint_id || (endpoints[0] && endpoints[0].id) || '';
        epSel.addEventListener('change', () => {
          t.endpoint_id = epSel.value;
        });

        const prefIn = el('input', {
          className: 'input mono',
          type: 'text',
          value: t.remote_prefix || '',
          placeholder: 'Папка в облаке',
          on: { input: () => { t.remote_prefix = prefIn.value; } },
        });

        const modeSel = el('select', { className: 'select' });
        for (const m of ['two_way', 'mirror_up', 'mirror_down', 'backup_append']) {
          modeSel.appendChild(el('option', { value: m, text: syncModeLabel(m) }));
        }
        modeSel.value = t.sync_mode || 'two_way';
        modeSel.addEventListener('change', () => {
          t.sync_mode = modeSel.value;
        });

        const conflictSel = el('select', { className: 'select' });
        for (const c of ['keep_both', 'newest_wins', 'local_wins', 'remote_wins', 'manual']) {
          conflictSel.appendChild(el('option', { value: c, text: conflictPolicyLabel(c) }));
        }
        conflictSel.value = t.conflict_policy || 'keep_both';
        conflictSel.addEventListener('change', () => {
          t.conflict_policy = conflictSel.value;
        });

        const trashCb = el('input', {
          type: 'checkbox',
          checked: t.delete_to_trash !== false,
          on: { change: () => { t.delete_to_trash = trashCb.checked; } },
        });

        const removeBtn = el(
          'button',
          {
            type: 'button',
            className: 'btn btn-danger-soft btn-sm',
            on: {
              click: () => {
                draftTargets.splice(idx, 1);
                renderDraftTargets();
              },
            },
          },
          icon('trash', 'cd-icon-sm'),
          'Убрать',
        );

        targetsContainer.appendChild(
          el(
            'div',
            { className: 'card card-compact stack-sm' },
            el(
              'div',
              { className: 'form-grid' },
              el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Облако / NAS' }), epSel),
              el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Путь (префикс) в хранилище' }), prefIn),
              el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Режим синхронизации' }), modeSel),
              el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Политика конфликтов' }), conflictSel),
            ),
            el(
              'div',
              { className: 'quota-row' },
              el('label', { className: 'checkbox-row' }, trashCb, el('span', { text: 'Удалять в корзину (если поддерживается)' })),
              removeBtn,
            ),
          ),
        );
      });
    };

    renderDraftTargets();

    const addTargetBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-sm',
        disabled: endpoints.length === 0,
        on: {
          click: () => {
            draftTargets.push({
              endpoint_id: endpoints[0].id,
              remote_prefix: baseName(pathInput.value),
              sync_mode: 'two_way',
              conflict_policy: 'keep_both',
              delete_to_trash: true,
              enabled: true,
            });
            renderDraftTargets();
          },
        },
      },
      icon('plus', 'cd-icon-sm'),
      'Добавить облако / NAS',
    );

    const saveBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-primary',
        on: {
          click: async () => {
            const lp = pathInput.value.trim();
            if (!lp) {
              toast('Укажите локальный путь к папке', 'warn');
              return;
            }
            const rules = ignoreInput.value
              .split(/\r?\n/)
              .map((s) => s.trim())
              .filter(Boolean);

            const payload = {
              label: labelInput.value.trim() || baseName(lp),
              local_path: lp,
              drive_root: driveRoot || (existing && existing.drive_root) || '',
              ignore_rules: rules,
              targets: draftTargets.map((t) => ({
                id: t.id || undefined,
                endpoint_id: t.endpoint_id,
                remote_prefix: (t.remote_prefix || '').trim(),
                sync_mode: t.sync_mode || 'two_way',
                conflict_policy: t.conflict_policy || 'keep_both',
                delete_to_trash: t.delete_to_trash !== false,
                enabled: t.enabled !== false,
              })),
              watch_fs: watchCb.checked,
              schedule_cron: cronInput.value.trim(),
              enabled: enabledCb.checked,
            };

            saveBtn.disabled = true;
            try {
              if (isEdit) {
                await api.updatePinned(existing.id, payload);
                toast('Настройки закреплённой папки обновлены', 'ok');
              } else {
                await api.createPinned(payload);
                toast('Папка закреплена для синхронизации', 'ok');
              }
              closeModal();
              loadAll();
            } catch (err) {
              toast(err.message || 'Не удалось сохранить папку', 'danger');
              saveBtn.disabled = false;
            }
          },
        },
      },
      icon('check', 'cd-icon-sm'),
      isEdit ? 'Сохранить изменения' : 'Закрепить папку',
    );

    openModal({
      title: isEdit ? `Настройка папки: ${existing.label || existing.local_path}` : 'Закрепить папку ПК (SugarSync)',
      body: [
        el(
          'div',
          { className: 'form-grid' },
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Название' }), labelInput),
          el('div', { className: 'form-field' }, el('label', { className: 'form-label', text: 'Расписание (опционально)' }), cronInput),
          el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Локальный путь на ПК' }), pathInput),
          el('div', { className: 'form-field form-field-full' }, el('label', { className: 'form-label', text: 'Шаблоны исключений (ignore globs)' }), ignoreInput),
        ),
        el(
          'div',
          { className: 'btn-row' },
          el('label', { className: 'checkbox-row' }, watchCb, el('span', { text: 'Отслеживать изменения в реальном времени (fsnotify)' })),
          el('label', { className: 'checkbox-row' }, enabledCb, el('span', { text: 'Папка активна' })),
        ),
        el('div', { className: 'quota-row' }, el('strong', { text: 'Привязанные облака и NAS' }), addTargetBtn),
        targetsContainer,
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
  };
}
