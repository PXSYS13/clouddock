// CloudDock SPA Shell — Hash Router, Theme Toggle, Live SSE Progress Banner, Global State.

import { api, EventStreamClient } from './api.js';
import {
  badge,
  clear,
  closeModal,
  el,
  formatBytes,
  formatDuration,
  formatSpeed,
  icon,
  isTaskActive,
  jobTypeLabel,
  progressBar,
  taskStateInfo,
  toast,
} from './ui.js';
import { renderDashboard } from './views/dashboard.js';
import { renderPinned } from './views/pinned.js';
import { renderStorages } from './views/storages.js';
import { renderSearch } from './views/search.js';
import { renderJobs } from './views/jobs.js';
import { renderDiff } from './views/diff.js';
import { renderDedup } from './views/dedup.js';
import { renderSecurity } from './views/security.js';
import { renderSupport } from './views/support.js';
import { maybeNotifySupportMilestone } from './support_nudge.js';

const ROUTES = [
  {
    path: '/',
    navLabel: 'Центр Бэкапов',
    title: 'Центр Бэкапов',
    subtitle: 'Обзор хранилищ, активных бэкапов 3-2-1 и быстрых операций',
    icon: 'dashboard',
    render: renderDashboard,
  },
  {
    path: '/pinned',
    navLabel: 'Папки с ПК',
    title: 'Папки с ПК (SugarSync)',
    subtitle: 'Выборочная синхронизация любых папок с дисков ПК без переноса в одну папку',
    icon: 'folder',
    render: renderPinned,
  },
  {
    path: '/storages',
    navLabel: 'Облака и NAS',
    title: 'Облака и NAS',
    subtitle: 'Подключение 26 провайдеров и 44 пресетов: облака, S3, OpenStack Swift, NAS, HTTP-зеркала, Union Pool, Zstd Compress и E2EE Crypt',
    icon: 'cloud',
    render: renderStorages,
  },
  {
    path: '/search',
    navLabel: 'Поиск по облакам',
    title: 'Поиск по облакам',
    subtitle: 'Мгновенный поиск файлов по всем проиндексированным облакам и NAS с фильтрами и поддержкой кириллицы',
    icon: 'search',
    render: renderSearch,
  },
  {
    path: '/jobs',
    navLabel: 'Задания и история',
    title: 'Задания и история',
    subtitle: 'Расписания синхронизации, репликации 3-2-1, архивации и детальные отчёты запусков',
    icon: 'jobs',
    render: renderJobs,
  },
  {
    path: '/diff',
    navLabel: 'Сравнение',
    title: 'Сравнение хранилищ',
    subtitle: 'Построчное сравнение файлов между 2..N облаками и NAS с выборочным копированием и удалением',
    icon: 'diff',
    render: renderDiff,
  },
  {
    path: '/dedup',
    navLabel: 'Дубликаты',
    title: 'Поиск и очистка дубликатов',
    subtitle: 'Кросс-облачный поиск копий с обязательной защитой последней копии и двухшаговым удалением',
    icon: 'dedup',
    render: renderDedup,
  },
  {
    path: '/security',
    navLabel: 'Безопасность и сеть',
    title: 'Безопасность и NetGuard',
    subtitle: 'Шифрование Vault (AES-256-GCM), правила исходящего файрвола Default-Deny и журнал сети',
    icon: 'shield',
    render: renderSecurity,
  },
  {
    path: '/support',
    navLabel: 'Поддержать',
    title: 'Поддержать проект',
    subtitle: 'Бесплатный открытый проект, который развивается за счёт добровольных донатов сообщества',
    icon: 'heart',
    render: renderSupport,
  },
];

const THEME_KEY = 'clouddock-theme';

class AppController {
  constructor() {
    this.activeTasks = new Map();
    this.netBlockedCount = 0;
    this.listeners = new Set();
    this.currentCleanup = null;
    this.currentRoute = null;
    this.pendingModalHint = null;
    this.navBadges = new Map();
    this.sseClient = null;
  }

  init() {
    this._initTheme();
    this._initChromeButtons();
    this._buildSidebarNav();
    this._bindModalEvents();
    this._startSSE();
    this._refreshTasksInitial();

    window.addEventListener('hashchange', () => this._handleRoute());
    this._handleRoute();
  }

  subscribe(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  emit(eventType, payload) {
    for (const fn of this.listeners) {
      try {
        fn(eventType, payload);
      } catch (err) {
        console.error('[CloudDock] Event listener error:', err);
      }
    }
  }

  navigate(hashPath, hint = null) {
    this.pendingModalHint = hint;
    const normalized = hashPath.startsWith('#') ? hashPath : `#${hashPath}`;
    if (window.location.hash === normalized) {
      this._handleRoute();
    } else {
      window.location.hash = normalized;
    }
  }

  consumeHint() {
    const h = this.pendingModalHint;
    this.pendingModalHint = null;
    return h;
  }

  setTopbarActions(nodes) {
    const box = document.getElementById('topbar-actions');
    if (!box) {
      return;
    }
    clear(box);
    for (const n of nodes || []) {
      if (n) {
        box.appendChild(n);
      }
    }
  }

  getActiveTasks() {
    return Array.from(this.activeTasks.values()).filter((t) => isTaskActive(t.state));
  }

  async refreshTasks() {
    try {
      const list = await api.listTasks();
      this.activeTasks.clear();
      for (const task of list) {
        if (task && task.task_id) {
          this.activeTasks.set(task.task_id, task);
        }
      }
      this._renderLiveBanner();
      this._updateNavBadges();
      this.emit('tasks.updated', Array.from(this.activeTasks.values()));
    } catch (err) {
      console.error('[CloudDock] Failed to refresh tasks:', err);
    }
  }

  _refreshTasksInitial() {
    this.refreshTasks();
  }

  _initTheme() {
    let saved = '';
    try {
      saved = window.localStorage.getItem(THEME_KEY) || '';
    } catch (err) {
      console.error('[CloudDock] Failed to read theme from localStorage:', err);
      saved = '';
    }
    const theme = saved === 'light' || saved === 'dark' ? saved : 'dark';
    this._applyTheme(theme);
  }

  _applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    try {
      window.localStorage.setItem(THEME_KEY, theme);
    } catch (err) {
      console.error('[CloudDock] Failed to save theme to localStorage:', err);
    }
    const btn = document.getElementById('theme-toggle-btn');
    if (btn) {
      clear(btn);
      if (theme === 'dark') {
        btn.appendChild(icon('sun', 'cd-icon-sm'));
        btn.appendChild(document.createTextNode('Светлая тема'));
      } else {
        btn.appendChild(icon('moon', 'cd-icon-sm'));
        btn.appendChild(document.createTextNode('Тёмная тема'));
      }
    }
  }

  _initChromeButtons() {
    const themeBtn = document.getElementById('theme-toggle-btn');
    if (themeBtn) {
      themeBtn.addEventListener('click', () => {
        const current = document.documentElement.getAttribute('data-theme') || 'dark';
        this._applyTheme(current === 'dark' ? 'light' : 'dark');
      });
    }

    const sidebar = document.getElementById('sidebar');
    const backdrop = document.getElementById('sidebar-backdrop');
    const openBtn = document.getElementById('sidebar-open-btn');
    const closeBtn = document.getElementById('sidebar-close-btn');
    const modalClose = document.getElementById('modal-close-btn');

    if (openBtn) {
      openBtn.appendChild(icon('menu'));
      openBtn.addEventListener('click', () => {
        sidebar.classList.add('is-open');
        backdrop.classList.remove('is-hidden');
      });
    }

    const closeSidebar = () => {
      sidebar.classList.remove('is-open');
      backdrop.classList.add('is-hidden');
    };

    if (closeBtn) {
      closeBtn.appendChild(icon('x'));
      closeBtn.addEventListener('click', closeSidebar);
    }
    if (backdrop) {
      backdrop.addEventListener('click', closeSidebar);
    }
    if (modalClose) {
      modalClose.appendChild(icon('x'));
      modalClose.addEventListener('click', closeModal);
    }
    this._closeSidebar = closeSidebar;
  }

  _bindModalEvents() {
    const backdrop = document.getElementById('modal-backdrop');
    if (backdrop) {
      backdrop.addEventListener('click', (ev) => {
        if (ev.target === backdrop) {
          closeModal();
        }
      });
    }
    document.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape') {
        const mb = document.getElementById('modal-backdrop');
        if (mb && !mb.classList.contains('is-hidden')) {
          closeModal();
        }
      }
    });
  }

  _buildSidebarNav() {
    const nav = document.getElementById('sidebar-nav');
    if (!nav) {
      return;
    }
    clear(nav);
    this.navBadges.clear();

    for (const r of ROUTES) {
      const badgeEl = el('span', { className: 'nav-badge is-hidden' });
      if (r.path === '/security') {
        badgeEl.classList.add('nav-badge-danger');
      }
      this.navBadges.set(r.path, badgeEl);

      const link = el(
        'a',
        {
          href: `#${r.path}`,
          className: 'nav-item',
          dataset: { route: r.path },
          on: {
            click: () => {
              if (this._closeSidebar) {
                this._closeSidebar();
              }
            },
          },
        },
        icon(r.icon),
        el('span', { className: 'nav-item-label', text: r.navLabel }),
        badgeEl,
      );
      nav.appendChild(link);
    }
  }

  _updateNavBadges() {
    const activeCount = this.getActiveTasks().length;
    const jobsBadge = this.navBadges.get('/jobs');
    if (jobsBadge) {
      if (activeCount > 0) {
        jobsBadge.textContent = String(activeCount);
        jobsBadge.classList.remove('is-hidden');
      } else {
        jobsBadge.classList.add('is-hidden');
      }
    }

    const secBadge = this.navBadges.get('/security');
    if (secBadge) {
      if (this.netBlockedCount > 0) {
        secBadge.textContent = String(this.netBlockedCount);
        secBadge.classList.remove('is-hidden');
      } else {
        secBadge.classList.add('is-hidden');
      }
    }
  }

  _startSSE() {
    const dot = document.getElementById('sse-dot');
    const label = document.getElementById('sse-label');

    this.sseClient = new EventStreamClient('/api/v1/events', {
      onStatus: (state) => {
        if (!dot || !label) {
          return;
        }
        dot.className = 'dot';
        if (state === 'connected') {
          dot.classList.add('dot-emerald');
          label.textContent = 'События SSE активны';
        } else if (state === 'auth_error') {
          dot.classList.add('dot-danger');
          label.textContent = 'Ошибка авторизации SSE';
          toast('Поток событий SSE отклонён (401/403). Обновите страницу.', 'danger', 8000);
        } else {
          dot.classList.add('dot-amber');
          label.textContent = 'Переподключение SSE…';
        }
      },
      onEvent: (ev) => {
        this._handleSSEEvent(ev);
      },
    });
    this.sseClient.start();
  }

  _handleSSEEvent(ev) {
    const { type, payload } = ev;
    if (type && type.startsWith('task.') && payload && typeof payload === 'object') {
      const taskId = payload.task_id || payload.id;
      const isTerminalEvent =
        type === 'task.done' ||
        type === 'task.completed' ||
        type === 'task.failed' ||
        type === 'task.canceled';

      if (taskId) {
        const merged = { ...(this.activeTasks.get(taskId) || {}), ...payload, task_id: taskId };

        if (isTerminalEvent) {
          let terminalState = '';
          if (type === 'task.done') {
            terminalState = String(merged.state || 'completed').toLowerCase();
          } else if (type === 'task.completed') {
            terminalState = 'completed';
          } else if (type === 'task.failed') {
            terminalState = 'failed';
          } else if (type === 'task.canceled') {
            terminalState = 'canceled';
          }

          this.activeTasks.delete(taskId);
          this._renderLiveBanner();
          this._updateNavBadges();

          if (terminalState === 'failed' || terminalState === 'error') {
            toast(`Ошибка задачи: ${merged.last_error || jobTypeLabel(merged.kind) || taskId}`, 'danger', 6500);
          } else if (terminalState === 'canceled' || terminalState === 'cancelled') {
            toast(`Задача отменена: ${jobTypeLabel(merged.kind) || taskId}`, 'warn');
          } else {
            const kind = String(merged.kind || '').toLowerCase();
            toast(`Задача завершена: ${jobTypeLabel(kind) || taskId}`, 'ok');
            const isBackupMilestone =
              kind === 'sync' ||
              kind === 'pinned_sync' ||
              kind === 'cloud_sync' ||
              kind === 'archive_pull' ||
              kind === 'fanout_replicate' ||
              kind === 'replicate';
            if (isBackupMilestone && Number(merged.errors_count || 0) === 0) {
              maybeNotifySupportMilestone({
                title: 'Бэкап выполнен успешно',
                detail:
                  'Файлы защищены и проверены. CloudDock бесплатен и поддерживается добровольными донатами — можно поддержать развитие проекта.',
                hasError: false,
              });
            }
          }
          this.refreshTasks();
        } else {
          this.activeTasks.set(taskId, merged);
          this._renderLiveBanner();
          this._updateNavBadges();
        }
      } else if (isTerminalEvent) {
        this.refreshTasks();
      }
    } else if (type === 'netguard.entry' && payload && typeof payload === 'object') {
      if (String(payload.decision || '').toUpperCase() === 'BLOCK') {
        this.netBlockedCount += 1;
        this._updateNavBadges();
      }
    }
    this.emit(type, payload);
  }

  _renderLiveBanner() {
    const banner = document.getElementById('live-banner');
    if (!banner) {
      return;
    }
    const active = this.getActiveTasks();
    if (active.length === 0) {
      banner.classList.add('is-hidden');
      clear(banner);
      return;
    }

    banner.classList.remove('is-hidden');
    clear(banner);

    for (const task of active.slice(0, 3)) {
      const st = taskStateInfo(task.state);
      const pct =
        task.bytes_total > 0
          ? Math.round((task.bytes_done / task.bytes_total) * 100)
          : task.files_total > 0
            ? Math.round((task.files_done / task.files_total) * 100)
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
                await api.cancelTask(task.task_id);
                toast('Запрос отмены отправлен', 'warn');
              } catch (err) {
                toast(err.message || 'Не удалось отменить задачу', 'danger');
                cancelBtn.disabled = false;
              }
            },
          },
        },
        icon('x', 'cd-icon-sm'),
        'Отменить',
      );

      const meta = el(
        'div',
        { className: 'live-banner-meta' },
        el(
          'div',
          { className: 'live-banner-title' },
          badge(st.label, st.tone),
          el('span', { text: task.phase || task.kind || 'Выполнение операции' }),
          el('span', { className: 'muted tabular', text: `${pct}%` }),
        ),
        task.current_item ? el('div', { className: 'live-banner-item mono', text: task.current_item }) : null,
        progressBar(pct, 100, 'cyan'),
      );

      const stats = el(
        'div',
        { className: 'live-banner-stats' },
        el('span', { text: `Файлы: ${task.files_done || 0} / ${task.files_total || 0}` }),
        el('span', { text: `${formatBytes(task.bytes_done || 0)} / ${formatBytes(task.bytes_total || 0)}` }),
        task.speed_bps > 0 ? el('span', { text: formatSpeed(task.speed_bps) }) : null,
        task.eta_seconds > 0 ? el('span', { text: `ETA: ${formatDuration(task.eta_seconds)}` }) : null,
      );

      banner.appendChild(el('div', { className: 'live-banner-row' }, meta, stats, cancelBtn));

      if (task.target_states && typeof task.target_states === 'object') {
        const targets = Object.values(task.target_states);
        if (targets.length > 0) {
          const row = el('div', { className: 'live-banner-targets' });
          for (const ts of targets) {
            const tInfo = taskStateInfo(ts.state);
            const label = `${ts.endpoint_name || ts.endpoint_id}: ${ts.files_done || 0}/${ts.files_total || 0}${ts.verified ? ' · SHA-256' : ''}`;
            row.appendChild(badge(label, ts.error ? 'danger' : tInfo.tone));
          }
          banner.appendChild(row);
        }
      }
    }

    if (active.length > 3) {
      banner.appendChild(el('span', { className: 'form-hint', text: `И ещё активных задач: ${active.length - 3}` }));
    }
  }

  _handleRoute() {
    let raw = (window.location.hash || '#/').slice(1);
    const qIdx = raw.indexOf('?');
    if (qIdx >= 0) {
      raw = raw.slice(0, qIdx);
    }
    if (!raw || raw === '') {
      raw = '/';
    }

    const route = ROUTES.find((r) => r.path === raw) || ROUTES[0];

    if (typeof this.currentCleanup === 'function') {
      try {
        this.currentCleanup();
      } catch (err) {
        console.error('[CloudDock] View cleanup error:', err);
      }
      this.currentCleanup = null;
    }

    this.currentRoute = route;

    const titleEl = document.getElementById('page-title');
    const subtitleEl = document.getElementById('page-subtitle');
    if (titleEl) {
      titleEl.textContent = route.title;
    }
    if (subtitleEl) {
      subtitleEl.textContent = route.subtitle;
    }
    this.setTopbarActions([]);

    const navLinks = document.querySelectorAll('#sidebar-nav .nav-item');
    for (const link of navLinks) {
      link.classList.toggle('is-active', link.dataset.route === route.path);
    }

    const root = document.getElementById('view-root');
    if (!root) {
      return;
    }
    clear(root);

    const cleanup = route.render(root, this);
    if (typeof cleanup === 'function') {
      this.currentCleanup = cleanup;
    }
  }
}

const app = new AppController();
document.addEventListener('DOMContentLoaded', () => app.init());
