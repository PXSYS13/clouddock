// CloudDock Support & Milestone Notifications — strictly local state, zero external network requests.
// Links open only when explicitly clicked by the user (target="_blank" rel="noopener noreferrer").
// Never interrupts active transfers, never asks for donations on errors.

import { actionToast, el, icon } from './ui.js';

export const SUPPORT_LINKS = Object.freeze({
  donate: 'https://dalink.to/davronsvv',
  telegram: 'https://t.me/davronsv',
  youtube: 'https://www.youtube.com/@davronsv',
  github: 'https://github.com/PXSYS13/clouddock',
  issues: 'https://github.com/PXSYS13/clouddock/issues/new/choose',
  testReport: 'https://github.com/PXSYS13/clouddock/issues/new?template=test-report.yml',
  yadisk: 'https://github.com/PXSYS13/yadisk_backup',
  icloud: 'https://github.com/PXSYS13/icloud_backup',
  vk: 'https://github.com/PXSYS13/vk_backup',
});

export const SIBLING_APPS = Object.freeze([
  {
    key: 'yadisk',
    icon: 'cloud',
    name: 'Яндекс Бэкап',
    ask: 'Нужен выгрузчик фото из Безлимита?',
    text: 'Скачивает Яндекс.Диск, Безлимит и публичные ссылки, переносит фото и раскладывает архив по людям и датам.',
  },
  {
    key: 'icloud',
    icon: 'hardDrive',
    name: 'iCloud Бэкап',
    ask: 'Фото в iCloud?',
    text: 'Скачивает всю медиатеку iCloud Фото (оригиналы, видео, Live Photos) на компьютер с докачкой и JPG-копиями.',
  },
  {
    key: 'vk',
    icon: 'archive',
    name: 'Бэкап ВКонтакте',
    ask: 'Хотите сохранить ВКонтакте?',
    text: 'Превращает официальный архив ВК в удобный офлайн-сайт: переписки с фото и голосовыми, альбомы, стена и музыка.',
  },
]);

const STORAGE_KEY = 'clouddock.support.v1';
const DAY_MS = 86400 * 1000;
const TOAST_COOLDOWN_DAYS = 14;
const TOAST_CLICKED_COOLDOWN_DAYS = 60;
const FLAG_AUTO_OPEN_VISITS = 3;
const FLAG_AGAIN_DAYS = 30;
const FLAG_CLICKED_AGAIN_DAYS = 90;

let memoryState = {};

export function getSupportState() {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw === null) {
      return { ...memoryState };
    }
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? { ...parsed } : {};
  } catch (_) {
    return { ...memoryState };
  }
}

export function saveSupportState(patch) {
  const next = { ...getSupportState(), ...patch };
  memoryState = next;
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch (_) {
    // Fallback to in-memory page state if localStorage is restricted.
  }
  return next;
}

export function isSupportNudgeHidden() {
  return Boolean(getSupportState().hidden);
}

export function setSupportNudgeHidden(hidden) {
  return saveSupportState({ hidden: Boolean(hidden) });
}

export function isSiblingOwned(key) {
  const owned = getSupportState().owned || {};
  return Boolean(owned[key]);
}

export function markSiblingOwned(key) {
  const prev = getSupportState().owned || {};
  return saveSupportState({ owned: { ...prev, [key]: true } });
}

export function externalLink(key, label, className = 'btn', iconName = '', clickHandler = null) {
  const href = SUPPORT_LINKS[key] || SUPPORT_LINKS.github;
  return el(
    'a',
    {
      href,
      className,
      target: '_blank',
      rel: 'noopener noreferrer',
      dataset: { supportLink: key },
      on: typeof clickHandler === 'function' ? { click: clickHandler } : undefined,
    },
    iconName ? icon(iconName, 'cd-icon-sm') : null,
    label,
  );
}

// Records ONLY timestamp when user clicks a support link from a notification (never which link).
export function markSupportInteracted() {
  const st = getSupportState();
  const now = Date.now();
  saveSupportState({
    clickedAt: now,
    lastToastAt: now,
    expandedRunId: null,
    dismissedRunId: st.lastRunId || st.dismissedRunId || null,
  });
}

// Non-intrusive milestone toast after a genuinely successful backup/sync/dedup operation.
export function maybeNotifySupportMilestone({ title, detail, hasError = false } = {}) {
  if (hasError) {
    return false;
  }
  const st = getSupportState();
  if (st.hidden) {
    return false;
  }
  const now = Date.now();
  const cooldownDays = st.clickedAt ? TOAST_CLICKED_COOLDOWN_DAYS : TOAST_COOLDOWN_DAYS;
  if (st.lastToastAt && now < st.lastToastAt + cooldownDays * DAY_MS) {
    return false;
  }

  saveSupportState({ lastToastAt: now });

  actionToast({
    title: title || 'Операция выполнена успешно',
    message:
      detail ||
      'CloudDock — бесплатная программа без лимитов и телеметрии, которая живёт за счёт донатов. Если она пригодилась, поддержите развитие проекта.',
    tone: 'ok',
    durationMs: 12000,
    actions: [
      {
        href: SUPPORT_LINKS.donate,
        label: 'Поддержать',
        className: 'btn btn-donate btn-sm',
        iconName: 'heart',
        handler: () => markSupportInteracted(),
      },
      {
        href: SUPPORT_LINKS.telegram,
        label: 'Канал @davronsv',
        className: 'btn btn-sm',
        iconName: 'send',
        handler: () => markSupportInteracted(),
      },
      {
        label: 'Не сейчас',
        className: 'btn btn-ghost btn-sm',
        closeOnClick: true,
        handler: () => saveSupportState({ lastToastAt: Date.now() }),
      },
    ],
  });
  return true;
}

// Returns the latest clean successful run ID if no task is running/failed, else null.
export function findCleanCompletedRun(runs, activeTasks) {
  if (Array.isArray(activeTasks) && activeTasks.length > 0) {
    return null;
  }
  if (!Array.isArray(runs) || runs.length === 0) {
    return null;
  }
  const latest = runs[0];
  if (!latest || !latest.id) {
    return null;
  }
  const st = String(latest.status || '').toLowerCase();
  if (st !== 'completed' && st !== 'ok' && st !== 'success') {
    return null;
  }
  if (Number(latest.errors_count || 0) > 0) {
    return null;
  }
  return latest;
}

export function noteCompletedRunVisit(run) {
  if (!run || !run.id) {
    return;
  }
  const st = getSupportState();
  if (st.hidden) {
    return;
  }
  const now = Date.now();
  if (st.lastRunId !== run.id) {
    const pauseDays = st.clickedAt ? FLAG_CLICKED_AGAIN_DAYS : FLAG_AGAIN_DAYS;
    if (st.lastOfferedAt && now < st.lastOfferedAt + pauseDays * DAY_MS) {
      return;
    }
    saveSupportState({
      lastOfferedAt: now,
      lastRunId: run.id,
      visits: 1,
      expandedRunId: null,
      dismissedRunId: null,
    });
    return;
  }
  if (st.dismissedRunId !== run.id) {
    saveSupportState({ visits: (st.visits || 0) + 1 });
  }
}

export function isAuthorFlagOpen(run) {
  if (!run || !run.id) {
    return false;
  }
  const st = getSupportState();
  if (st.hidden) {
    return false;
  }
  if (st.expandedRunId === run.id) {
    return true;
  }
  if (st.lastRunId !== run.id || st.dismissedRunId === run.id) {
    return false;
  }
  return (st.visits || 0) <= FLAG_AUTO_OPEN_VISITS;
}

export function renderAuthorPennant(run, onRedraw) {
  if (!run || !run.id || isSupportNudgeHidden()) {
    return null;
  }
  const open = isAuthorFlagOpen(run);
  return el(
    'button',
    {
      type: 'button',
      className: open ? 'btn btn-sm pennant-btn is-open' : 'btn btn-sm pennant-btn',
      attrs: { 'aria-expanded': open ? 'true' : 'false' },
      on: {
        click: () => {
          if (open) {
            saveSupportState({ expandedRunId: null, dismissedRunId: run.id });
          } else {
            saveSupportState({ expandedRunId: run.id });
          }
          if (typeof onRedraw === 'function') {
            onRedraw();
          }
        },
      },
    },
    icon('flag', 'cd-icon-sm'),
    'От автора',
  );
}

export function renderAuthorFlagCard(run, onRedraw) {
  if (!run || !run.id || !isAuthorFlagOpen(run)) {
    return null;
  }
  const onLinkClick = () => {
    markSupportInteracted();
    if (typeof onRedraw === 'function') {
      window.setTimeout(onRedraw, 0);
    }
  };
  return el(
    'section',
    { className: 'card flag-card', id: 'author-flag-card' },
    el(
      'div',
      { className: 'card-header' },
      el(
        'div',
        {},
        el('h2', { className: 'card-title' }, icon('heart', 'cd-icon-sm'), 'Будем на связи · Поддержать CloudDock'),
        el('p', {
          className: 'card-subtitle',
          text: 'От автора программы — показывается только после успешного бэкапа и легко сворачивается',
        }),
      ),
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn-ghost btn-sm',
          text: 'Не сейчас',
          on: {
            click: () => {
              saveSupportState({ expandedRunId: null, dismissedRunId: run.id });
              if (typeof onRedraw === 'function') {
                onRedraw();
              }
            },
          },
        },
      ),
    ),
    el('p', {
      className: 'text-secondary',
      text: 'CloudDock полностью бесплатен, с открытым кодом и нулевой телеметрией — без лимита в 100 файлов. Проект развивается за счёт добровольных донатов сообщества, а об обновлениях и сбоях облаков автор пишет в Telegram.',
    }),
    el(
      'div',
      { className: 'btn-row' },
      externalLink('donate', 'Поддержать проект', 'btn btn-donate', 'heart', onLinkClick),
      externalLink('telegram', 'Канал @davronsv', 'btn btn-cyan', 'send', onLinkClick),
      externalLink('testReport', 'Оставить отзыв тестировщика', 'btn', 'external'),
    ),
  );
}
