// View 9: Поддержать проект (#/support) — Donations, Local QR, Author's Local Supporters List, Sibling Apps, Privacy Toggle.
// Zero outbound network requests: QR (/donate-qr.png) and supporters (/supporters.json) are embedded in the binary.

import { badge, clear, el, emptyState, icon } from '../ui.js';
import {
  SIBLING_APPS,
  externalLink,
  isSiblingOwned,
  isSupportNudgeHidden,
  markSiblingOwned,
  setSupportNudgeHidden,
} from '../support_nudge.js';

const SUPPORTERS_PAGE_SIZE = 9;
const MONTHS_RU = [
  'января',
  'февраля',
  'марта',
  'апреля',
  'мая',
  'июня',
  'июля',
  'августа',
  'сентября',
  'октября',
  'ноября',
  'декабря',
];
const CURRENCY_SIGNS = { RUB: '₽', USD: '$', EUR: '€' };
const APPROX_RUB_RATE = { RUB: 1, USD: 90, EUR: 100 };

function pluralRu(n, one, few, many) {
  const abs = Math.abs(Math.trunc(Number(n) || 0));
  const mod100 = abs % 100;
  const mod10 = abs % 10;
  if (mod100 >= 11 && mod100 <= 19) {
    return `${abs} ${many}`;
  }
  if (mod10 === 1) {
    return `${abs} ${one}`;
  }
  if (mod10 >= 2 && mod10 <= 4) {
    return `${abs} ${few}`;
  }
  return `${abs} ${many}`;
}

function formatMoney(amount, currency) {
  const num = Number(amount);
  const formatted = Number.isFinite(num)
    ? num.toLocaleString('ru-RU', { maximumFractionDigits: 2 })
    : String(amount || '');
  const cur = String(currency || 'RUB').toUpperCase();
  return `${formatted} ${CURRENCY_SIGNS[cur] || cur}`;
}

function formatIsoDay(iso) {
  const parts = String(iso || '').split('-').map(Number);
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    return '';
  }
  const month = MONTHS_RU[parts[1] - 1];
  return month ? `${parts[2]} ${month} ${parts[0]}` : '';
}

function avatarLetter(name) {
  const trimmed = String(name || '').trim();
  return trimmed ? trimmed[0].toUpperCase() : '?';
}

function processSupporters(raw) {
  if (!raw || !Array.isArray(raw.supporters)) {
    return { updated: '', topMinRub: 500, people: 0, top: [], items: [] };
  }
  const hiddenSet = new Set((raw.hidden || []).map((v) => String(v)));
  const noMsgSet = new Set((raw.no_message || []).map((v) => String(v)));
  const topMinRub = Number(raw.top_min_rub) > 0 ? Number(raw.top_min_rub) : 500;

  const items = [];
  const byPerson = new Map();

  for (const s of raw.supporters) {
    if (!s || typeof s !== 'object') {
      continue;
    }
    const rawId = String(s.id || '').replace(/^da-/, '');
    if (rawId && hiddenSet.has(rawId)) {
      continue;
    }
    const name = String(s.name || 'Аноним').trim() || 'Аноним';
    const amount = Number(s.amount);
    const currency = String(s.currency || 'RUB').toUpperCase();
    const date = String(s.date || '');
    const message = rawId && noMsgSet.has(rawId) ? '' : String(s.message || '').trim();

    items.push({ name, amount: Number.isFinite(amount) ? amount : null, currency, date, message });

    if (name.toLowerCase() !== 'аноним' && Number.isFinite(amount) && amount > 0) {
      const key = name.toLowerCase();
      const entry = byPerson.get(key) || {
        name,
        donations: 0,
        since: date,
        approxRub: 0,
        sumsByCur: new Map(),
      };
      entry.donations += 1;
      if (date && (!entry.since || date < entry.since)) {
        entry.since = date;
      }
      entry.approxRub += amount * (APPROX_RUB_RATE[currency] || 1);
      entry.sumsByCur.set(currency, (entry.sumsByCur.get(currency) || 0) + amount);
      byPerson.set(key, entry);
    }
  }

  const top = Array.from(byPerson.values())
    .filter((p) => p.approxRub >= topMinRub)
    .sort((a, b) => b.approxRub - a.approxRub || a.name.localeCompare(b.name, 'ru'))
    .map((p) => ({
      name: p.name,
      donations: p.donations,
      since: p.since,
      sums: Array.from(p.sumsByCur.entries()).map(([currency, amount]) => ({ amount, currency })),
    }));

  return {
    updated: String(raw.updated || ''),
    topMinRub,
    people: items.length,
    top,
    items,
  };
}

export function renderSupport(root, app) {
  let destroyed = false;
  let supportersData = null;
  let supportersShown = SUPPORTERS_PAGE_SIZE;

  app.setTopbarActions([
    externalLink('donate', 'Поддержать проект', 'btn btn-donate', 'heart'),
    externalLink('telegram', 'Telegram @davronsv', 'btn', 'send'),
  ]);

  const introHost = el('section', { className: 'card support-hero' });
  const cardsHost = el('section', { className: 'support-grid' });
  const testersHost = el('section', { className: 'card stack' });
  const backersHost = el('section', { className: 'card stack' });
  const appsHost = el('section', { className: 'card stack' });
  const privacyHost = el('section', { className: 'card stack' });

  root.appendChild(introHost);
  root.appendChild(cardsHost);
  root.appendChild(testersHost);
  root.appendChild(backersHost);
  root.appendChild(appsHost);
  root.appendChild(privacyHost);

  renderIntro();
  renderMainCards();
  renderTestersCard();
  renderBackers();
  renderSiblingApps();
  renderPrivacyCard();
  loadLocalSupporters();

  function renderIntro() {
    clear(introHost);
    introHost.appendChild(
      el(
        'div',
        { className: 'stack-sm' },
        el(
          'div',
          { className: 'btn-row' },
          badge('Открытый код · MIT', 'ok'),
          badge('Бесплатно без лимитов', 'cyan'),
          badge('Поддерживается донатами', 'donate'),
        ),
        el('h2', { className: 'card-title' }, icon('heart', 'cd-icon-sm'), 'CloudDock развивается за счёт добровольной поддержки сообщества'),
        el('p', {
          className: 'text-secondary',
          text: 'Программа полностью бесплатна, без подписки, рекламы и ограничения в 100 файлов — и такой останется. Так же, как «Яндекс Бэкап», «iCloud Бэкап» и «Бэкап ВКонтакте», проект живёт благодаря добровольным донатам пользователей, которым он помог сохранить важные данные.',
        }),
      ),
    );
  }

  function renderMainCards() {
    clear(cardsHost);

    const donateCard = el(
      'div',
      { className: 'card support-card stack' },
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('heart', 'cd-icon-sm'), 'Поддержать автора (DonationAlerts)'),
          el('p', { className: 'card-subtitle', text: 'Любая сумма — на развитие CloudDock и соседних бесплатных утилит' }),
        ),
      ),
      el(
        'div',
        { className: 'donate-row' },
        el(
          'div',
          { className: 'stack-sm donate-copy' },
          el('p', {
            className: 'text-secondary',
            text: 'В сообщении к донату можно указать название программы (например, «CloudDock») или какое облако/функцию вы ждёте следующей. Имя и текст видны в списке поддержавших; если не хотите — подпишитесь «Аноним».',
          }),
          el(
            'div',
            { className: 'btn-row' },
            externalLink('donate', 'Поддержать любой суммой', 'btn btn-donate', 'heart'),
          ),
          el('span', {
            className: 'form-hint',
            text: 'Или наведите камеру телефона на QR-код рядом — откроется страница DonationAlerts (dalink.to/davronsvv).',
          }),
        ),
        el(
          'div',
          { className: 'donate-qr-frame' },
          el('img', {
            src: '/donate-qr.png',
            className: 'donate-qr',
            width: '136',
            height: '136',
            alt: 'QR-код: поддержать проект через DonationAlerts (dalink.to/davronsvv)',
          }),
        ),
      ),
    );

    const communityCard = el(
      'div',
      { className: 'card support-card stack' },
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('send', 'cd-icon-sm'), 'Telegram-канал и новости'),
          el('p', { className: 'card-subtitle', text: 'Релизы, обходы сбоев облаков, разбор проблем и обратная связь' }),
        ),
      ),
      el('p', {
        className: 'text-secondary',
        text: 'В канале @davronsv выходят новости о новых версиях, инструкции по подключению облаков и домашнего NAS, а также срочные уведомления, когда Яндекс, iCloud или другие сервисы сбоят.',
      }),
      el(
        'div',
        { className: 'btn-row' },
        externalLink('telegram', 'Подписаться на @davronsv', 'btn btn-cyan', 'send'),
        externalLink('youtube', 'YouTube-канал', 'btn', 'play'),
        externalLink('github', 'Код на GitHub', 'btn', 'external'),
      ),
    );

    cardsHost.appendChild(donateCard);
    cardsHost.appendChild(communityCard);
  }

  function renderTestersCard() {
    clear(testersHost);
    testersHost.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('check', 'cd-icon-sm'), 'Для тестировщиков CloudDock'),
          el('p', { className: 'card-subtitle', text: 'Нашли баг, неудобный экран или хотите проверить своё облако / NAS?' }),
        ),
      ),
    );
    testersHost.appendChild(
      el('p', {
        className: 'text-secondary',
        text: 'В открытом репозитории на GitHub доступны пошаговая инструкция (INSTRUCTION.md), чек-лист ручного тестирования (docs/MANUAL_TEST.md), модель угроз и форма отчёта тестировщика. Не прикладывайте пароли, токены и файл vault.key в публичные отчёты.',
      }),
    );
    testersHost.appendChild(
      el(
        'div',
        { className: 'btn-row' },
        externalLink('testReport', 'Отправить отчёт тестировщика', 'btn btn-primary', 'external'),
        externalLink('issues', 'Сообщить об ошибке / предложить идею', 'btn', 'external'),
        externalLink('telegram', 'Написать в Telegram @davronsv', 'btn btn-ghost', 'send'),
      ),
    );
  }

  async function loadLocalSupporters() {
    try {
      const resp = await fetch('/supporters.json', { credentials: 'same-origin' });
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      }
      const raw = await resp.json();
      if (destroyed) {
        return;
      }
      supportersData = processSupporters(raw);
      renderBackers();
    } catch (_) {
      if (destroyed) {
        return;
      }
      supportersData = { updated: '', topMinRub: 500, people: 0, top: [], items: [] };
      renderBackers();
    }
  }

  function renderBackers() {
    clear(backersHost);
    backersHost.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('heart', 'cd-icon-sm'), 'Нас поддерживают'),
          el('p', {
            className: 'card-subtitle',
            text:
              supportersData && supportersData.people > 0
                ? `Спасибо ${pluralRu(supportersData.people, 'человеку', 'людям', 'людям')}, которые поддержали бесплатные программы автора`
                : 'Общий список поддержавших всех бесплатных программ автора',
          }),
        ),
        supportersData && supportersData.updated
          ? badge(`Обновлён ${formatIsoDay(supportersData.updated)}`)
          : null,
      ),
    );

    if (!supportersData) {
      backersHost.appendChild(el('p', { className: 'text-secondary', text: 'Загрузка локального списка…' }));
      return;
    }

    if (supportersData.items.length === 0) {
      backersHost.appendChild(
        emptyState('heart', 'Здесь появятся имена тех, кто поддержал проект', 'Список обновляется с новыми релизами — сама программа в интернет за ним не ходит.'),
      );
      return;
    }

    if (supportersData.top.length > 0) {
      backersHost.appendChild(
        el(
          'div',
          { className: 'stack-sm' },
          el('strong', { text: 'Больше всех помогли' }),
          el('span', {
            className: 'form-hint',
            text: `Все донаты одного человека суммируются (от ${formatMoney(supportersData.topMinRub, 'RUB')}, без анонимных).`,
          }),
        ),
      );
      const topList = el('ol', { className: 'top-supporters' });
      supportersData.top.forEach((p, idx) => {
        const sinceText =
          p.donations > 1
            ? `${pluralRu(p.donations, 'донат', 'доната', 'донатов')}, первый — ${formatIsoDay(p.since)}`
            : formatIsoDay(p.since);
        const sumsText = p.sums.map((s) => formatMoney(s.amount, s.currency)).join(' + ');
        topList.appendChild(
          el(
            'li',
            { className: 'top-supporter-row' },
            el('span', { className: 'top-rank', text: String(idx + 1) }),
            el('span', { className: 'supporter-avatar', text: avatarLetter(p.name) }),
            el(
              'div',
              { className: 'supporter-meta' },
              el('div', { className: 'supporter-name', text: p.name }),
              sinceText ? el('div', { className: 'form-hint', text: sinceText }) : null,
            ),
            el('span', { className: 'supporter-sum tabular', text: sumsText }),
          ),
        );
      });
      backersHost.appendChild(topList);
    }

    const visible = supportersData.items.slice(0, supportersShown);
    const grid = el('ul', { className: 'supporters-grid' });
    for (const s of visible) {
      grid.appendChild(
        el(
          'li',
          { className: 'supporter-card' },
          el(
            'div',
            { className: 'supporter-head' },
            el('span', { className: 'supporter-avatar', text: avatarLetter(s.name) }),
            el(
              'div',
              { className: 'supporter-meta' },
              el('div', { className: 'supporter-name', text: s.name }),
              s.date ? el('div', { className: 'form-hint', text: formatIsoDay(s.date) }) : null,
            ),
            s.amount !== null ? el('span', { className: 'supporter-sum tabular', text: formatMoney(s.amount, s.currency) }) : null,
          ),
          s.message ? el('blockquote', { className: 'supporter-quote', text: `«${s.message}»` }) : null,
        ),
      );
    }
    backersHost.appendChild(grid);

    if (supportersShown < supportersData.items.length) {
      backersHost.appendChild(
        el(
          'div',
          { className: 'btn-row' },
          el('button', {
            type: 'button',
            className: 'btn',
            text: `Показать ещё (${supportersData.items.length - supportersShown})`,
            on: {
              click: () => {
                supportersShown += SUPPORTERS_PAGE_SIZE;
                renderBackers();
              },
            },
          }),
        ),
      );
    }

    backersHost.appendChild(
      el('span', {
        className: 'form-hint',
        text: 'Список встроен прямо в бинарник CloudDock и обновляется с новыми версиями — программа сама в интернет за ним не обращается.',
      }),
    );
  }

  function renderSiblingApps() {
    clear(appsHost);
    const visibleApps = SIBLING_APPS.filter((a) => !isSiblingOwned(a.key));
    if (visibleApps.length === 0) {
      appsHost.classList.add('is-hidden');
      return;
    }
    appsHost.classList.remove('is-hidden');
    appsHost.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('layers', 'cd-icon-sm'), 'Другие бесплатные программы автора'),
          el('p', { className: 'card-subtitle', text: 'Все с открытым кодом, нулевой телеметрией и локальной работой' }),
        ),
      ),
    );
    const grid = el('div', { className: 'promo-grid' });
    for (const item of visibleApps) {
      grid.appendChild(
        el(
          'div',
          { className: 'promo-card' },
          el(
            'div',
            { className: 'promo-head' },
            icon(item.icon, 'cd-icon-sm'),
            el('strong', { text: item.name }),
          ),
          el('p', { className: 'text-secondary', text: item.text }),
          el(
            'div',
            { className: 'btn-row' },
            externalLink(item.key, 'Открыть на GitHub', 'btn btn-sm', 'external'),
            el('button', {
              type: 'button',
              className: 'btn btn-ghost btn-sm',
              text: 'Уже есть',
              on: {
                click: () => {
                  markSiblingOwned(item.key);
                  renderSiblingApps();
                },
              },
            }),
          ),
        ),
      );
    }
    appsHost.appendChild(grid);
  }

  function renderPrivacyCard() {
    clear(privacyHost);
    const hidden = isSupportNudgeHidden();
    privacyHost.appendChild(
      el(
        'div',
        { className: 'card-header' },
        el(
          'div',
          {},
          el('h2', { className: 'card-title' }, icon('shield', 'cd-icon-sm'), 'Без слежки и навязчивых окон'),
          el('p', { className: 'card-subtitle', text: 'Никаких всплывающих баннеров при запуске и ноль телеметрии' }),
        ),
      ),
    );
    privacyHost.appendChild(
      el('p', {
        className: 'text-secondary',
        text: 'CloudDock никогда не отправляет статистику и не знает, нажимали ли вы на ссылки — они открываются напрямую в вашем браузере. Мягкие уведомления о поддержке появляются только после успешно завершённых бэкапов или очистки дубликатов (с длительной паузой) и никогда не мешают работе при ошибках.',
      }),
    );
    privacyHost.appendChild(
      el(
        'div',
        { className: 'btn-row' },
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-sm',
            attrs: { 'aria-pressed': hidden ? 'true' : 'false' },
            on: {
              click: () => {
                setSupportNudgeHidden(!hidden);
                renderPrivacyCard();
              },
            },
          },
          icon('flag', 'cd-icon-sm'),
          hidden ? 'Показывать уведомления о поддержке' : 'Скрыть уведомления о поддержке',
        ),
      ),
    );
  }

  return () => {
    destroyed = true;
  };
}
