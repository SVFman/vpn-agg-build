#!/usr/bin/env python3
"""Агрегатор VPN-подписок: сбор, фильтрация и дедупликация конфигов из источников.

Изменения по итогам ревизии:
- ключ дедупликации учитывает транспорт (net/type) и параметры REALITY (pbk/sid/flow),
  регистр UUID нормализован — разные узлы больше не схлопываются;
- пустой результат не затирает рабочую подписку (save_subscription прерывает сборку);
- честные коды выхода: файл источников не найден или все источники недоступны — job краснеет;
- режимы независимы: авария одного не блокирует сборку остальных, итоговый код — 1, если упал хотя бы один;
- режим без заданных источников пропускается, а не затирает файлы пустой подпиской;
- замок домена удерживается только на троттлинг, а не на весь цикл ретраев;
- реестр замков потокобезопасен (устранена гонка defaultdict);
- ретраи включают код 500; поддержан urlsafe-base64 (vmess); усечения MAX_SOURCE_BYTES
  и MAX_LINES логируются;
- удалён мёртвый код и лишние параметры (last_error, parsed, schemes);
- run_dedup_group/run_checked объединены в run_group(..., dedup=...);
- plain-файл завершается переводом строки;
- поддержка локальных зеркал: строка `file:путь/от/корня` в subscription-sources.txt
  читается с диска без ретраев и троттлинга.

Изменения по второй ревизии (независимый эксперт, ноябрь 2026):
- №1 потолок Retry-After (RETRY_AFTER_CAP=60 с) + ОБЩИЙ дедлайн сбора 180 с от
  старта процесса (env FETCH_DEADLINE_SECS), один на все источники всех режимов;
  per-source потолок — второй ограничитель; попытка не начинается без запаса на
  таймаут;
- №3 режим checked собирается с дедупликацией;
- №4 единая проверка адреса для всех протоколов (trojan/ss/hysteria2/hy2/tuic/wireguard;
  для ss — SIP002 и legacy-base64), отсечение localhost/*.local/*.localhost;
- №5 битые vless отбрасываются по сырым query-параметрам (vless_defect): невалидный
  UUID, reality без pbk/sni, tls без sni/peer/host; счётчики по категориям;
- №6 подписки <prefix>_xhttp(+_base64): только xhttp/grpc (splithttp = синоним);
  пустой результат файл не трогает;
- №7 защита от деградации (порог от прежнего файла от 20 строк: 50% для стабильных
  групп, 15% для igareck — его список «дышит» между циклами генератора автора;
  запись отменена, job краснеет), ручной обход --allow-shrink;
- №8 атомарная запись всех пар (оба .tmp, затем два os.replace);
- №9 разбор строк на стадии загрузки (атрибуция отбросов источнику), сводка по
  источникам в $GITHUB_STEP_SUMMARY (format_summary/write_summary), счётчик tcp/raw
  (reality отдельно — ТСПУ класс), детерминированный порядок источников;
- №10-№11 — в workflow (mode через env) и README.

Третья ревизия (ноябрь 2026, по логам прод-запусков):
- при 0 распознанных конфигах в лог печатается DIAG: HTTP-статус, Content-Type,
  длина и начало ответа; DOMAIN_USER_AGENTS — задел под User-Agent по домену;
- отсутствующее локальное зеркало даёт понятную ошибку с инструкцией;
- в сводку добавлен раздел «Кеш источников и локальные зеркала»: возраст по
  mirrors/status.json (не по mtime — после checkout он бесполезен), WARN старше
  MIRROR_STALE_DAYS (7).

Четвёртая ревизия: самонаполняемый кеш источников (токен `cache=путь` в
subscription-sources.txt). Удачный ответ сохраняется, при 429/таймауте/0 конфигов
берётся последняя копия. Отдельный workflow зеркалирования и ручные запуски не нужны.

Пятая ревизия (25.11.2026, по критерию «источник живёт, только если его список
серверов обновляется хотя бы раз в сутки»):
- из подписки удалены 6 замороженных источников: четыре gitverse (KvRuVPN,
  Zieng2_NowMeow, RosTun — последнее изменение 19.06.2026; TG-@WLTGFF — 18.05.2026;
  до этого боты коммитили ежечасно), tankist939-afk/Obhod-WL (12.05.2026) и
  ShadowException/VPN (02.10.2026); факты — в README и архивной секции
  subscription-sources.txt;
- самонаполняемый кеш (cache=) и file:-зеркала остаются поддерживаться: с пустым
  списком cache=-источников механизм бездействует (не создаёт файлы и раздел сводки);
- режим checked без источников пропускается чисто, как и раньше;
- сообщение об отсутствующем file:-зеркале больше не ссылается на удалённый
  scripts/mirror_sources.py.

Шестая ревизия (25.11.2026, по красному прод-запуску №15: igareck 1067 -> 495):
- защита от деградации стала поканальной. Генератор автора выдает разное
  количество живых конфигов от цикла к циклу — по коммитам BLACK_VLESS_RUS за
  23–25.11.2026 счётчик гулял от 176 до 1369 строк, поэтому штатные просадки
  вдвое-втрое (прогон №15: 495 из 1067, 46%) ловились порогом 50% как авария:
  запись зря блокировалась, job краснел, раннер простаивал до ручного
  --allow-shrink. Порог igareck-группы понижен до 15% (SHRINK_RATIO_IGARECK):
  коллапс источника (файл перемещён/заменён, капча, обрезка) по-прежнему
  краснит job, а полная пустота отсекается MIN_SUBSCRIPTION_LINES. Для стабильных
  групп (cepreu54, checked) порог прежний — 50% (SHRINK_RATIO_DEFAULT).
  Механика записи, атрибуты --allow-shrink и сводка не менялись.

Седьмая ревизия (25.11.2026, по предложению владельца: «жизнь» источников и КПД):
- хеш набора серверов каждого источника: sha256, 8 символов, по отсортированным
  строкам без названий (всё после '#' срезается) — даты в шапках хеш не меняют,
  порядок и повторы серверов безразличны;
- журнал stats/sources_log.csv (дописывание): время UTC, группа, источник, строк,
  хеш, вклад в файл, статус (ok/ERR/0). Строка появляется при смене хеша или
  статуса либо раз в сутки (контрольная точка) — иначе при запусках каждые 3 часа
  журнал рос бы в восемь раз быстрее пользы. Путь — переменная STATS_LOG, пустое
  значение выключает журнал; любые ошибки журнала — только WARN, сборка не падает;
- раздел сводки «Источники без изменений ≥ N суток» — по журналу, порог
  STATS_STALE_DAYS (7), информационный: job от него не краснеет;
- workflow создаёт stats/sources_log.csv с заголовком, если файла нет, и
  коммитит журнал тем же шагом, что и подписки (file_pattern: subscription/*.txt
  mirrors stats). Формат подписок, парсеры и пороги деградации не затронуты.

Восьмая ревизия (26.11.2026, пакет пассивного наблюдения №1 — по данным
первых прогонов журнала и обзору возможностей):
- телеметрия загрузки в журнале: колонки http (код ответа либо cache/file),
  ms (длительность загрузки URL) и bytes (размер ответа). Затухающий размер
  и растущая задержка видны раньше, чем источник умрёт окончательно;
- уникальный вклад: колонка uniq — сколько серверов источника не встречается
  ни в одном другом источнике того же режима; у пары источников с одинаковым
  набором uniq = 0 у обоих («двойники» видны числом, а не только хешем);
- суточная контрольная точка стала полной: раз в 24 часа строку получает
  ВЕСЬ режим, а не только «засидевшийся» источник — иначе in_file у
  стабильных источников устаревал из-за меняющегося дедупа соседей, и сумма
  вкладов была точна только на момент их собственной последней записи;
- сводка: колонки КПД (в файле/строк; у итога — по группе), Уник, Хеш,
  HTTP и мс; раздел «Источники с одинаковым набором серверов» появляется,
  когда у двух и более источников режима совпал хеш (информационный);
- примечание о паузе в журнале: последняя запись старше STATS_GAP_WARN_HOURS
  (5 ч; cron ходит каждые 3 ч) — напоминание о пропущенных автозапусках
  (случившееся 25.11 с 15:20 подсветилось бы сразу). Информационное;
- совместимость: журнал старого формата (7 колонок) читается, строки
  дополняются пустыми телеметрическими колонками, заголовок мигрирует при
  первой же записи — править существующие 29 строк не нужно;
- новый шаг workflow «Проверка опубликованных подписок»
  (scripts/check_published.py): после коммита raw-ссылки проверяются БЕЗ
  токена (репозиторий публичный) — приложение на устройстве получает то же
  самое; шаг информационный, job не краснит (raw-кэш может запаздывать).

Девятая ревизия (26.11.2026, «вариант Б» — решение владельца по итогам
трёхраундовой сверки: сначала колонки журнала I1/I2, недельный отчёт I9
следом; обе стороны согласовали вилку концентрации и несравнимость uniq
через смену состава группы):
- журнал стал 14-колоночным. src_ts — дата генерации из шапки источника
  (формат igareck «# Date/Time: 2026-11-26 / 09:59 (Moscow)»; пусто у
  источников без шапки или при смене формата — разбор молча пропускает).
  Отличает «бот автора перестал выпускать списки» от «содержимое просто
  не менялось»: хеш в обоих случаях одинаков, дата в шапке — нет;
- rejected — строк отклонено при разборе (сумма всех причин), dup_inside —
  дублей внутри самого источника. Вместе с уже существующими колонками обе
  причины потерь разделимы: КПД_чистый = (lines − dup_inside) /
  (lines + rejected); перекрытие с другими источниками выводится
  порядконезависимо: (lines − dup_inside − uniq) / (lines − dup_inside),
  поэтому колонка dup_other из плана I2 не потребовалась — она выражается
  через имеющиеся;
- совместимость: строки журнала из 7 и 11 колонок дополняются пустыми
  новыми колонками, заголовок мигрирует при первой же записи;
- сводка: колонка «Дата автора» (дата из src_ts) — различение «бот встал»
  и «не менялось» видно в каждом запуске, не только в недельном отчёте;
- недельный отчёт (I9): scripts/weekly_report.py читает журнал и строит
  stats/weekly.md + stats/weekly.json (схема vpn-agg-weekly/1) + копию в
  stats/archive/ГГГГ-Wнн.json; отдельный workflow weekly_report.yml —
  понедельник 06:00 UTC (09:00 МСК) и ручной запуск, та же concurrency-
  группа, что у сборки. Концентрация по владельцам — оценка-вилка
  (сумма uniq … сумма in_file), uniq сравним только внутри неизменного
  состава источников (дата смены — по истории subscription-sources.txt),
  соответствие «источник → владелец» — статический словарь в скрипте,
  целиком выносится в weekly.json.

Обновление 9.4 (декабрь 2026, по итогам ночного теста 01.12 в режиме
«белых списков» мобильного оператора):
- новый режим whitelist и подписка subscription/whitelist.txt (+ _base64):
  из уже собранных пулов igareck/cepreu54 отбираются vless-конфиги, чей
  ВХОДНОЙ адрес зарегистрирован в РФ (все выжившие той ночью — RU-хостинг,
  France/Finland умерли даже при ручном подключении);
- ступени: страна по файлу делегаций RIPE (строго все адреса RU) →
  канонический дедуп по (uuid, вход, транспорт, security) с предпочтением
  fp=firefox → TCP-живость (env WHITELIST_TCP_CHECK, по умолчанию вкл) →
  RDAP-верификация страны суб-назначения (env WHITELIST_RDAP_CHECK, вкл) →
  слияние с ручными seed-ами из whitelist-seeds.txt (попадают без
  проверок — подтверждены вручную);
- Xray-специфичные строки (xmux, alpn с пробелом — sing-box их не
  переваривает) помечаются «[xray]» в имени профиля;
- сбой загрузки RIPE-файла — режим пропускается с WARN (подписка остаётся
  прежней), пустой результат — авария, как у остальных режимов;
- режим доступен и как --mode whitelist (читает уже собранные пулы из
  репозитория), и в составе --mode all.
"""
import argparse
import base64
import bisect
import csv
import datetime
import hashlib
import io
import ipaddress
import json
import os
import random
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

SOURCES_FILE = "subscription-sources.txt"
OUT_DIR = "subscription"
FETCH_TIMEOUT = 15
FETCH_MAX_RETRIES = 4
FETCH_RETRY_BACKOFF = 3       # секунд; удваивается с каждой повторной попыткой
MAX_SOURCE_BYTES = 5 * 1024 * 1024  # лимит 5 МБ на один источник для защиты от OOM
MAX_LINES = 20000
MIN_SUBSCRIPTION_LINES = 1    # попытка сохранить меньше строк считается аварией сборки
SHRINK_BASELINE_MIN = 20      # защита от деградации включается для файлов от 20 строк
SHRINK_RATIO_DEFAULT = 0.5    # порог деградации по умолчанию: доля прежнего файла
SHRINK_RATIO_IGARECK = 0.15   # порог igareck-группы: список автора «дышит» между циклами
                              # генератора (замеры коммитов 23–25.11.2026: 176–1369 строк),
                              # штатные просадки — не авария; коллапс ловится и так
SHRINK_RATIO_CEPREU = 0.15    # порог cepreu54-группы (правка 9.3-1): доминирующий
                              # источник clean-2 — авто-срез живых серверов автора,
                              # по журналу 266–996 строк (x3,8; замеры 21–29.11.2026).
                              # Файл пишется на гребне волны, штатный спад к норме —
                              # 33–35% прежнего: порог 50% плюс заморозка базы красным
                              # прогоном дали серию отказов #24/#28/#29/#30 (до ручного
                              # allow_shrink). Коллапс (clean-2 исчез: ~3% строк от
                              # clean/clean-3) ловится и порогом 15%; просадки в полосе
                              # 15–50% проходят тихо и видны в недельном отчёте.

RETRY_AFTER_CAP = 60         # потолок паузы по Retry-After: злой заголовок (600 с) не убьёт job


def _env_int(name, default):
    """Целое из переменной окружения; без/с мусором — значение по умолчанию."""
    try:
        return int(os.environ.get(name, ""))
    except ValueError:
        return default


# №1: дедлайн сбора — 180 с от СТАРТА ПРОЦЕССА, один на все источники всех
# режимов суммарно (первый ограничитель). Массовый сбой одной группы больше не
# даёт следующим «волнам» источников свежий бюджет: сборка падает быстро сама
# (exit 1, прежние файлы нетронуты), а не убивается по timeout-minutes в
# произвольном месте. Per-source потолок в fetch_source — второй ограничитель.
# Переопределяется переменной окружения FETCH_DEADLINE_SECS.
FETCH_DEADLINE_SECS = _env_int("FETCH_DEADLINE_SECS", 180)

# Момент (time.monotonic) общего дедлайна; ленивая инициализация при первом
# обращении. В main() привязывается к фактическому старту процесса явно.
_global_deadline = None


def _process_deadline():
    """Момент общего дедлайна сбора (№1); ленивая инициализация.

    В тестах состояние сбрасывается присваиванием agg._global_deadline = None.
    """
    global _global_deadline
    if _global_deadline is None:
        _global_deadline = time.monotonic() + FETCH_DEADLINE_SECS
    return _global_deadline

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
# User-Agent по домену: подписочные сервисы нередко отдают конфиги только известным
# клиентам. Значение — строка или список: UA перебираются по порядку, пока ответ не
# содержит конфигов. sub.wt419.site (панель с веб-страницей «Подключить через Happ»):
# из v2rayNG подписка обновляется, а запрос с браузерным User-Agent даёт HTML.
DOMAIN_USER_AGENTS = {"sub.wt419.site": ["v2rayNG/2.3.15", "Happ/3.0.0", "Hiddify/2.0.5"]}

# Кеш источников: URL -> путь к файлу (задаётся в subscription-sources.txt токеном
# `cache=путь` после URL). Удачный ответ сохраняется в файл, при отказе источника
# (429, таймаут, 0 конфигов) берётся последняя сохранённая копия.
CACHE_PATHS = {}
_cache_events = {}   # URL -> {"path", "mode": "live"|"cache", "reason", "changed", "lines"}

# Метаданные последней загрузки по URL (восьмая ревизия) — dict со ключами:
# status (HTTP-код либо "file"), ctype, bytes (размер ответа), ms (длительность
# всей загрузки URL, включая ретраи и кеш). Используется диагностикой «0 строк»
# и телеметрией журнала; статус попадает в журнал даже при отказе источника.
_fetch_meta = {}

# gitverse.ru отвечает 429 при частых запросах с IP раннера GitHub Actions:
# 4 источника с паузой 1.5 с и ретраями не проходили (прод-запуск №1),
# поэтому пауза увеличена до 4 с (последний из 4 URL при таком разрыве прошёл).
DOMAIN_DELAYS = {
    "gitverse.ru": 4.0,
    "raw.githubusercontent.com": 0.05,
    "gist.githubusercontent.com": 0.05,
}
DEFAULT_DOMAIN_DELAY = 0.5

RETRY_HTTP_CODES = (429, 500, 502, 503, 504)

# №6: отдельные подписки только из этих транспортов (splithttp — синоним xhttp)
XHTTP_TRANSPORTS = ("xhttp", "grpc")

SUPPORTED_SCHEMES = (
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "hy2://",
    "hysteria2://",
    "tuic://",
    "wireguard://",
)

# ---------- Режим whitelist (9.4): подписка под «белые списки» ----------
# Основание — ночной тест 01.12.2026: в whitelist-режиме мобильного оператора
# выжили только конфиги с входными адресами, зарегистрированными в РФ
# (6 бэкендов / 7 IP — Yandex Cloud, Timeweb, REG.RU, CDN-пул BeeLine);
# идентичные транспорты на France/Finland не подключались даже вручную.
# Фильтр по стране входа — необходимое условие, не гарантия: итоговый список —
# КАНДИДАТЫ под режим, финальная проверка — ручной тест на устройстве.

WHITELIST_PREFIX = "whitelist"
WHITELIST_POOLS = ("igareck", "cepreu54")   # подписки-пулы на вход фильтра
WHITELIST_SCHEMES = ("vless",)              # база доказательств — только vless
RIPE_DELEGATED_URL = os.environ.get(
    "RIPE_DELEGATED_URL",
    "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest")
WHITELIST_TCP_CHECK = os.environ.get("WHITELIST_TCP_CHECK", "1") == "1"
WHITELIST_RDAP_CHECK = os.environ.get("WHITELIST_RDAP_CHECK", "1") == "1"
WHITELIST_TCP_TIMEOUT = _env_int("WHITELIST_TCP_TIMEOUT", 3)
WHITELIST_RDAP_TIMEOUT = _env_int("WHITELIST_RDAP_TIMEOUT", 12)
WHITELIST_DNS_WORKERS = _env_int("WHITELIST_DNS_WORKERS", 16)
WHITELIST_TCP_WORKERS = _env_int("WHITELIST_TCP_WORKERS", 24)
WHITELIST_RDAP_WORKERS = _env_int("WHITELIST_RDAP_WORKERS", 4)
WHITELIST_SEEDS_FILE = "whitelist-seeds.txt"
SHRINK_RATIO_WHITELIST = 0.25   # список живо дышит (TCP-проверка), порог мягче

# Канонический выбор внутри группы дублей: firefox доминировал среди
# выживших ночью 01.12 — он первый; raw/splithttp — синонимы tcp/xhttp.
FP_PRIORITY = {"firefox": 0, "chrome": 1, "ios": 2, "safari": 3, "edge": 4}
NET_NORM = {"raw": "tcp", "splithttp": "xhttp"}


class AggregationError(Exception):
    """Авария сборки: полный отказ источников или пустой результат режима."""


class ShrinkRejected(AggregationError):
    """Новый результат меньше половины прежнего файла — запись отменена.

    Защита от деградации: если источник внезапно отдал мусор (капча, обрезанный
    список), прежние рабочие файлы остаются нетронутыми, job краснеет.
    Закономерное сокращение (источник удалён навсегда) обходится ручным запуском
    workflow с allow_shrink = true (CLI: --allow-shrink).
    """


_domain_locks = {}
_domain_locks_guard = threading.Lock()
_domain_last_req = {}


# ---------- 1. Сбор и декодирование источников (троттлинг по доменам + ретраи) ----------

def _get_domain_lock(domain):
    """Потокобезопасно возвращает замок домена (вместо гонки на defaultdict)."""
    lock = _domain_locks.get(domain)
    if lock is None:
        with _domain_locks_guard:
            lock = _domain_locks.setdefault(domain, threading.Lock())
    return lock


def _wait_slot(domain, delay):
    """Троттлинг запросов к домену; замок удерживается только на паузу.

    HTTP-запросы и сны бэкоффа выполняются вне замка, поэтому один
    недоступный источник больше не блокирует остальные потоки домена.
    """
    with _get_domain_lock(domain):
        elapsed = time.monotonic() - _domain_last_req.get(domain, 0.0)
        if elapsed < delay:
            time.sleep(delay - elapsed)
        _domain_last_req[domain] = time.monotonic()


def _decode_source_payload(data, url):
    if len(data) > MAX_SOURCE_BYTES:
        print(f"WARN {url}: источник обрезан до {MAX_SOURCE_BYTES} байт", flush=True)
        data = data[:MAX_SOURCE_BYTES]
    return data.decode("utf-8", errors="ignore")


def _fetch_source_ua(url, user_agent=None):
    # Локальные зеркала (file:) — мгновенно, без ретраев и троттлинга.
    if url.startswith("file://"):
        try:
            with urllib.request.urlopen(url, timeout=FETCH_TIMEOUT) as resp:
                raw = resp.read(MAX_SOURCE_BYTES + 1)
                _fetch_meta[url] = {"status": "file", "ctype": None, "bytes": len(raw)}
                return _decode_source_payload(raw, url)
        except urllib.error.URLError as e:
            if isinstance(e.reason, FileNotFoundError):
                path = urllib.request.url2pathname(urllib.parse.urlparse(url).path)
                raise FileNotFoundError(
                    f"зеркала нет ({path}): положите файл по этому пути и закоммитьте "
                    "— строка file:путь/от/корня в subscription-sources.txt читается с диска") from e
            raise

    # Эффективный дедлайн — более ранний из двух ограничителей: общий дедлайн
    # сбора (от старта процесса, один на все источники) и per-source потолок.
    deadline = min(_process_deadline(), time.monotonic() + FETCH_DEADLINE_SECS)

    def no_time(why):
        raise TimeoutError(
            f"{url}: дедлайн сбора ({FETCH_DEADLINE_SECS} с) исчерпан — {why}")

    domain = urllib.parse.urlparse(url).netloc.lower()
    delay = DOMAIN_DELAYS.get(domain, DEFAULT_DOMAIN_DELAY)

    for attempt in range(FETCH_MAX_RETRIES):
        # Попытку не начинаем, если на неё не остаётся полного таймаута запроса.
        if time.monotonic() >= deadline - FETCH_TIMEOUT:
            no_time(f"осталось меньше FETCH_TIMEOUT={FETCH_TIMEOUT} с")
        _wait_slot(domain, delay)
        if time.monotonic() >= deadline - FETCH_TIMEOUT:
            no_time("очередь троттлинга съела остаток дедлайна")
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": user_agent or DEFAULT_USER_AGENT,
                # Для доменов с особым User-Agent не просим text/html: подписочные
                # панели по Accept: text/html определяют браузер и отдают веб-страницу.
                "Accept": "*/*" if domain in DOMAIN_USER_AGENTS else "text/plain,text/html,*/*;q=0.8",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp:
                hdrs = getattr(resp, "headers", None)
                raw = resp.read(MAX_SOURCE_BYTES + 1)
                _fetch_meta[url] = {"status": getattr(resp, "status", None),
                                    "ctype": hdrs.get("Content-Type") if hdrs else None,
                                    "bytes": len(raw)}
                return _decode_source_payload(raw, url)
        except urllib.error.HTTPError as e:
            # Телеметрия: код ответа нужен в журнале даже при отказе источника
            # (403/404 отличить от таймаута — разный прогноз «жизни» источника).
            _fetch_meta[url] = {"status": e.code,
                                "ctype": e.headers.get("Content-Type") if e.headers else None,
                                "bytes": 0}
            if e.code in RETRY_HTTP_CODES and attempt < FETCH_MAX_RETRIES - 1:
                retry_after = e.headers.get("Retry-After") if e.headers else None
                try:
                    base_wait = float(retry_after) if retry_after else FETCH_RETRY_BACKOFF * (2 ** attempt)
                except (TypeError, ValueError):
                    base_wait = FETCH_RETRY_BACKOFF * (2 ** attempt)
                # Потолок Retry-After + уважение общего дедлайна: сон не длиннее
                # остатка, при котором ещё возможна одна полная попытка.
                usable = deadline - time.monotonic() - FETCH_TIMEOUT
                wait = min(base_wait + random.uniform(0.5, 2.0), RETRY_AFTER_CAP, max(usable, 0.0))
                if wait <= 0:
                    no_time(f"HTTP {e.code} требует паузы {base_wait:.0f} с")
                time.sleep(wait)
                continue
            raise
        except (urllib.error.URLError, TimeoutError):
            if attempt < FETCH_MAX_RETRIES - 1:
                usable = deadline - time.monotonic() - FETCH_TIMEOUT
                wait = min(FETCH_RETRY_BACKOFF * (2 ** attempt) + random.uniform(0.5, 1.5), max(usable, 0.0))
                if wait <= 0:
                    no_time("сеть недоступна, дедлайн истекает")
                time.sleep(wait)
                continue
            raise


def try_base64_decode(content):
    cleaned = "".join(content.split())
    if not cleaned:
        return None
    cleaned = cleaned.replace("-", "+").replace("_", "/")  # urlsafe-вариант base64 (vmess)
    padding = len(cleaned) % 4
    if padding:
        cleaned += "=" * (4 - padding)
    try:
        return base64.b64decode(cleaned).decode("utf-8", errors="ignore")
    except Exception:
        return None


def scan_lines(text):
    found = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith(SUPPORTED_SCHEMES):
            found.append(line)
    return found


def extract_configs(raw_text):
    direct = scan_lines(raw_text)
    if direct:
        return direct
    decoded = try_base64_decode(raw_text)
    if decoded is None:
        return []
    return scan_lines(decoded)


def is_safe_address(host):
    """Отсекает серые, локальные и мусорные IP-адреса, а также локальные имена хостов."""
    h = str(host).strip().rstrip(".").lower()
    if not h:
        return False
    if h == "localhost" or h.endswith(".localhost") or h.endswith(".local"):
        return False
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
            return False
    except ValueError:
        pass
    return True


# ---------- 2. Парсеры для фильтрации небезопасных IP и дедупликации ----------

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def vless_defect(line):
    """Проверяет СЫРЫЕ query-параметры vless (не распарсенный dict, где sni уже
    подставлен через fallback peer/host) и возвращает текст дефекта или None.

    Отбрасываются (согласовано с экспертом, суженная редакция):
    - невалидный UUID;
    - reality без pbk (подключиться нельзя) и reality без sni;
    - tls без sni, peer и host — строка без единого источника SNI.
    """
    try:
        body = line[len("vless://"):].split("#", 1)[0]
        url = urllib.parse.urlparse("vless://" + body)
        if not _UUID_RE.match(url.username or ""):
            return "vless: невалидный UUID"
        qs = urllib.parse.parse_qs(url.query)

        def q(name):
            v = qs.get(name)
            return (v[0] if v else "") or ""

        security = q("security").lower()
        if security == "reality":
            if not q("pbk"):
                return "vless: reality без pbk"
            if not q("sni"):
                return "vless: reality без sni"
        elif security == "tls" and not (q("sni") or q("peer") or q("host")):
            return "vless: tls без sni/peer/host"
    except Exception:
        return "vless: строка не разбирается"
    return None


def parse_vless(line):
    try:
        defect = vless_defect(line)
        if defect:
            return None
        body = line[len("vless://"):].split("#", 1)[0]
        parsed = urllib.parse.urlparse("vless://" + body)
        uuid = parsed.username
        host = parsed.hostname
        port = parsed.port
        if not uuid or not host or not port:
            return None
        if not is_safe_address(host):
            return None

        qs = urllib.parse.parse_qs(parsed.query)

        def q(name, default=""):
            v = qs.get(name)
            return (v[0] if v else default) or default

        return {
            "protocol": "vless",
            "address": host,
            "port": port,
            "id": uuid,
            "net": q("type", "tcp"),
            "security": q("security", "none"),
            "sni": q("sni") or q("peer") or host,
            "path": q("path", "/"),
            "flow": q("flow"),
            "pbk": q("pbk"),
            "sid": q("sid"),
        }
    except Exception:
        return None


def parse_vmess(line):
    """Разбирает стандартный vmess:// (Base64 JSON)."""
    try:
        raw_b64 = line[len("vmess://"):].split("#", 1)[0].strip()
        decoded = try_base64_decode(raw_b64)
        if not decoded:
            return None
        data = json.loads(decoded)
        if not isinstance(data, dict):
            return None

        host = str(data.get("add") or "").strip()
        port = int(data.get("port") or 0)
        uuid = str(data.get("id") or "").strip()
        if not host or not port or not uuid:
            return None
        if not is_safe_address(host):
            return None

        tls_raw = str(data.get("tls") or "").strip().lower()
        if tls_raw not in ("", "none", "0", "false", "tls", "1", "true"):
            return None

        sec = "tls" if tls_raw in ("tls", "1", "true") else "none"
        sni = str(data.get("sni") or data.get("host") or host).strip()
        path = str(data.get("path") or "/").strip() or "/"

        return {
            "protocol": "vmess",
            "address": host,
            "port": port,
            "id": uuid,
            "net": str(data.get("net") or "tcp"),
            "security": sec,
            "sni": sni,
            "path": path,
            "flow": "",
            "pbk": "",
            "sid": "",
        }
    except Exception:
        return None


def parse_config_line(line):
    if line.startswith("vless://"):
        return parse_vless(line)
    if line.startswith("vmess://"):
        return parse_vmess(line)
    return None


def reject_reason(line):
    """Классифицирует отброшенную строку vless/vmess для счётчиков в логе."""
    if line.startswith("vless://"):
        defect = vless_defect(line)
        if defect:
            return defect
        try:
            body = line[len("vless://"):].split("#", 1)[0]
            host = urllib.parse.urlparse("vless://" + body).hostname
            if host and not is_safe_address(host):
                return "vless: серый/локальный IP"
        except Exception:
            pass
        return "vless: битая строка"
    try:
        raw_b64 = line[len("vmess://"):].split("#", 1)[0].strip()
        decoded = try_base64_decode(raw_b64)
        data = json.loads(decoded) if decoded else None
        host = str((data or {}).get("add") or "").strip() if isinstance(data, dict) else ""
        if host and not is_safe_address(host):
            return "vmess: серый/локальный IP"
    except Exception:
        pass
    return "vmess: битая строка"


def _other_scheme_host(line):
    """(host, port) для trojan/ss/hysteria2/hy2/tuic/wireguard; None — не разобрали.

    ss поддерживает оба формата: SIP002 (base64-userinfo@host:port) и legacy
    (base64(method:pass@host:port) целиком). Не разобранный адрес — не повод
    отбрасывать строку (проверяем только то, что уверенно распознали).
    """
    scheme, sep, body = line.partition("://")
    if not sep:
        return None
    body = body.split("#", 1)[0].strip()
    if not body:
        return None
    if scheme == "ss":
        if "@" in body:
            hostpart = body.rsplit("@", 1)[1]      # SIP002: хост справа от последнего @
        else:
            decoded = try_base64_decode(body)      # legacy: весь payload base64
            if not decoded or "@" not in decoded:
                return None
            hostpart = decoded.rsplit("@", 1)[1]
        return _split_hostport(hostpart)
    try:
        url = urllib.parse.urlparse(f"{scheme}://{body}")
        if url.hostname and url.port:
            return url.hostname, url.port
    except ValueError:
        pass
    return None


def _split_hostport(hostpart):
    """(host, port) из 'host:port'/'[v6]:port'; query/path отсекаются urlparse."""
    try:
        url = urllib.parse.urlparse("//" + hostpart.strip())
        if url.hostname and url.port:
            return url.hostname, url.port
    except ValueError:
        pass
    return None


def process_line(line):
    """Единая проверка строки ДО дедупликации.

    Возвращает (parsed, reason): parsed — dict vless/vmess (для остальных схем
    None); reason — текст отказа или None, если строка принята. Проверка адреса
    распространена на все протоколы (vless/vmess — в парсерах, остальные — здесь).
    """
    if line.startswith(("vless://", "vmess://")):
        parsed = parse_config_line(line)
        if parsed is None:
            return None, reject_reason(line)
        return parsed, None
    host = _other_scheme_host(line)
    if host is not None and not is_safe_address(host[0]):
        scheme = line.split("://", 1)[0]
        return None, f"{scheme}: серый/локальный IP"
    return None, None


def _dedup_key(parsed, line):
    """
    Умная дедупликация:
    - для VLESS и VMess формирует структурный ключ по параметрам узла, включая
      транспорт (net) и параметры REALITY (pbk/sid/flow), чтобы не схлопывать
      разные серверы на одном host:port;
    - для остальных протоколов сравнивает URI без #remark.
    """
    if parsed:
        return (
            parsed["protocol"],
            parsed["id"].lower(),
            parsed["address"].lower(),
            parsed["port"],
            parsed["net"].lower(),
            parsed["security"].lower(),
            parsed["sni"].lower(),
            parsed.get("path", "/"),
            parsed.get("pbk", ""),
            parsed.get("sid", ""),
            parsed.get("flow", ""),
        )
    return ("raw", line.split("#", 1)[0].strip())


def make_dedup_key(line):
    """Ключ дедупликации по строке (обёртка _dedup_key для внешних вызовов)."""
    parsed = parse_config_line(line) if line.startswith(("vless://", "vmess://")) else None
    return _dedup_key(parsed, line)


# ---------- 3. Управление источниками и сохранением ----------

def _normalize_url(url):
    """`file:путь` (от корня репо) -> абсолютный file:// URL для urllib."""
    if url.startswith("file://"):
        return url
    if url.startswith("file:"):
        return "file://" + os.path.abspath(url[len("file:"):])
    return url


def _register_source(body):
    """`URL [cache=путь]` -> нормализованный URL; токен cache= попадает в CACHE_PATHS."""
    parts = body.split()
    if not parts:
        return None
    url = _normalize_url(parts[0])
    for tok in parts[1:]:
        if tok.startswith("cache=") and len(tok) > len("cache="):
            CACHE_PATHS[url] = tok[len("cache="):]
        else:
            print(f"WARN: неизвестный параметр {tok!r} у источника {parts[0]} — игнорируется.", flush=True)
    return url


def load_sources(filepath):
    trusted_urls = []
    cepreu54_urls = []
    check_urls = []
    CACHE_PATHS.clear()
    with open(filepath, "r", encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("!"):
                url = _register_source(line[1:].strip())
                if url:
                    trusted_urls.append(url)
            elif line.startswith("@"):
                url = _register_source(line[1:].strip())
                if url:
                    cepreu54_urls.append(url)
            else:
                url = _register_source(line)
                if url:
                    check_urls.append(url)
    return trusted_urls, cepreu54_urls, check_urls


def fetch_source(url):
    """Загрузка источника. Для доменов из DOMAIN_USER_AGENTS перебирает User-Agent
    по списку, пока ответ не содержит конфигов (подписочные панели отдают веб-страницу
    «для браузера», если не узнали клиента). Какой UA подошёл — пишется в лог."""
    domain = urllib.parse.urlparse(url).netloc.lower()
    candidates = DOMAIN_USER_AGENTS.get(domain)
    if isinstance(candidates, str):
        candidates = [candidates]
    if not candidates or url.startswith("file://"):
        return _fetch_source_ua(url)
    text = ""
    for i, ua in enumerate(candidates):
        text = _fetch_source_ua(url, ua)
        if extract_configs(text):
            if i or len(candidates) > 1:
                print(f"UA {ua!r} подошёл для {domain}", flush=True)
            return text
        print(f"UA {ua!r}: {domain} вернул 0 конфигов"
              + (", пробую следующий" if i + 1 < len(candidates) else ""), flush=True)
    return text


def _cache_read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return None


def _cache_write(path, text):
    """Атомарно сохраняет копию источника. Возвращает True, если содержимое изменилось."""
    if _cache_read(path) == text:
        return False
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)
    return True


def fetch_with_cache(url):
    """fetch_source + кеш: для источников с cache= удачный ответ сохраняется,
    при отказе или 0 конфигов берётся последняя удачная копия.

    Копия сохраняется только если в ответе есть строки конфигов, поэтому HTML-страница
    ошибки кеш не затрёт. Без сохранённой копии отказ пробрасывается как раньше.

    Телеметрия (восьмая ревизия): в _fetch_meta[url]["ms"] пишется длительность
    ВСЕЙ загрузки URL — от запроса до ответа/кеширования, включая ретраи и паузы.
    """
    t0 = time.monotonic()
    try:
        path = CACHE_PATHS.get(url)
        if not path:
            return fetch_source(url)
        failure = None
        try:
            text = fetch_source(url)
            n = len(extract_configs(text))
            if n:
                changed = _cache_write(path, text)
                _cache_events[url] = {"path": path, "mode": "live", "reason": None,
                                      "changed": changed, "lines": n}
                return text
            failure = ValueError("0 строк конфигов в ответе")
            print(_zero_lines_diagnostics(url, text), flush=True)
        except Exception as e:  # noqa: BLE001 — любой отказ источника лечится кешем
            failure = e
        cached = _cache_read(path)
        if cached is None or not extract_configs(cached):
            raise failure
        _cache_events[url] = {"path": path, "mode": "cache", "reason": str(failure),
                              "changed": False, "lines": len(extract_configs(cached))}
        return cached
    finally:
        _fetch_meta.setdefault(url, {})["ms"] = int((time.monotonic() - t0) * 1000)


def update_cache_status(sources):
    """Фиксирует в status.json время успешного обновления кеша (только live-ответы).

    Запись делается из основного потока. Чтобы не коммитить файл каждые 3 часа только
    ради метки времени, запись обновляется, если содержимое изменилось, записи нет
    или ей больше суток.
    """
    now = _utc_now()
    statuses = {}
    dirty = set()
    for src in sources:
        ev = src.get("cache")
        if not ev or ev["mode"] != "live":
            continue
        directory, name = os.path.dirname(ev["path"]), os.path.basename(ev["path"])
        if directory not in statuses:
            try:
                with open(os.path.join(directory, MIRROR_STATUS_NAME), encoding="utf-8") as f:
                    loaded = json.load(f)
                statuses[directory] = loaded if isinstance(loaded, dict) else {}
            except (OSError, ValueError):
                statuses[directory] = {}
        entry = statuses[directory].get(name)
        stale = True
        try:
            prev = datetime.datetime.strptime(entry["updated"], "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=datetime.timezone.utc)
            stale = (now - prev).total_seconds() > 86400
        except (TypeError, KeyError, ValueError):
            pass
        if ev["changed"] or stale:
            statuses[directory][name] = {"updated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                         "lines": ev["lines"]}
            dirty.add(directory)
    for directory in dirty:
        os.makedirs(directory or ".", exist_ok=True)
        target = os.path.join(directory, MIRROR_STATUS_NAME)
        tmp = target + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(statuses[directory], f, ensure_ascii=False, indent=2, sort_keys=True)
            f.write("\n")
        os.replace(tmp, target)


def _zero_lines_diagnostics(url, text):
    """Строка для лога при 0 распознанных конфигах: что именно отдал источник."""
    meta = _fetch_meta.get(url, {})
    status, ctype = meta.get("status"), meta.get("ctype")
    preview = " ".join((text or "")[:200].split())
    preview = "".join(ch for ch in preview if ch.isprintable())
    body = f"{len(text)} симв., начало: {preview!r}" if text else "пустой ответ"
    return f"DIAG {url}: HTTP {status}, Content-Type {ctype}, {body}"


def fetch_batch(urls, label):
    """Загружает источники и СРАЗУ разбирает строки: каждый отказ и каждый
    отброс привязаны к своему источнику (атрибуция нужна для сводки №9).

    Возвращает список словарей в порядке urls (детерминированная обработка,
    дедуп-победитель не зависит от скорости потоков):
        {"url", "raw_count", "records": [(line, parsed)], "rejects": {причина: n}, "error"}
    Полный отказ всех источников — AggregationError (авария режима).
    """
    if not urls:
        return []
    print(f"[{label}] Загрузка {len(urls)} источников...", flush=True)
    collected = [None] * len(urls)
    failed = 0
    with ThreadPoolExecutor(max_workers=10) as fetcher:
        futures = {fetcher.submit(fetch_with_cache, u): i for i, u in enumerate(urls)}
        for future in as_completed(futures):
            i = futures[future]
            u = urls[i]
            # Телеметрия (восьмая ревизия): http/ms/bytes заполняются ниже;
            # для отказов без ответа сервера http/ms остаются пустыми.
            src = {"url": u, "raw_count": 0, "records": [], "rejects": {}, "error": None,
                   "cache": None, "http": "", "ms": None, "bytes": None, "src_ts": ""}
            collected[i] = src
            try:
                text = future.result()
                src["cache"] = _cache_events.pop(u, None)
                meta = _fetch_meta.get(u, {})
                if src["cache"] and src["cache"]["mode"] == "cache":
                    src["http"] = "cache"
                else:
                    st = meta.get("status")
                    src["http"] = str(st) if st is not None else ""
                src["ms"] = meta.get("ms")
                n = meta.get("bytes")
                src["bytes"] = n if n is not None else len(text)
                # Девятая ревизия (I1): дата генерации из шапки — и для живого
                # ответа, и для копии из кеша (текст один и тот же).
                src["src_ts"] = extract_source_ts(text)
                via = (f" [из кеша: {src['cache']['reason']}]"
                       if src["cache"] and src["cache"]["mode"] == "cache" else "")
                lines = extract_configs(text)
                src["raw_count"] = len(lines)
                for ln in lines:
                    parsed, reason = process_line(ln)
                    if reason:
                        src["rejects"][reason] = src["rejects"].get(reason, 0) + 1
                    else:
                        src["records"].append((ln, parsed))
                rejected = sum(src["rejects"].values())
                if not lines:
                    print(f"OK  (     0) {u}", flush=True)
                    print(f"WARN {u}: 0 строк конфигов — проверьте доступность источника.", flush=True)
                    print(_zero_lines_diagnostics(u, text), flush=True)
                elif rejected:
                    print(f"OK  ({len(lines):6d}, отклонено {rejected}) {u}{via}", flush=True)
                else:
                    print(f"OK  ({len(lines):6d}) {u}{via}", flush=True)
            except Exception as e:
                src["error"] = str(e)
                failed += 1
                meta = _fetch_meta.get(u, {})
                st = meta.get("status")
                if st is not None:
                    src["http"] = str(st)
                src["ms"] = meta.get("ms")
                print(f"ERR           {u} -> {e}", flush=True)
    if failed:
        print(f"[{label}] Недоступно источников: {failed} из {len(urls)}", flush=True)
    if failed == len(urls):
        # Полный отказ источников — авария режима; прежние файлы остаются нетронутыми.
        raise AggregationError(f"[{label}] Все {len(urls)} источников недоступны")
    return collected


def _atomic_write_pair(plain_path, plain_text, b64_path, b64_text):
    """Атомарная запись пары (plain, base64): оба .tmp, затем два os.replace.

    Атомарен каждый файл в отдельности: частично записанных (битых) файлов
    не возникает ни при каком обрыве. Атомарности пары целиком НЕТ и не
    обещается (правка 9.1, T-11 — прежняя формулировка противоречила сама
    себе): обрыв между двумя os.replace оставит один файл пары новым,
    другой прежним — оба целые, но рассинхронизированные до следующего
    успешного прогона.
    """
    os.makedirs(os.path.dirname(plain_path) or ".", exist_ok=True)
    tmp_plain, tmp_b64 = plain_path + ".tmp", b64_path + ".tmp"
    with open(tmp_plain, "w", encoding="utf-8") as f:
        f.write(plain_text)
    with open(tmp_b64, "w", encoding="utf-8") as f:
        f.write(b64_text)
    os.replace(tmp_plain, plain_path)
    os.replace(tmp_b64, b64_path)


def _file_line_count(path):
    """Число непустых строк существующего файла; файла нет — 0."""
    try:
        with open(path, encoding="utf-8") as f:
            return sum(1 for line in f if line.strip())
    except OSError:
        return 0


def save_subscription(lines, prefix, allow_shrink=False, shrink_ratio=SHRINK_RATIO_DEFAULT):
    if len(lines) < MIN_SUBSCRIPTION_LINES:
        print(
            f"[{prefix}] Получено {len(lines)} строк — сохранение прервано, "
            "прежние файлы подписки не изменяются.",
            flush=True,
        )
        raise AggregationError(f"[{prefix}] пустой результат ({len(lines)} строк)")

    final_lines = lines[:MAX_LINES]
    if len(lines) > MAX_LINES:
        print(f"[{prefix}] Обрезано до {MAX_LINES} строк (было {len(lines)}).", flush=True)

    plain_path = f"{OUT_DIR}/{prefix}.txt"
    b64_path = f"{OUT_DIR}/{prefix}_base64.txt"

    # Защита от деградации: сравнение с прежним plain-файлом ДО записи.
    if not allow_shrink:
        old_count = _file_line_count(plain_path)
        if old_count >= SHRINK_BASELINE_MIN and len(final_lines) < old_count * shrink_ratio:
            print(
                f"ERROR [{prefix}] деградация результата: в прежнем файле {old_count} строк, "
                f"новый результат {len(final_lines)} (<{round(shrink_ratio * 100)}% прежнего) — "
                "запись отменена, прежние файлы "
                "сохранены. Если сокращение закономерно (источник удалён навсегда), "
                "запустите workflow с allow_shrink = true.",
                flush=True,
            )
            raise ShrinkRejected(
                f"[{prefix}] деградация результата: {old_count} -> {len(final_lines)} строк")

    plain_text = "\n".join(final_lines) + "\n"
    b64_text = base64.b64encode("\r\n".join(final_lines).encode("utf-8")).decode("ascii")
    _atomic_write_pair(plain_path, plain_text, b64_path, b64_text)

    print(f"Сохранено в {plain_path} и {b64_path}: {len(final_lines)} серверов.", flush=True)


def transport_of(line, parsed=None):
    """Транспорт (net/type) строки конфига; splithttp считается синонимом xhttp."""
    if parsed is None and line.startswith(("vless://", "vmess://")):
        parsed = parse_config_line(line)
    if parsed:
        net = parsed["net"].lower()
    else:
        try:
            body = line.split("://", 1)[1].split("#", 1)[0]
            qs = urllib.parse.parse_qs(urllib.parse.urlparse("x://" + body).query)
            net = (qs.get("type") or qs.get("net") or [""])[0].lower()
        except Exception:
            net = ""
    return "xhttp" if net == "splithttp" else net


def save_xhttp_subscription(lines, prefix):
    """№6: отдельная подписка только из xhttp/grpc-строк.

    Пустой результат файл не затирает (и не создаёт, если его ещё нет) — WARN в лог.
    """
    xlines = [line for line in lines if transport_of(line) in XHTTP_TRANSPORTS]
    plain_path = f"{OUT_DIR}/{prefix}_xhttp.txt"
    b64_path = f"{OUT_DIR}/{prefix}_xhttp_base64.txt"
    if not xlines:
        print(
            f"WARN [{prefix}] xhttp/grpc строк 0 — {plain_path} не создаётся/не обновляется.",
            flush=True,
        )
        return 0
    plain_text = "\n".join(xlines) + "\n"
    b64_text = base64.b64encode("\r\n".join(xlines).encode("utf-8")).decode("ascii")
    _atomic_write_pair(plain_path, plain_text, b64_path, b64_text)
    print(f"Сохранено в {plain_path} и {b64_path}: {len(xlines)} серверов (только xhttp/grpc).", flush=True)
    return len(xlines)


def _wl_ip_literal(host):
    """True, если вход — IP-литерал (а не домен)."""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


class RuGeoIndex:
    """Диапазоны RIPE-региона по странам из файла делегаций, поиск бисекцией.

    Страна делегации — страна держателя блока (LIR), а не конечного
    суб-назначения: блоки «делегированы в RU, суб-назначены за рубеж»
    отлавливает вторая ступень фильтра — RDAP-верификация финального набора.
    Файл делегаций — разбиение (один адрес принадлежит одному блоку), но на
    всякий случай поиск идёт назад по start'ам с потолком глубины 16.
    """

    MAX_DEPTH = 16

    def __init__(self, text):
        self.v4, self.v6 = [], []          # [(start, end, cc)], отсортированы
        for line in text.splitlines():
            p = line.split("|")
            if len(p) < 7 or p[2] not in ("ipv4", "ipv6"):
                continue
            if p[6].strip() not in ("allocated", "assigned"):
                continue
            try:
                if p[2] == "ipv4":
                    s = int(ipaddress.IPv4Address(p[3]))
                    e = s + int(p[4]) - 1
                else:
                    # RIPE пишет начало v6-диапазона усечённо — ровно столько
                    # групп, сколько задаёт префикс («2a00:0000» для /32), без
                    # «::»; ipaddress такое не принимает — достраиваем.
                    start6 = p[3] if "::" in p[3] else p[3] + "::"
                    net = ipaddress.IPv6Network(f"{start6}/{p[4]}")
                    s, e = int(net.network_address), int(net.broadcast_address)
            except ValueError:
                continue
            (self.v4 if p[2] == "ipv4" else self.v6).append((s, e, p[1]))
        self.v4.sort()
        self.v6.sort()
        self._s4 = [r[0] for r in self.v4]
        self._s6 = [r[0] for r in self.v6]
        # prefix-max-end: maxend[i] = max(end) среди диапазонов [0..i];
        # если maxend[i-1] < val — ниже покрывающих нет, поиск останавливается
        self._me4 = self._prefix_max_end(self.v4)
        self._me6 = self._prefix_max_end(self.v6)

    @staticmethod
    def _prefix_max_end(ranges):
        out, cur = [], -1
        for _, e, _ in ranges:
            cur = max(cur, e)
            out.append(cur)
        return out

    def countries_of(self, ip_text):
        """Множество стран диапазонов, покрывающих адрес; пустое — не RIPE."""
        try:
            ip = ipaddress.ip_address(ip_text.strip("[]"))
        except ValueError:
            return set()
        if ip.version == 4:
            ranges, starts, maxend = self.v4, self._s4, self._me4
        else:
            ranges, starts, maxend = self.v6, self._s6, self._me6
        val = int(ip)
        out = set()
        i = bisect.bisect_right(starts, val) - 1
        depth = 0
        while i >= 0 and depth < self.MAX_DEPTH:
            s, e, cc = ranges[i]
            if s <= val <= e:
                out.add(cc)
            if i == 0 or maxend[i - 1] < val:
                break
            i -= 1
            depth += 1
        return out


def _wl_fetch_ripe():
    """Текст файла делегаций RIPE; None — загрузка не удалась (режим пропускается)."""
    try:
        req = urllib.request.Request(RIPE_DELEGATED_URL,
                                     headers={"User-Agent": DEFAULT_USER_AGENT})
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.read().decode("utf-8", errors="replace")
    except Exception as e:
        print(f"WARN [whitelist] файл делегаций RIPE недоступен "
              f"({type(e).__name__}: {e}) — режим пропущен, "
              f"прежняя подписка не изменена.", flush=True)
        return None


def _wl_resolve(hosts):
    """DNS (потоками): домен -> отсортированные адреса; сбой — пустой список."""
    def one(h):
        try:
            infos = socket.getaddrinfo(h, None, type=socket.SOCK_STREAM)
            return h, sorted({i[4][0] for i in infos})
        except OSError:
            return h, []
    out = {}
    with ThreadPoolExecutor(WHITELIST_DNS_WORKERS) as ex:
        for h, addrs in ex.map(one, sorted(hosts)):
            out[h] = addrs
    return out


def _wl_tcp_alive(pair):
    host, port = pair
    try:
        with socket.create_connection((host, port), timeout=WHITELIST_TCP_TIMEOUT):
            return True
    except OSError:
        return False


def _wl_rdap_country(ip, _retries=1):
    """Страна inetnum по RDAP (rdap.org); None — ответ не получен (fail-open).

    rdap.org за Cloudflare: синтетический браузерный User-Agent получает 403,
    поэтому здесь свой честный UA (проверено 01.12.2026). Один ретрай с
    паузой — на случай троттлинга пачки запросов.
    """
    try:
        req = urllib.request.Request(
            "https://rdap.org/ip/" + ip,
            headers={"User-Agent": "Mozilla/5.0 (compatible; vpn-agg-whitelist/9.4)"})
        with urllib.request.urlopen(req, timeout=WHITELIST_RDAP_TIMEOUT) as r:
            d = json.load(r)
        return ((d.get("country") or "").split(",")[0].strip().upper() or None)
    except Exception:
        if _retries > 0:
            time.sleep(0.7)
            return _wl_rdap_country(ip, _retries - 1)
        return None


def _wl_records(lines, pool):
    """Валидные vless-строки пула -> записи whitelist-фильтра.

    Валидация — штатным parse_vless (vless_defect: UUID, reality-pbk/sni,
    tls-sni), поэтому записи проходят те же правила, что и основной сбор.
    """
    recs = []
    for line in lines:
        if not line.startswith("vless://"):
            continue
        parsed = parse_vless(line)
        if not parsed:
            continue
        try:
            body = line[len("vless://"):].split("#", 1)[0]
            qs = urllib.parse.parse_qs(urllib.parse.urlparse("vless://" + body).query)
        except Exception:
            qs = {}
        net = parsed["net"].lower()
        recs.append({
            "line": line,
            "pool": pool,
            "uuid": parsed["id"].lower(),
            "host": parsed["address"],
            "port": parsed["port"],
            "net": NET_NORM.get(net, net),
            "security": parsed["security"].lower(),
            "fp": (qs.get("fp") or [""])[0].lower(),
            "alpn": (qs.get("alpn") or [""])[0],
        })
    return recs


def _wl_canonical(recs):
    """Группировка (uuid, вход, транспорт, security) -> один канонический вариант.

    fp-предпочтение по FP_PRIORITY (firefox первым — доминанта выживших 01.12),
    при равенстве ранга побеждает первый в порядке пула (детерминировано,
    независимо от скорости потоков). Разные входы одного бэкенда (uuid+pbk)
    НЕ схлопываются — это дублирование каналов, а не дубль.
    """
    groups, order = {}, []
    for r in recs:
        key = (r["uuid"], r["host"], r["port"], r["net"], r["security"])
        rank = FP_PRIORITY.get(r["fp"], 5)
        if key not in groups:
            groups[key] = (rank, r)
            order.append(key)
        elif rank < groups[key][0]:
            groups[key] = (rank, r)
    return [groups[k][1] for k in order]


def _wl_xray_tagged(line, alpn):
    """Пометка [xray] в имени профиля для Xray-специфичных строк.

    xmux с диапазонами и alpn с пробелом («h2, http/1.1») — синтаксис Xray;
    sing-box (Throne) их не переваривает, что и подтвердилось 01.12
    (cdn.oldertown.ru работал в v2rayNG и не подключался в Throne).
    """
    if ("xmux" in line.lower()) or (" " in alpn):
        if "%5Bxray%5D" not in line:
            return line.rstrip() + "%20%5Bxray%5D"
    return line


def load_whitelist_seeds(path=WHITELIST_SEEDS_FILE):
    """Ручные seed-конфиги (подтверждены тестами на устройстве).

    Файл whitelist-seeds.txt в корне репозитория: по одной конфигурации в
    строке, '#' — комментарий. Seeds попадают в подписку БЕЗ авто-проверок
    (TCP/RDAP) — их истинность подтверждена вручную; выпавшие серверы
    удаляются правкой файла. Дублем считается совпадение (uuid, вход, порт)
    с авто-выборкой — seed побеждает.
    """
    if not os.path.exists(path):
        return []
    seeds = []
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or not line.startswith(SUPPORTED_SCHEMES):
                continue
            parsed = parse_vless(line) if line.startswith("vless://") else None
            if parsed:
                seeds.append({"line": line, "uuid": parsed["id"].lower(),
                              "host": parsed["address"], "port": parsed["port"]})
            else:
                seeds.append({"line": line, "uuid": "", "host": "", "port": 0})
    return seeds


def run_whitelist(allow_shrink=False):
    """Собирает подписку whitelist.txt из пулов igareck/cepreu54 (режим 9.4).

    Ступени: vless -> страна входа по делегациям RIPE (строго: все адреса
    RU) -> канонический дедуп -> TCP-живость -> RDAP-верификация страны ->
    слияние с seed-ами. Возвращает статистику для сводки или None, если
    режим пропущен (нет пулов / RIPE недоступен).
    """
    pool_lines = {name: [] for name in WHITELIST_POOLS}
    missing = []
    for name in WHITELIST_POOLS:
        path = f"{OUT_DIR}/{name}.txt"
        if not os.path.exists(path):
            missing.append(path)
            continue
        with open(path, encoding="utf-8") as f:
            pool_lines[name] = [l.strip() for l in f if l.strip()]
    if all(not v for v in pool_lines.values()):
        print(f"[whitelist] Пулы не собраны ({', '.join(missing) or 'файлы пусты'}) "
              f"— режим пропущен.", flush=True)
        return None

    ripe_text = _wl_fetch_ripe()
    if ripe_text is None:
        return None
    geo = RuGeoIndex(ripe_text)
    print(f"[whitelist] Индекс RIPE: {len(geo.v4)} v4-диапазонов, "
          f"{len(geo.v6)} v6-диапазонов", flush=True)

    recs = []
    for name in WHITELIST_POOLS:
        recs.extend(_wl_records(pool_lines[name], name))

    hosts = sorted({r["host"] for r in recs if not _wl_ip_literal(r["host"])})
    resolved = _wl_resolve(hosts) if hosts else {}

    def addrs_of(rec):
        if _wl_ip_literal(rec["host"]):
            return [rec["host"].strip("[]")]
        return resolved.get(rec["host"], [])

    cls = {"ru": 0, "foreign": 0, "non-ripe": 0, "unresolved": 0, "ambiguous": 0}
    ru_recs = []
    for r in recs:
        addrs = addrs_of(r)
        if not addrs:
            cls["unresolved"] += 1
            continue
        marks = set()
        for a in addrs:
            ccs = geo.countries_of(a)
            if not ccs:
                marks.add("non-ripe")
            elif ccs == {"RU"}:
                marks.add("RU")
            elif "RU" in ccs:
                marks.add("ambiguous")
            else:
                marks.add("foreign")
        if "non-ripe" in marks:
            cls["non-ripe"] += 1
        elif "ambiguous" in marks or len(marks) > 1:
            cls["ambiguous"] += 1
        elif marks == {"RU"}:
            cls["ru"] += 1
            ru_recs.append(r)
        else:
            cls["foreign"] += 1

    canonical = _wl_canonical(ru_recs)
    print(f"[whitelist] vless-записей: {len(recs)} | RU-вход: {cls['ru']} | "
          f"зарубежные: {cls['foreign']} | не-RIPE: {cls['non-ripe']} | "
          f"не разрешились: {cls['unresolved']} | неоднозначные: {cls['ambiguous']} | "
          f"после канонического дедупа: {len(canonical)}", flush=True)

    # TCP-живость входа
    alive_map = {}
    tcp_dropped = 0
    if WHITELIST_TCP_CHECK:
        pairs = sorted({(r["host"], r["port"]) for r in canonical})
        with ThreadPoolExecutor(WHITELIST_TCP_WORKERS) as ex:
            verdicts = list(ex.map(_wl_tcp_alive, pairs))
        alive_map = dict(zip(pairs, verdicts))
        tcp_dropped = sum(1 for r in canonical if not alive_map.get((r["host"], r["port"])))
        print(f"[whitelist] TCP-живость: {len(pairs) - sum(1 for p in pairs if not alive_map[p])}"
              f" из {len(pairs)} уникальных входов отвечают "
              f"(отсеяно записей: {tcp_dropped})", flush=True)

    # RDAP-верификация страны суб-назначения (fail-open: сбой = не уточнено)
    rdap_verdict = {}
    rdap_dropped = rdap_unknown = 0
    if WHITELIST_RDAP_CHECK:
        uniq_ips = sorted({a for r in canonical
                           if not WHITELIST_TCP_CHECK or alive_map.get((r["host"], r["port"]))
                           for a in addrs_of(r)})
        with ThreadPoolExecutor(WHITELIST_RDAP_WORKERS) as ex:
            verdicts = list(ex.map(_wl_rdap_country, uniq_ips))
        rdap_verdict = dict(zip(uniq_ips, verdicts))
        bad = sorted(ip for ip, c in rdap_verdict.items() if c and c != "RU")
        rdap_unknown = sum(1 for c in rdap_verdict.values() if not c)
        rdap_dropped = sum(1 for r in canonical
                           if any(rdap_verdict.get(a) and rdap_verdict[a] != "RU"
                                  for a in addrs_of(r)))
        if bad:
            print(f"[whitelist] RDAP: страна не RU у {len(bad)} IP "
                  f"({', '.join(bad)}) — записи отсеяны", flush=True)
        if rdap_unknown:
            print(f"[whitelist] RDAP: не удалось уточнить {rdap_unknown} IP — "
                  f"оставлены по делегации RIPE", flush=True)

    seeds = load_whitelist_seeds(WHITELIST_SEEDS_FILE)
    seed_keys = {(s["uuid"], s["host"], s["port"]) for s in seeds if s["uuid"]}
    final = [s["line"] for s in seeds]
    auto_kept = 0
    for r in canonical:
        if WHITELIST_TCP_CHECK and not alive_map.get((r["host"], r["port"])):
            continue
        if WHITELIST_RDAP_CHECK and any(rdap_verdict.get(a) and rdap_verdict[a] != "RU"
                                        for a in addrs_of(r)):
            continue
        if (r["uuid"], r["host"], r["port"]) in seed_keys:
            continue   # бэкенд уже представлен подтверждённым seed-ом
        final.append(_wl_xray_tagged(r["line"], r["alpn"]))
        auto_kept += 1

    print(f"[whitelist] Итог: {len(final)} записей "
          f"(авто-отбор: {auto_kept}, seed-ы: {len(seeds)})", flush=True)

    save_subscription(final, WHITELIST_PREFIX, allow_shrink=allow_shrink,
                      shrink_ratio=SHRINK_RATIO_WHITELIST)

    return {
        "label": "WHITELIST",
        "prefix": WHITELIST_PREFIX,
        "vless": len(recs),
        "classified": dict(cls),
        "canonical": len(canonical),
        "tcp_dropped": tcp_dropped,
        "rdap_dropped": rdap_dropped,
        "rdap_unknown": rdap_unknown,
        "seeds": len(seeds),
        "final": len(final),
    }


def format_whitelist_section(st):
    """Markdown-блок режима whitelist для $GITHUB_STEP_SUMMARY."""
    c = st["classified"]
    lines = [
        "### Подписка whitelist (режим «белых списков»)",
        "",
        f"- vless-записей в пулах: **{st['vless']}**",
        f"- RU-вход: **{c.get('ru', 0)}**, зарубежные: {c.get('foreign', 0)}, "
        f"не-RIPE: {c.get('non-ripe', 0)}, не разрешились DNS: {c.get('unresolved', 0)}, "
        f"неоднозначные: {c.get('ambiguous', 0)}",
        f"- после канонического дедупа: **{st['canonical']}** "
        f"(TCP-мёртвые: {st['tcp_dropped']}, RDAP не-RU: {st['rdap_dropped']})",
        f"- seed-ы (ручное подтверждение): **{st['seeds']}**",
        f"- итого в подписке: **{st['final']}** — `subscription/whitelist.txt`",
        "",
        "Критерий — входной адрес зарегистрирован в РФ (ночной тест 01.12.2026).",
        "Список — кандидаты, не гарантия: финальная проверка — на устройстве.",
        "",
    ]
    return "\n".join(lines)


def _unique_counts(sources):
    """Сколько СЕРВЕРОВ каждого источника не встречается ни в одном другом
    источнике того же режима (уникальный вклад, восьмая ревизия).

    Считается по дедуп-ключам ВСЕХ распознанных строк до дедупа: сервер, который
    источник делит с другим, уникальным не является; у пары источников с
    одинаковым набором оба получают 0 — «двойники» видны числом. Ключи,
    а не строки: повторы внутри источника не раздувают счётчик.
    """
    owners = {}
    for idx, src in enumerate(sources):
        for line, parsed in src["records"]:
            owners.setdefault(_dedup_key(parsed, line), set()).add(idx)
    counts = [0] * len(sources)
    for own in owners.values():
        if len(own) == 1:
            counts[next(iter(own))] += 1
    return counts


def run_group(urls, label, prefix, dedup=True, allow_shrink=False, also_xhttp=False,
              shrink_ratio=SHRINK_RATIO_DEFAULT, journal_keys=None):
    """Собирает группу: загрузка с разбором на месте, дедуп, сохранение.

    Дедуп-победитель — первый источник в порядке subscription-sources.txt
    (детерминировано, независимо от скорости потоков). Счётчики дублей
    (правка 9.2-1 — порядконезависимые): intra — повторы ключей внутри
    ОДНОГО источника по его локальному множеству ключей; cross — строки,
    чей ключ впервые встретился здесь, но уже занят более ранним источником.
    Возвращает статистику для сводки по источникам или False, если режим
    пропущен (нет источников).
    """
    if not urls:
        print(f"[{label}] Источники не заданы — пропуск режима.", flush=True)
        return False
    sources = fetch_batch(urls, label)
    update_cache_status(sources)

    # Седьмая ревизия: отпечаток и короткое имя каждого источника — до дедупа,
    # журнал и раздел «без изменений» работают на уровне источников.
    names = short_source_names(urls)
    hashes = [source_hash(s["records"]) for s in sources]
    uniq = _unique_counts(sources)   # уникальный вклад каждого источника (ревизия 8)

    kept = []                       # [(line, idx источника)]
    seen = {}                       # ключ дедупа -> idx источника-победителя
    intra = [0] * len(sources)      # повторы ключей внутри ОДНОГО источника (9.2-1)
    cross = [0] * len(sources)      # ключ занят более ранним источником при
                                    # ПЕРВОМ появлении здесь (9.2-1)
    raw_classes = {"reality": 0, "other": 0}  # счётчик tcp/raw (ТСПУ-классы)

    for idx, src in enumerate(sources):
        local_seen = set()          # 9.2-1: ключи, уже встреченные в ЭТОМ источнике
        for line, parsed in src["records"]:
            if dedup:
                key = _dedup_key(parsed, line)
                if key in local_seen:
                    intra[idx] += 1    # повтор внутри источника — безотносительно
                    continue            # того, где ключ встретился впервые
                local_seen.add(key)
                if key in seen:
                    cross[idx] += 1    # первое появление ключа, занятого ранее
                    continue
                seen[key] = idx
            kept.append((line, idx))
            if parsed and parsed["net"].lower() in ("tcp", "raw"):
                cls = "reality" if parsed["security"].lower() == "reality" else "other"
                raw_classes[cls] += 1

    lines = [line for line, _ in kept]
    total_raw = sum(s["raw_count"] for s in sources)
    total_rejected = sum(sum(s["rejects"].values()) for s in sources)
    total_dup = sum(intra) + sum(cross)
    print(
        f"[{prefix.upper()}] Собрано строк: {total_raw} | Принято после дедупа: {len(lines)}"
        f" | Отклонено при разборе: {total_rejected} | Дублей: {total_dup}"
        f" (внутри источников {sum(intra)}, между источниками {sum(cross)})",
        flush=True,
    )
    for idx, src in enumerate(sources):
        if src["rejects"]:
            details = ", ".join(f"{k}: {v}" for k, v in sorted(src["rejects"].items()))
            print(f"  [{prefix}] {src['url']}: отклонено {sum(src['rejects'].values())} ({details})", flush=True)

    contribution = {}
    for _, idx in kept:
        contribution[idx] = contribution.get(idx, 0) + 1

    # Седьмая ревизия: журнал ведётся ДО записи подписок — смена хеша источника
    # фиксируется, даже когда защиту от деградации блокирует запись файлов.
    if journal_keys is not None:
        journal_keys.extend(
            journal_update(prefix, names, sources, hashes, contribution, uniq,
                           intra=intra))

    save_subscription(lines, prefix, allow_shrink=allow_shrink, shrink_ratio=shrink_ratio)
    if also_xhttp:
        save_xhttp_subscription(lines, prefix)

    return {
        "label": label,
        "prefix": prefix,
        "sources": sources,
        "names": names,
        "hashes": hashes,
        "uniq": uniq,
        "intra": intra,
        "cross": cross,
        "contribution": [contribution.get(i, 0) for i in range(len(sources))],
        "kept": len(lines),
        "raw_classes": raw_classes,
    }


# ---------- 3b. Сводка по источникам ($GITHUB_STEP_SUMMARY, №9) ----------

_REJECT_SHORT = {
    "vless: невалидный UUID": "uuid",
    "vless: reality без pbk": "reality-pbk",
    "vless: reality без sni": "reality-sni",
    "vless: tls без sni/peer/host": "tls-sni",
    "vless: битая строка": "vless-битая",
    "vless: строка не разбирается": "vless-битая",
    "vless: серый/локальный IP": "vless-серый",
    "vmess: битая строка": "vmess-битая",
    "vmess: серый/локальный IP": "vmess-серый",
}


def _short_reason(reason):
    short = _REJECT_SHORT.get(reason)
    if short:
        return short
    return reason.replace("серый/локальный IP", "серый IP").replace(": ", "=")


def _cell(value):
    """Ячейка markdown-таблицы: | экранируется, чтобы не ломать колонки."""
    return str(value).replace("|", "\\|")


def format_summary(group_stats):
    """Markdown-сводка по источникам: по строке на источник + счётчик tcp/raw.

    Восьмая ревизия: добавлены КПД (в файле/строк; у итоговой строки — по
    группе), Уник (уникальные серверы), Хеш набора и телеметрия загрузки
    (HTTP, мс). Девятая ревизия: колонка «Дата автора» — дата генерации из
    шапки источника (src_ts): замороженная дата при живом журнале означает,
    что бот автора перестал выпускать списки. Данных может не быть
    (источник без телеметрии, без шапки, ошибка загрузки) — тогда в ячейке
    «—». Сводка остаётся совместимой со старыми dict-статистиками без
    ключей names/hashes/uniq.
    """
    out = ["## Сводка по источникам", ""]
    for gs in group_stats:
        n_src = len(gs["sources"])
        hashes = gs.get("hashes") or [""] * n_src
        uniq = gs.get("uniq") or [0] * n_src
        out += [
            f"### {gs['prefix']} ({gs['label']})",
            "",
            "| Источник | Строк | Откл. при разборе | Дублей внутри | Перекрыт др. ист. | В файле | КПД | Уник | Хеш | Дата автора | HTTP | мс | Статус |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---|---|---|---:|---|",
        ]
        raw_total = sum(s["raw_count"] for s in gs["sources"])
        for idx, src in enumerate(gs["sources"]):
            url = _cell(src["url"])
            if src["error"]:
                http = src.get("http") or "—"
                out.append(f"| {url} | — | — | — | — | — | — | — | — | — | {http} | — |"
                           f" ERR: {_cell(src['error'])} |")
                continue
            rejected = sum(src["rejects"].values())
            if rejected:
                details = ", ".join(
                    f"{_short_reason(r)} {n}" for r, n in sorted(src["rejects"].items()))
                rej = f"{rejected} ({details})"
            else:
                rej = "0"
            status = "**0 строк**" if src["raw_count"] == 0 else "ok"
            if src.get("cache") and src["cache"]["mode"] == "cache":
                status = f"ok (из кеша: {_cell(src['cache']['reason'])})"
            kpd = (f"{round(100 * gs['contribution'][idx] / src['raw_count'])}%"
                   if src["raw_count"] else "—")
            http = src.get("http") or "—"
            ms = src.get("ms")
            ms = str(ms) if ms is not None else "—"
            author_date = str(src.get("src_ts") or "")[:10] or "—"
            out.append(
                f"| {url} | {src['raw_count']} | {_cell(rej)} | {gs['intra'][idx]}"
                f" | {gs['cross'][idx]} | {gs['contribution'][idx]} | {kpd} | {uniq[idx]}"
                f" | {hashes[idx] or '—'} | {author_date} | {http} | {ms} | {status} |")
        group_kpd = f"{round(100 * gs['kept'] / raw_total)}%" if raw_total else "—"
        out.append(
            f"| **Итого {gs['prefix']}** | {raw_total}"
            f" | {sum(sum(s['rejects'].values()) for s in gs['sources'])}"
            f" | {sum(gs['intra'])} | {sum(gs['cross'])} | {gs['kept']} | {group_kpd}"
            f" | {sum(uniq)} | — |  |  |  | |")
        out.append("")

    reality = sum(gs["raw_classes"]["reality"] for gs in group_stats)
    other = sum(gs["raw_classes"]["other"] for gs in group_stats)
    out += [
        "## Транспорт tcp/raw (классы ТСПУ)",
        "",
        "| Класс | Строк в файлах |",
        "|---|---:|",
        f"| tcp/raw + reality (блокируемый ТСПУ) | {reality} |",
        f"| tcp/raw прочие | {other} |",
        "",
    ]
    return "\n".join(out).rstrip() + "\n"


# ---------- 3c. Журнал жизни источников (седьмая ревизия) ----------

STATS_LOG = os.environ.get("STATS_LOG", "stats/sources_log.csv")   # пусто — журнал выключен
STATS_STALE_DAYS = _env_int("STATS_STALE_DAYS", 7)                 # порог раздела сводки
STATS_CHECKPOINT_HOURS = 24  # раз в сутки ВСЯ группа даёт контрольную точку (ревизия 8)
STATS_GAP_WARN_HOURS = _env_int("STATS_GAP_WARN_HOURS", 5)  # пауза в журнале — примечание
JOURNAL_HEADER = ["utc", "group", "source", "lines", "hash", "in_file", "status",
                  "http", "ms", "bytes", "uniq", "src_ts", "rejected", "dup_inside"]
JOURNAL_HEADER_OLD_LEN = 7   # формат до восьмой ревизии — такие строки дополняются
                             # (как и 11-колоночные строки восьмой ревизии)
TS_FMT = "%Y-%m-%dT%H:%M:%SZ"


def source_hash(records):
    """Короткий отпечаток набора серверов источника: sha256, первые 8 символов.

    Считается по отсортированным строкам без названий (всё после '#' срезается)
    и без заголовков: заголовки не попадают в records уже на стадии
    extract_configs, а даты в шапках (BLACK_SS_WEAK_DPI_RUS и другие) не должны
    менять хеш при неизменных серверах. Дубликаты схлопываются: важен набор
    серверов, а не порядок и не количество повторов. Пустой набор — пустой хеш.
    """
    norm = set()
    for line, _parsed in records:
        core = line.split("#", 1)[0].strip()
        if core:
            norm.add(core)
    if not norm:
        return ""
    return hashlib.sha256("\n".join(sorted(norm)).encode("utf-8")).hexdigest()[:8]


def short_source_names(urls):
    """Короткие имена источников для журнала и раздела сводки.

    База — последний сегмент пути без '.txt' (или хост). Коллизии снимаются
    различителем: у гиста — пользователь (два v2ray.txt), у raw.githubusercontent
    — репозиторий (три репо Cepreu54 с одним clean.txt); уникальным именам
    (BLACK_VLESS_RUS, wtpn.pro) различитель не нужен. Имена стабильны, пока не
    меняется список источников; остаточные коллизии снимает суффикс -2.
    """
    parsed = []
    for url in urls:
        parts = urllib.parse.urlsplit(url)
        segs = [urllib.parse.unquote(s) for s in parts.path.split("/") if s]
        if not segs:
            parsed.append((parts.netloc or url, None))
            continue
        base = segs[-1]
        if base.lower().endswith(".txt"):
            base = base[:-4]
        disc = None
        host = (parts.netloc or "").lower()
        if "gist.githubusercontent.com" in host and len(segs) >= 4:
            disc = segs[0]                      # пользователь гиста
        elif "raw.githubusercontent.com" in host and len(segs) >= 3:
            disc = segs[1]                      # репозиторий
        parsed.append((base, disc))
    counts = {}
    for base, _disc in parsed:
        counts[base] = counts.get(base, 0) + 1
    names, seen = [], {}
    for base, disc in parsed:
        name = f"{disc}/{base}" if (counts[base] > 1 and disc) else base
        seen[name] = seen.get(name, 0) + 1
        if seen[name] > 1:
            name = f"{name}-{seen[name]}"
        names.append(name)
    return names


def _journal_parse_ts(text):
    return datetime.datetime.strptime(text, TS_FMT).replace(tzinfo=datetime.timezone.utc)


# Девятая ревизия (I1): дата генерации из шапки источника. Формат igareck:
# «# Date/Time: 2026-11-26 / 09:59 (Moscow)». Поиск — только в первых 2 КБ:
# шапка всегда сверху, а в remark'ах конфигов такой текст исключён.
_SOURCE_TS_RE = re.compile(
    r"#\s*Date/Time:\s*(\d{4}-\d{2}-\d{2})\s*/\s*(\d{1,2}:\d{2})"
    r"(?:\s*\(([^)]*)\))?", re.IGNORECASE)
_SOURCE_TZ_OFFSETS = {"moscow": 3, "msk": 3, "utc": 0, "gmt": 0}


def extract_source_ts(text):
    """Дата генерации списка из шапки источника (I1), ISO 8601 с зоной.

    Отличает «бот автора перестал выпускать списки» от «содержимое просто
    не менялось» — хеш в обоих случаях одинаков, дата в шапке нет.
    Только для источников с такой шапкой (8 файлов igareck из 16) — пусто
    у источников без шапки. Формат шапки может измениться: любые
    расхождения (нет строки, битая дата/время, неизвестная зона) молча
    дают пустую строку, разбор никогда не мешает сборке. Метка без зоны
    считается московской (генератор автора), неизвестная именованная
    зона — не угадываем, пусто.
    """
    if not text:
        return ""
    m = _SOURCE_TS_RE.search(text[:2048])
    if not m:
        return ""
    date_s, time_s, tz = m.group(1), m.group(2), (m.group(3) or "Moscow").strip().lower()
    offset = _SOURCE_TZ_OFFSETS.get(tz)
    if offset is None:
        return ""
    try:
        hh, mm = (int(p) for p in time_s.split(":"))
        dt = datetime.datetime.strptime(date_s, "%Y-%m-%d").replace(
            tzinfo=datetime.timezone(datetime.timedelta(hours=offset)),
            hour=hh, minute=mm)
    except ValueError:
        return ""
    return dt.isoformat()


def _src_ts_to_utc(value):
    """src_ts -> UTC в формате журнала TS_FMT (правка 9.1, T-06).

    extract_source_ts возвращает метку в зоне источника (обычно +03:00);
    журнал хранит все времена в UTC, поэтому src_ts при записи в журнал
    приводится к «...Z». Пустое остаётся пустым; нечитаемое и метка без
    зоны пишутся как есть: зона не угадывается (как в extract_source_ts),
    а мусор сюда попадает только из старых журналов и прямых вызовов.
    """
    if not value:
        return ""
    v = value.strip()
    if v.endswith("Z"):
        return v
    try:
        dt = datetime.datetime.fromisoformat(v)
    except ValueError:
        return v
    if dt.tzinfo is None:
        return v
    return dt.astimezone(datetime.timezone.utc).strftime(TS_FMT)


def _journal_read(path):
    """Читает журнал; возвращает (валидные строки, файл был повреждён).

    Совместимость (девятая ревизия): строки любого СТАРОГО формата (7 колонок
    седьмой ревизии, 11 колонок восьмой) дополняются пустыми колонками до
    текущего заголовка; заголовком считается любая строка, начинающаяся с
    'utc'. Строка длиннее заголовка или с битым временем пропускается
    (damaged), полностью нечитаемый файл даёт пустой журнал.
    """
    rows, damaged = [], 0
    try:
        with open(path, encoding="utf-8", newline="") as f:
            for raw in csv.reader(f):
                if not raw or raw[0] == "utc":
                    continue                    # заголовок (7/11/14 колонок) или пустая строка
                if len(raw) > len(JOURNAL_HEADER):
                    damaged += 1
                    continue
                if len(raw) < len(JOURNAL_HEADER):
                    # 7 колонок (седьмая ревизия) или 11 (восьмая): дополняем пустыми
                    row = raw + [""] * (len(JOURNAL_HEADER) - len(raw))
                else:
                    row = raw
                try:
                    _journal_parse_ts(row[0])
                except ValueError:
                    damaged += 1
                    continue
                rows.append(row)
    except FileNotFoundError:
        return [], 0
    except (OSError, UnicodeDecodeError, csv.Error) as e:
        print(f"WARN журнал {path} не читается ({e}) — начинается заново.", flush=True)
        return [], 1
    return rows, damaged


def _atomic_write_file(path, text):
    """Атомарная запись одного файла (тот же паттерн, что у пары подписок, №8)."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    os.replace(tmp, path)


def journal_update(prefix, names, sources, hashes, contribution, uniq=None,
                   intra=None, path=None, now=None):
    """Дописывает журнал жизни источников; возвращает ключи (group, source).

    Строка на источник появляется, когда изменился хеш или статус, либо
    наступила контрольная точка: раз в сутки строку получает ВЕСЬ режим
    (восьмая ревизия) — иначе in_file у стабильных источников устаревал
    из-за меняющегося дедупа соседей, и сумма вкладов была точна только
    на момент их собственной последней записи. Теперь раз в сутки есть
    согласованный срез всей группы.

    Телеметрия (ревизия 8): http — код ответа либо cache/file; ms —
    длительность загрузки; bytes — размер ответа; uniq — уникальные серверы.
    Девятая ревизия: src_ts — дата генерации из шапки источника (I1),
    при записи приводится к UTC («...Z», правка 9.1); rejected — отклонено
    при разборе; dup_inside — дубли внутри источника
    (I2, параметр intra из run_group). Для ошибочных строк rejected и
    dup_inside неизвестны (пусто), а не нули. Ошибки чтения и записи
    перехватываются (WARN): журнал не должен ронять сборку подписок.
    Пустая переменная STATS_LOG полностью выключает механизм.
    """
    path = STATS_LOG if path is None else path
    if not path:
        return []
    now = now or _utc_now()
    rows, damaged = _journal_read(path)
    last = {}
    for r in rows:
        last[(r[1], r[2])] = r
    uniq = uniq if uniq is not None else [0] * len(names)
    entries, flags, keys = [], [], []
    due_any = False
    for idx, name in enumerate(names):
        keys.append((prefix, name))
        src = sources[idx]
        if src.get("error"):
            status, h, lines, infl = "ERR", "", 0, 0
            nbytes = ""
        else:
            status = "0" if not src["records"] else "ok"
            h, lines, infl = hashes[idx], len(src["records"]), contribution.get(idx, 0)
            nbytes = str(src["bytes"]) if src.get("bytes") is not None else ""
        http = str(src.get("http")) if src.get("http") else ""
        ms = str(src["ms"]) if src.get("ms") is not None else ""
        if src.get("error"):
            # Отказ: причины потерь неизвестны (не нули — строки не разбирались)
            src_ts, rej, dup_in = "", "", ""
        else:
            src_ts = _src_ts_to_utc(str(src.get("src_ts") or ""))
            rej = str(sum(src["rejects"].values()))
            dup_in = str(intra[idx]) if intra is not None else ""
        entries.append([str(lines), h, str(infl), status, http, ms, nbytes,
                        src_ts, rej, dup_in])
        prev = last.get((prefix, name))
        changed = prev is None or prev[4] != h or prev[6] != status
        try:
            due = prev is None or (now - _journal_parse_ts(prev[0])) >= datetime.timedelta(
                hours=STATS_CHECKPOINT_HOURS)
        except ValueError:
            due = True
        flags.append(changed or due)
        due_any = due_any or due
    wanted = range(len(names)) if due_any else [i for i, f in enumerate(flags) if f]
    fresh = [[now.strftime(TS_FMT), prefix, names[i]] + entries[i][:7]
             + [str(uniq[i])] + entries[i][7:]
             for i in wanted]
    if not fresh and not damaged:
        return keys
    try:
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(JOURNAL_HEADER)
        writer.writerows(rows + fresh)
        _atomic_write_file(path, buf.getvalue())
        notes = []
        if damaged:
            notes.append("вылечен")
        if due_any:
            notes.append("суточная контрольная точка: строка каждому источнику")
        note = (", ".join(notes) + ", ") if notes else ""
        print(f"[{prefix}] журнал источников: {note}+{len(fresh)} строк ({path}).", flush=True)
    except Exception as e:
        print(f"WARN [{prefix}] журнал источников не записан: {e}", flush=True)
    return keys


def stale_days_by_key(keys, path=None, now=None):
    """Суток с последней смены хеша по журналу для перечисленных ключей.

    Смена хеша — строка с непустым хешем, отличным от последнего виденного
    непустого хеша того же источника; контрольные точки (тот же хеш)
    счётчик не сбрасывают. Строки с пустым хешем (отказ ERR) пропускаются
    целиком: возврат прежнего хеша после сбоя — не смена содержимого,
    счётчик обязан тикать дальше (правка 9.1, T-04; семантика выровнена
    с недельным отчётом — source_stats, ветка last_change). Ключей без
    записей в журнале быть не должно, но на всякий случай — 0. Сутки —
    дробные, с одним знаком (правка 9.2-5), как days_since_change в отчёте;
    отбор в форматтер — по-прежнему целым порогом, для целого порога
    дробность отбор не меняет (floor(d) >= N равносильно d >= N).
    """
    path = STATS_LOG if path is None else path
    now = now or _utc_now()
    rows, _damaged = _journal_read(path)
    per_key = {}
    for r in rows:
        per_key.setdefault((r[1], r[2]), []).append(r)
    result = {}
    for key in keys:
        rs = per_key.get(key)
        if not rs:
            result[key] = 0
            continue
        anchor = rs[0][0]
        last_seen = None
        for r in rs:
            if r[4] and r[4] != last_seen:
                last_seen = r[4]
                anchor = r[0]
        try:
            # 9.2-5: дробные сутки — как в недельном отчёте; сравнение с целым
            # порогом эквивалентно прежнему floor(.days) >= порог.
            result[key] = max(0.0, round(
                (now - _journal_parse_ts(anchor)).total_seconds() / 86400, 1))
        except ValueError:
            result[key] = 0.0
    return result


def format_stale_section(days_by_key, threshold=None):
    """Раздел сводки «Источники без изменений ≥ N суток» (по журналу).

    Информационный: job от него не краснеет, чтобы стабильные источники не
    засыпали письмами. Показывается всегда, когда журнал включён и есть
    источники, — предсказуемость важнее экономии трёх строк сводки.
    Сутки в таблице — дробные (правка 9.2-5), формат совпадает с колонкой
    «Сут. без изм.» недельного отчёта; порог отбора остаётся целым
    (STATS_STALE_DAYS) и при дробных значениях отбирает те же источники.
    """
    threshold = STATS_STALE_DAYS if threshold is None else threshold
    stale = sorted(
        ((g, n, d) for (g, n), d in days_by_key.items() if d >= threshold),
        key=lambda t: (-t[2], t[0], t[1]))
    out = [f"## Источники без изменений ≥ {threshold} суток", ""]
    if stale:
        out += ["| Группа | Источник | Суток без изменений |", "|---|---|---:|"]
        for g, n, d in stale:
            out.append(f"| {_cell(g)} | {_cell(n)} | {round(d, 1)} |")
    else:
        out.append(f"Нет: хеши всех источников журнала менялись в последние {threshold} суток (или журнал моложе порога).")
    out += ["", f"Порог — переменная STATS_STALE_DAYS (сейчас {threshold}); сутки — дробные, как в недельном отчёте (9.2-5); раздел информационный, на статус запуска не влияет."]
    return "\n".join(out)


def twins_by_hash(group_stats):
    """Группы источников с одинаковым непустым хешем набора серверов.

    Одинаковый набор у двух и более источников режима — «двойники» (восьмая
    ревизия): второй и следующие не приносят ни одного уникального сервера
    (uniq = 0 у всех участников). Ошибочные источники и пустые наборы (хеш "")
    не участвуют. Возвращает [(prefix, hash, [имена...])].
    """
    found = []
    for gs in group_stats:
        n_src = len(gs["sources"])
        names = gs.get("names") or [f"#{i}" for i in range(n_src)]
        hashes = gs.get("hashes") or [""] * n_src
        by_hash = {}
        for idx, src in enumerate(gs["sources"]):
            if src.get("error"):
                continue
            if hashes[idx]:
                by_hash.setdefault(hashes[idx], []).append(names[idx])
        for h in sorted(by_hash):
            if len(by_hash[h]) > 1:
                found.append((gs["prefix"], h, sorted(by_hash[h])))
    return found


def format_twins_section(twins):
    """Раздел сводки о двойниках; пустая строка, если совпадений наборов нет.

    Показывается только когда двойники реально найдены: это аномалия-событие,
    а не постоянный статус. Информационный: решение об удалении дубля — за
    владельцем, автоматика ничего не удаляет и не меняет.
    """
    if not twins:
        return ""
    out = ["## Источники с одинаковым набором серверов", "",
           "Одинаковый хеш — серверные наборы совпадают: второй и следующие в строке",
           "не приносят ни одного уникального сервера (Уник = 0 у всех участников).",
           "", "| Группа | Хеш | Источники |", "|---|---|---|"]
    for g, h, names in twins:
        out.append(f"| {_cell(g)} | `{h}` | {_cell(', '.join(names))} |")
    out += ["", "Раздел информационный: на статус запуска не влияет; решение об объединении"
              " или удалении дубля — за владельцем."]
    return "\n".join(out)


def journal_gap_note(path=None, now=None):
    """Примечание о паузе в журнале (восьмая ревизия), пустая строка если всё в порядке.

    Последняя запись журнала старше STATS_GAP_WARN_HOURS (5 ч при cron каждые
    3 ч) — похоже, автозапуски пропускались (GitHub откладывает и отменяет
    cron при высокой загрузке) или журнал был выключен. Примечание
    информационное: на статус запуска не влияет. Так, случай 25.11 (пропущенный
    автозапуск 15:20) подсветился бы в ближайшей сводке сам.
    """
    path = STATS_LOG if path is None else path
    if not path:
        return ""
    now = now or _utc_now()
    rows, _damaged = _journal_read(path)
    if not rows:
        return ""
    try:
        last = max(_journal_parse_ts(r[0]) for r in rows)
    except ValueError:
        return ""
    hours = (now - last).total_seconds() / 3600
    if hours < STATS_GAP_WARN_HOURS:
        return ""
    return (f"Примечание: последняя запись журнала была {hours:.1f} ч назад "
            f"(порог {STATS_GAP_WARN_HOURS} ч). Возможно, автозапуски пропускались "
            "или журнал был выключен; данные источников при этом не терялись.")


MIRROR_STALE_DAYS = _env_int("MIRROR_STALE_DAYS", 7)
MIRROR_STATUS_NAME = "status.json"   # лежит рядом с кешами; пишет update_cache_status()


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc)


def mirror_report(urls):
    """Возраст локальных зеркал (file://), на которые ссылаются источники.

    Время берётся из status.json рядом с зеркалами, а не из mtime: после
    git checkout mtime всех файлов равен времени checkout и о свежести ничего не говорит.
    Возвращает список строк-словарей; пусто, если file:-источников нет.
    """
    rows, statuses = [], {}
    for url in urls:
        if url in CACHE_PATHS:
            path = os.path.abspath(CACHE_PATHS[url])
        elif url.startswith("file://"):
            path = urllib.request.url2pathname(urllib.parse.urlparse(url).path)
        else:
            continue
        directory, name = os.path.dirname(path), os.path.basename(path)
        if directory not in statuses:
            try:
                with open(os.path.join(directory, MIRROR_STATUS_NAME), encoding="utf-8") as f:
                    statuses[directory] = json.load(f)
            except (OSError, ValueError):
                statuses[directory] = {}
        entry = statuses[directory].get(name) if isinstance(statuses[directory], dict) else None
        lines = _file_line_count(path)
        row = {"name": name, "lines": lines, "updated": None, "age_days": None}
        if not os.path.exists(path):
            row["status"] = "WARN: файла нет"
        else:
            try:
                updated = datetime.datetime.strptime(
                    entry["updated"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
                row["updated"] = entry["updated"]
                row["age_days"] = (_utc_now() - updated).total_seconds() / 86400
                row["status"] = ("ok" if row["age_days"] <= MIRROR_STALE_DAYS
                                 else f"WARN: старше {MIRROR_STALE_DAYS} сут.")
            except (TypeError, KeyError, ValueError):
                row["status"] = "WARN: дата обновления неизвестна"
        rows.append(row)
    return rows


def format_mirror_section(rows):
    if not rows:
        return ""
    out = ["## Кеш источников и локальные зеркала", "",
           "| Зеркало | Строк | Обновлено (UTC) | Возраст, сут. | Статус |",
           "|---|---:|---|---:|---|"]
    for r in rows:
        age = f"{r['age_days']:.1f}" if r["age_days"] is not None else "—"
        out.append(f"| {_cell(r['name'])} | {r['lines']} | {r['updated'] or '—'} | {age} | {r['status']} |")
    out.append("")
    return "\n".join(out)


def write_summary(md_text):
    """Сводка — в лог и (если задан) в файл $GITHUB_STEP_SUMMARY."""
    print(md_text, flush=True)
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(md_text if md_text.endswith("\n") else md_text + "\n")
    except OSError as e:
        print(f"WARN не удалось записать $GITHUB_STEP_SUMMARY: {e}", flush=True)


# ---------- 4. Точка входа ----------

def build_parser():
    parser = argparse.ArgumentParser(description="VPN Subscription Aggregator")
    parser.add_argument(
        "--mode",
        choices=["trusted", "cepreu54", "checked", "whitelist", "all"],
        default="all",
        help="Режим сборки: trusted (Igareck), cepreu54 (Cepreu54), checked (прямой сбор), "
             "whitelist (подписка под «белые списки» из собранных пулов), all (все)",
    )
    parser.add_argument(
        "--allow-shrink",
        action="store_true",
        help="Разрешить запись при деградации (результат ниже порога группы: "
             "15%% igareck, 50%% остальные); "
             "для закономерных сокращений (источник удалён навсегда)",
    )
    return parser


def main():
    args = build_parser().parse_args()
    # №1: общий дедлайн сбора привязан к старту процесса (один на все источники).
    _process_deadline()

    if not os.path.exists(SOURCES_FILE):
        print(f"Файл {SOURCES_FILE} не найден!", flush=True)
        raise SystemExit(1)

    trusted_urls, cepreu54_urls, check_urls = load_sources(SOURCES_FILE)

    # Примечание о паузе снимается ДО обновлений журнала (восьмая ревизия):
    # после записи строк этого запуска «последняя запись» всегда свежая,
    # и детектор пропущенных автозапусков молчал бы всегда.
    gap_note = journal_gap_note()

    # Режимы независимы: авария одного (упавшие источники, пустой результат,
    # деградация) не блокирует сборку остальных. Job краснеет, если упал хотя бы один.
    failures = []
    group_stats = []
    journal_keys = []   # (group, source), у которых журнал знает текущее состояние

    if args.mode in ("trusted", "all"):
        try:
            stats = run_group(trusted_urls, "IGARECK/TRUSTED", "igareck", dedup=True,
                              allow_shrink=args.allow_shrink, also_xhttp=True,
                              shrink_ratio=SHRINK_RATIO_IGARECK, journal_keys=journal_keys)
            if stats:
                group_stats.append(stats)
        except AggregationError as e:
            print(f"ERROR {e}", flush=True)
            failures.append("trusted")

    if args.mode in ("cepreu54", "all"):
        try:
            stats = run_group(cepreu54_urls, "CEPREU54", "cepreu54", dedup=True,
                              allow_shrink=args.allow_shrink, also_xhttp=True,
                              shrink_ratio=SHRINK_RATIO_CEPREU, journal_keys=journal_keys)
            if stats:
                group_stats.append(stats)
        except AggregationError as e:
            print(f"ERROR {e}", flush=True)
            failures.append("cepreu54")

    if args.mode in ("checked", "all"):
        try:
            stats = run_group(check_urls, "CHECKED", "checked", dedup=True,
                              allow_shrink=args.allow_shrink, journal_keys=journal_keys)
            if stats:
                group_stats.append(stats)
        except AggregationError as e:
            print(f"ERROR {e}", flush=True)
            failures.append("checked")

    # 9.4: подписка под «белые списки» — из уже собранных пулов igareck/cepreu54.
    # Отдельный блок сводки: статистика фильтра не совместима с форматом run_group.
    wl_section = ""
    if args.mode in ("whitelist", "all"):
        try:
            wl_stats = run_whitelist(allow_shrink=args.allow_shrink)
            if wl_stats:
                wl_section = format_whitelist_section(wl_stats)
        except AggregationError as e:
            print(f"ERROR {e}", flush=True)
            failures.append("whitelist")

    if group_stats or wl_section:
        if group_stats:
            mirrors = format_mirror_section(
                mirror_report(trusted_urls + cepreu54_urls + check_urls))
            summary = format_summary(group_stats)
            twins_md = format_twins_section(twins_by_hash(group_stats))
            if twins_md:
                summary += "\n" + twins_md
            if STATS_LOG and journal_keys:
                summary += "\n" + format_stale_section(stale_days_by_key(journal_keys))
                if gap_note:
                    summary += "\n" + gap_note
            if wl_section:
                summary += "\n" + wl_section
            write_summary(summary + (("\n" + mirrors) if mirrors else ""))
        else:
            # только режим whitelist: сводка из его блока, без секций групп
            write_summary(wl_section)

    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
