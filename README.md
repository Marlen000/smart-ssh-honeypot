# Умный SSH-honeypot с ML-анализом поведения атакующих

Ловушка **Cowrie** (легенда — сервер резервного копирования БД `db-backup-02`) собирает сессии атакующих,
парсер складывает их в **PostgreSQL**, ML-пайплайн группирует сессии по поведению, сопоставляет с
**MITRE ATT&CK**, а **LLM-модуль** отвечает на незнакомые Cowrie команды. A/B-эксперимент проверяет,
удерживает ли LLM атакующих дольше. Всё сводится на **дашборде Streamlit** (6 панелей).

| Студент | Зона ответственности | Код |
|---|---|---|
| **А — Zhuban Marlen** | VPS и изоляция, Cowrie в Docker (легенда, загрузки без запуска, Telegram-watchdog), парсер → PostgreSQL, нормализация `<IP> <URL> <HASH> <KEY>`, анонимизированный экспорт CSV/Parquet, дашборд | `cowrie/` `infra/` `db/` `pipeline/` `dashboard/` |
| **Б — Asar Abunasir** | LLM-модуль (память сессии, кэш Redis, таймаут 2 с, защита от prompt injection), A/B 50/50, словарь ATT&CK + LLM-разметка + оценка, ML (TF-IDF, sentence-transformers, HDBSCAN vs K-Means, UMAP, BERTopic, Mann–Whitney U) | `llm_responder/` `mitre/` `ml/` |
| Вместе | интеграция LLM в Cowrie (`cowrie/plugins/llmhook.py`), ручная разметка 100 сессий, отчёт | `data/labels/` |

## Быстрый старт

```bash
cp .env.example .env          # поменяйте пароли/соли; MOCK_DATA=true — демо-данные
docker compose up -d --build  # первый запуск ~10–15 мин (сборка ML-образа, загрузка модели Ollama)
```

* Дашборд: http://localhost:8501 (на VPS: `ssh -L 8501:127.0.0.1:8501 -p 22222 user@vps`)
* **Дашборд без базы и Docker:** `pip install -r requirements-app.txt` и `streamlit run dashboard/app.py`.
  Если PostgreSQL недоступен, дашборд за ~3 с переходит в офлайн-режим: берёт снимок
  `data/sessions_anonymized.parquet` + `data/dashboard_snapshot/`, а если его нет — сам строит демо-таблицы
  из синтетических логов (около минуты при первом запуске, дальше из кэша). Снимок реальной базы перед
  удалением сервера: `python -m dashboard.offline --from-db`. Принудительно офлайн: `DASHBOARD_OFFLINE=1`.
* Ловушка: `ssh root@localhost -p 2222` (любой пароль, кроме самых популярных)
* Через ~2–3 мин после старта `ml` построит кластеры и A/B-статистику (`docker compose logs -f ml`).

Ручных шагов нет: `postgres` применяет `db/init.sql`, `ollama-init` скачивает модель, `mock-data`
генерирует 650 сессий, `parser` загружает их, `ml` запускает анализ, когда сессий ≥ `ML_MIN_SESSIONS`.

### Боевой запуск на VPS (Ubuntu 22.04/24.04, 2 vCPU, 4 ГБ)
```bash
sudo ADMIN_SSH_PORT=22222 bash infra/setup_vps.sh   # sshd → 22222 только по ключу, ufw, DOCKER-USER egress
# в .env: HONEYPOT_PORT=22, MOCK_DATA=false, TELEGRAM_BOT_TOKEN/CHAT_ID, GEOIP_DB_PATH
docker compose up -d --build
```
GeoLite2: положите `GeoLite2-City.mmdb` в `data/geoip/` (бесплатная учётка MaxMind). Без неё страна = `Unknown`.

## Архитектура

```
 attacker ──22──► cowrie (172.30.0.10, egress-guard: исходящие только в honeynet)
                    │ unknown cmd & group B ──HTTP──► llm-responder ──► ollama / Claude API
                    │                                    └── redis (память сессии, кэш)
                    ▼ cowrie.json (volume)
                 parser (≤ 1 ч) ──► postgres ◄── ml (ATT&CK, кластеры, A/B) ◄── dashboard
                    └── экспорт CSV/Parquet, AES-архив загрузок        watchdog ──► Telegram
```

| Сервис | Описание |
|---|---|
| `cowrie` | официальный образ + `etc/cowrie.cfg` (hostname, Ubuntu 22.04 баннер, ядро 5.15, без форвардинга), `userdb.txt`, файлы легенды (`/opt/backup/db_backup.sh`, `/root/.pgpass`, `/root/.aws/credentials`, дампы в `/var/backups/postgres`, cron, история). `cap_drop: ALL`, `mem_limit` |
| `egress-guard` | iptables в сетевом namespace Cowrie: разрешены только ответы и внутренняя сеть. На VPS дублируется правилом `DOCKER-USER` |
| `llm-responder` | FastAPI `/respond`, `/classify`, `/stats`; провайдеры `ollama` (по умолчанию `qwen2.5:0.5b`), `anthropic`, `rule` (офлайн-шаблоны и fallback) |
| `parser` | инкрементный (offset по файлу, ротация), дедупликация событий, пересборка затронутых сессий, гео, HMAC-анонимизация IP, экспорт, карантин файлов |
| `watchdog` | Telegram, если `cowrie.json` не обновлялся > 6 ч или порт не отвечает; сообщение о восстановлении |
| `ml` | раз в `ML_INTERVAL_HOURS`: разметка ATT&CK → кластеризация → UMAP/BERTopic → A/B → оценка разметки |

## Модули

**Нормализация** (`common/normalize.py`): ключи SSH/PEM и base64 → `<KEY>`, URL (в т.ч. без схемы, `stratum+tcp://`) → `<URL>`, MD5/SHA1/SHA256/SHA512 → `<HASH>`, IPv4/IPv6 (+порт) → `<IP>`.

**LLM-модуль** (`llm_responder/`, `cowrie/plugins/llmhook.py`)
* Хук подменяет `HoneyPotBaseProtocol.getCommand`: если Cowrie не знает команду и сессия в группе **B** → запрос в LLM; группа **A** — стандартное `command not found`.
* Группа = `sha256(AB_SALT:session_id) mod 2` — детерминированно 50/50, парсер вычисляет ту же функцию.
* Память сессии: последние 20 команд и созданные файлы в Redis; файлы, о которых сообщила модель, создаются в фейковой ФС Cowrie → видны в `ls`.
* Кэш частых команд без состояния (TTL 24 ч), таймаут модели 1.8 с, при превышении — офлайн-шаблон (задержка ≤ 2 с).
* Prompt injection: фильтр входа (EN/RU паттерны) → ответ как bash; ввод передаётся как данные в `<command>`; фильтр выхода (фразы ассистента, markdown, упоминания моделей) → fallback. LLM ничего не исполняет.

**ATT&CK** (`mitre/`): словарь из **28 техник** (`rules.py`), авторизация → T1078/T1110.001, непокрытые правилами команды → LLM `/classify` (кэш в `command_llm_labels`). `fetch_stix.py` сверяет ID с официальным STIX-бандлом. `sample_for_labeling.py` — выборка 100 сессий (seed 42), `evaluate.py` — Cohen's kappa и precision/recall.

**ML** (`ml/run_analysis.py`, `random_state=42`): TF-IDF (1–2-граммы → SVD 50) и all-MiniLM-L6-v2 (→ PCA 30), плюс 8 числовых признаков; K-Means (k по silhouette, 3–15) и HDBSCAN; сравнение по silhouette и Davies–Bouldin; лучшая конфигурация — по silhouette × (1 − доля шума); UMAP 2D; названия кластеров — BERTopic (c-TF-IDF по именам программ); A/B — Mann–Whitney U (длительность, число команд) и точный тест Фишера (доля прерванных после проверочных команд), α = 0.05.

## Результаты на демо-данных (`MOCK_DATA=true`)

> Синтетические данные (`scripts/generate_mock_cowrie.py`): 900 сессий, из них 650 со входом, 7 типов поведения, 21 день. Цифры показывают, что пайплайн работает, и **не являются результатом исследования**: эффект LLM заложен в генератор. Реальные выводы — только по реальным данным.

| Представление | Алгоритм | Кластеров | Шум | Silhouette ↑ | Davies–Bouldin ↓ |
|---|---|---|---|---|---|
| TF-IDF | K-Means | 15 | 0 % | 0.146 | 2.52 |
| TF-IDF | HDBSCAN | 11 | 32 % | 0.230 | 1.47 |
| SBERT | K-Means | 15 | 0 % | 0.202 | 1.92 |
| **SBERT** | **HDBSCAN** | 18 | 27 % | **0.353** | **1.22** |

| Разметка ATT&CK (100 сессий) | Значение |
|---|---|
| Cohen's kappa разметчиков (macro / pooled) | 0.873 / 0.919 |
| Precision / Recall / F1 (micro) | 0.963 / 0.893 / 0.927 |
| Покрытие уникальных команд правилами | 94 % |

| A/B (A = 337, B = 313) | A | B | p |
|---|---|---|---|
| Медиана длительности, с | 16.2 | 39.5 | 1.3·10⁻²² |
| Медиана числа команд | 6 | 6 | 0.22 (н.з.) |
| Доля прерванных после проверки | 15.1 % | 7.7 % | 0.003 |

Артефакты: `reports/` (PNG-графики, `clustering_metrics.csv`, `ab_results.csv`, `attack_eval.json`, `ml_summary.json`), `data/export/` (анонимизированный датасет + `DATASET.md`).

## Полезные команды

```bash
docker compose run --rm ml python -m ml.run_analysis --all      # пересчитать всё
docker compose run --rm ml python -m mitre.sample_for_labeling   # шаблон ручной разметки
docker compose run --rm ml python -m mitre.fetch_stix            # проверить ID техник по STIX
docker compose run --rm parser python -m pytest -q tests         # тесты
curl -s localhost:8501                                           # дашборд
docker compose exec llm-responder python -c "import urllib.request,json;print(urllib.request.urlopen('http://localhost:8000/stats').read().decode())"
```
Переход на реальные данные: `MOCK_DATA=false`, затем `rm -rf data/mock data/labels/manual_labels.csv` и
`docker compose down -v && docker compose up -d` (сбрасывает БД).

## Безопасность и этика (раздел 6 ТЗ)

- [x] Отдельный VPS, админский SSH на нестандартном порту, только по ключу (`infra/setup_vps.sh`)
- [x] Исходящий трафик ловушки заблокирован: `egress-guard` + `DOCKER-USER`; форвардинг SSH выключен
- [x] LLM только генерирует текст; ответы фильтруются; ничего не исполняется
- [x] Загрузки атакующих не запускаются, перемещаются в AES-zip с паролем, в БД — только SHA-256 и ссылка VirusTotal (поиск по хэшу)
- [x] Секреты только в `.env`; `data/` и `reports/` не коммитятся; IP в экспорте и на дашборде анонимизированы (HMAC), сырые логи не публикуются
- [x] Никаких ответных действий против атакующих
- [ ] До запуска: проверить правила хостинга и требования университета; после защиты удалить сервер и `data/quarantine/`

## Ограничения
* Хук LLM использует внутренние API Cowrie (`getCommand`, `initFileSystem`); при смене версии образа проверьте `docker compose logs cowrie | grep llmhook`. Если что-то не так, хук отключается сам, и ловушка продолжает работать как обычный Cowrie.
* `egress-guard` теряет правила при пересоздании контейнера Cowrie (основная защита — `DOCKER-USER` на хосте).
* `qwen2.5:0.5b` на CPU укладывается в 2 с только для коротких ответов; при таймауте работает fallback. Для качества используйте `LLM_PROVIDER=anthropic` (по умолчанию `claude-opus-5-5`, effort `low`; задержку проверяйте через `/stats`).
