# CLAUDE.md — Smart SSH Honeypot with ML analysis

Учебный проект (3 недели, 2 студента): SSH-ловушка Cowrie → PostgreSQL → ML-анализ
поведения атакующих, разметка MITRE ATT&CK, LLM-модуль ответов и A/B-эксперимент.

## Команда и зоны ответственности
- **Студент А — Zhuban Marlen**: `cowrie/`, `infra/`, `db/init.sql`, `pipeline/`
  (парсер, нормализация, гео, экспорт, карантин, watchdog), `dashboard/`.
- **Студент Б — Asar Abunasir**: `llm_responder/`, `cowrie/plugins/llmhook.py` (интеграция вместе),
  `mitre/`, `ml/`.
- Общее: `common/`, `scripts/`, `tests/`, отчёт, ручная разметка `data/labels/`.

## Архитектура (docker compose)
| Сервис | Что делает |
|---|---|
| `cowrie` | Ловушка (легенда `db-backup-02`), JSON-логи, загрузки без запуска, хук LLM для группы B |
| `egress-guard` | iptables в netns Cowrie: исходящий трафик только во внутреннюю сеть `honeynet` |
| `llm-responder` | FastAPI: ответы на незнакомые команды, память сессии и кэш в Redis, таймаут 2 с, анти-prompt-injection |
| `ollama` + `ollama-init` | Локальная лёгкая модель (по умолчанию `qwen2.5:0.5b`) |
| `postgres`, `redis` | Хранилище и кэш |
| `mock-data` | (если `MOCK_DATA=true`) генерирует 650 сессий + 100 размеченных примеров |
| `parser` | Инкрементный парсер `cowrie.json*` → PostgreSQL, раз в `PARSER_INTERVAL_SEC`, экспорт CSV/Parquet, карантин файлов |
| `watchdog` | Telegram-уведомление, если логи не пишутся > 6 ч |
| `ml` | Разметка ATT&CK, оценка точности, кластеризация, UMAP, BERTopic, A/B-тест |
| `dashboard` | Streamlit, 6 панелей, http://localhost:8501 |

## Правила для кода
- Python 3.11, версии зафиксированы в `requirements*.txt`; `random_state=42` везде.
- Секреты только в `.env` (в git — `.env.example`). Сырые логи и реальные IP не коммитим (`data/` в `.gitignore`).
- Нормализация команд — единственный источник: `common/normalize.py` (токены `<IP> <URL> <HASH> <KEY>`).
- A/B-группа — детерминированная функция `common/ab.py::assign_group` (её копия в `cowrie/plugins/llmhook.py` должна совпадать).
- LLM только генерирует текст, ничего не исполняет. Загруженные файлы никогда не запускаются.
- Схема БД — `db/init.sql` (идемпотентная, применяется и парсером при старте).

## Полезные команды
```bash
docker compose up -d --build                 # весь стек
docker compose logs -f parser ml             # следить за пайплайном
docker compose run --rm ml python -m ml.run_analysis --all   # перезапустить анализ
python -m pytest -q                          # тесты нормализации и защиты
```
