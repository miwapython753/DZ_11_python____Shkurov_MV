# Автоматизированный мониторинг и реагирование на угрозы

Инструмент на Python для автоматизированного анализа сетевых событий: собирает индикаторы из лога формата Suricata, проверяет их через внешние API, имитирует блокировку вредоносных IP и формирует отчёт с графиком.

---

## Краткое описание

Скрипт `main.py` читает лог `trafic.json` (JSON Lines формата Suricata EVE), извлекает уникальные публичные IP-адреса (в лог намеренно добавлены IP-адреса, имеющие индикаторы «компрометации») и SHA256-хеши файлов (для имитации «вредоносности» добавлены хеши, проходящие по базам ВПО), проверяет IP в двух источниках (AbuseIPDB — реальный API, VirusTotal — детерминированная заглушка; хотелось создать максимальную реалистичность, но, учитывая сложную геополитическую обстановку, ресурсов, с которыми можно взаимодействовать в рамках «свободного» интернета, крайне мало) и хеши в MalwareBazaar (подход аналогичный — добавлены хеши реальных файлов с индикатором ВПО).

При превышении порога `VT malicious >= 2` скрипт имитирует блокировку через `iptables -A INPUT -s <ip> -j DROP`.

Все результаты сохраняются в `report.json`, а корреляция двух источников по каждому IP визуализируется в `reports/threats.png`.

---

## Источники данных

| Источник | Назначение | Тип |
|---|---|---|
| Лог Suricata-формата (`trafic.json`) | события `fileinfo` | имитация |
| VirusTotal | проверка IP | заглушка (`VT_USE_STUB = True`) |
| AbuseIPDB | проверка IP (score 0–100) | реальный API |
| MalwareBazaar (abuse.ch) | проверка SHA256 | реальный API |

---

## Запуск

```bash
pip install -r requirements.txt
python main.py
```

### `requirements.txt`

```txt
requests>=2.31
pandas>=2.0
matplotlib>=3.7
numpy>=1.24
```

---

## Артефакты

| Файл | Что внутри |
|---|---|
| `report.json` | отчёт: `abuseipdb`, `virustotal`, `malwarebazaar`, `blocked_ips`, `summary` |
| `reports/threats.png` | двойная диаграмма: AbuseIPDB score + VirusTotal malicious |

---

## Структура кода

- **Блок 0** — конфигурация и импорты
- **Блок 1** — сбор данных (`load_traffic_df`, `extract_public_ips_from_traffic`, `extract_hashes_from_traffic`)
- **Блок 2** — проверка через API (`check_abuseipdb`, `check_virustotal`, `check_malwarebazaar`)
- **Блок 3** — реагирование (`simulate_block`)
- **Блок 4** — отчёт и визуализация (`save_report`, `plot_threats`)
- **Блок 5** — оркестрация (`main`)

---

## Реагирование

При `VT malicious >= 2` печатается:

```
[BLOCK] Имитация блокировки: iptables -A INPUT -s <ip> -j DROP
```

Команда не выполняется в системе — только выводится в консоль и сохраняется в `report.json → blocked_ips[]`.

---

## Переключение на реальный VirusTotal

В `main.py` имеется возможность реального взаимодействия с VT_API (требуется ключ и изменение геолокации):

```python
VT_API_KEY = "ваш_64-символьный_ключ"
VT_USE_STUB = False
```

---

## Описание работы по блокам

### Блок 0. Конфигурация и импорты

Все ключи, URL и пороги вынесены в константы в начале файла. Главный переключатель — `VT_USE_STUB` (заглушка / реальный запрос). Пути к артефактам — `REPORT_PATH`, `CHART_PATH`.

### Блок 1. Сбор данных

- `load_traffic_df(filepath)` — читает JSON Lines через `pd.read_json(filepath, lines=True)`. Обрабатывает `FileNotFoundError` и `ValueError`.
- `extract_public_ips_from_traffic` — берёт колонки `src_ip` и `dest_ip`, оставляет только `is_global == True` (публичные), сортирует.
- `extract_hashes_from_traffic` — проходит по колонке `fileinfo`, извлекает `sha256` для дальнейшего анализа.

### Блок 2. Проверка через API

- `check_abuseipdb(ip)` — GET-запрос, возвращает `score`, `reports`, `country`, `isp`, `is_tor`, `is_whitelisted`.
- `check_virustotal(ip)` — детерминированная заглушка через MD5-хеш IP как seed (одинаковый IP даёт одинаковый ответ). При `VT_USE_STUB = False` — реальный запрос с `x-apikey`.
- `check_malwarebazaar(sha256)` — POST-запрос, возвращает `status` (`malicious` / `not_found`) и поля образца.

Все три функции возвращают либо полезные поля, либо `{"error": "..."}` — единый контракт.

### Блок 3. Реагирование

`simulate_block(ip)` — формирует команду `iptables -A INPUT -s {ip} -j DROP`, печатает её и возвращает словарь для `report["blocked_ips"]`.

### Блок 4. Отчёт и визуализация

- `save_report` — сериализует `report` в JSON (`ensure_ascii=False`, `indent=2`).
- `plot_threats` — собирает данные через `pd.merge` (outer join по `ip`), строит сдвоенную диаграмму:
  - **левая ось:** AbuseIPDB score, цвет столбцов по риску (красный ≥ 50, оранжевый 25–49, зелёный < 25), пунктир на 50;
  - **правая ось:** VT malicious, подписи значений над столбцами.

`pandas` используется при подготовке данных графика.

### Блок 5. Оркестрация

`main()` связывает все блоки: `extract` → `check` (AbuseIPDB) → `check` (VT) → `block` при превышении порога → `check` (MalwareBazaar) → `summary` → `save_report` → `plot_threats`.

---

## Проверка соответствия заданию

| Критерий | Реализация |
|---|---|
| 2+ источника данных | AbuseIPDB + VirusTotal + MalwareBazaar + лог Suricata-формата |
| Скрипт выполняется и выводит результат | `main()` — полный цикл |
| Реагирование | `simulate_block` |
| Отчёт `.json` | `report.json` |
| График `.png` | `reports/threats.png` |
| `pandas` используется | в Блоках 1 и 4 |
| Описание работы | `README.md` |

---

## Примечания (принятые допущения)

- Заглушка VT детерминированная — один IP всегда даёт одинаковые `malicious/suspicious/harmless`. Для единообразия при проверке (скриншотов и демонстрации).
- Ключи AbuseIPDB и MalwareBazaar реальные, работают без VPN (прятать намеренно не стал).
- Приватные IP (`192.168.x.x`, `10.x.x.x`) из лога отфильтровываются.
