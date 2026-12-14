import json                          
import ipaddress                     # Модуль для валидации IP и проверки публичности адреса
import requests                      
import hashlib                       # Модуль для детерминированной генерации «ответов» заглушки VT
import os                            # Модуль для работы с файловой системой (создание папки reports/)
import pandas as pd                  
from datetime import datetime        
from typing import Dict, Any, List   

# --- Конфигурация ключей ---
ABUSEIPDB_API_KEY = "66c8462a38b9cfc1523015fccf914f90b9a02a82af3e7dd150e8ee14b356bc8a32d3dc59af7de454"
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
MALWAREBAZAAR_AUTH_KEY = "e036cb4f064f219fec36a05cf72a20b67f2aea89b4c84d37"
MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"

# --- VirusTotal (заглушка) ---
VT_API_KEY = None                    # Ключ VT; None → используется заглушка
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
VT_USE_STUB = True                   # True → имитация; False → реальный запрос
VT_MALICIOUS_THRESHOLD = 2           # Порог: сколько движков должны пометить IP

# --- Артефакты ---
REPORT_PATH = "report.json"                    # JSON-отчёт
CHART_PATH = "reports/threats.png"             # График .png


# ==================== ЧАСТЬ 1: СБОР ДАННЫХ ====================

def load_traffic_df(filepath: str) -> pd.DataFrame:
    """Загружаем trafic.json (JSON Lines) в pandas.DataFrame."""
    try:
        df = pd.read_json(filepath, lines=True)          # read_json с lines=True понимает JSON Lines
        return df
    except FileNotFoundError:                            # Если файла нет
        print(f"Файл {filepath} не найден.")
        return pd.DataFrame()                            # Возвращаем пустой DataFrame
    except ValueError as e:                              # Если JSON битый
        print(f"Не удалось разобрать {filepath}: {e}")
        return pd.DataFrame()


def extract_public_ips_from_traffic(filepath: str) -> List[str]:
    """Извлекаем уникальные публичные IP из trafic.json (через pandas)."""
    df = load_traffic_df(filepath)
    if df.empty:
        return []
    public_ips = set()
    for field in ("src_ip", "dest_ip"):                  # Проверяем оба поля
        if field not in df.columns:                      # Пропускаем, если колонки нет
            continue
        for ip_str in df[field].dropna().unique():       # Уникальные значения без NaN
            try:
                if ipaddress.ip_address(ip_str).is_global:  # Только публичные
                    public_ips.add(ip_str)
            except ValueError:                           # Невалидный IP — пропускаем
                pass
    return sorted(public_ips)


def extract_hashes_from_traffic(filepath: str, hash_type: str = "sha256") -> List[str]:
    """Извлекаем уникальные хеши из поля fileinfo (через pandas)."""
    df = load_traffic_df(filepath)
    if df.empty or "fileinfo" not in df.columns:
        return []
    hashes = set()
    for fi in df["fileinfo"].dropna():                   # Проходим по непустым fileinfo
        if isinstance(fi, dict) and fi.get(hash_type):   # Берём только словари с нужным полем
            hashes.add(fi[hash_type])
    return sorted(hashes)


def check_abuseipdb(ip: str, max_age_days: int = 90) -> Dict[str, Any]:
    """Проверяет IP через AbuseIPDB."""
    headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": max_age_days}
    try:
        response = requests.get(ABUSEIPDB_URL, headers=headers, params=params, timeout=15)
        if response.status_code == 401:
            return {"error": "AbuseIPDB: 401 Unauthorized (неверный ключ)."}
        if response.status_code == 429:
            return {"error": "AbuseIPDB: 429 Too Many Requests (лимит исчерпан)."}
        response.raise_for_status()
        data = response.json().get("data", {})
        return {
            "score": data.get("abuseConfidenceScore"),
            "total_reports": data.get("totalReports"),
            "country": data.get("countryCode"),
            "isp": data.get("isp"),
            "is_tor": data.get("isTor"),
            "is_whitelisted": data.get("isWhitelisted"),
            "usage_type": data.get("usageType"),
        }
    except requests.exceptions.RequestException as e:
        return {"error": f"Ошибка запроса к AbuseIPDB: {e}"}
    except (KeyError, ValueError) as e:
        return {"error": f"Неожиданный формат ответа AbuseIPDB: {e}"}


def check_virustotal(ip: str, use_stub: bool = VT_USE_STUB) -> Dict[str, Any]:
    """Проверяем IP через VirusTotal. По умолчанию — детерминированная заглушка."""
    if use_stub:
        seed = int(hashlib.md5(ip.encode()).hexdigest(), 16)
        malicious  = seed % 6
        suspicious = (seed >> 4) % 4
        harmless   = 60 + (seed >> 8) % 20
        undetected = 5  + (seed >> 12) % 10
        reputation = (seed >> 16) % 200 - 100
        countries  = ["RU", "US", "DE", "NL", "CN", "FR", "BR", "IN"]
        owners     = ["Hetzner", "DigitalOcean", "OVH", "Amazon", "Google LLC", "Selectel"]
        return {
            "is_stub": True,
            "ip": ip,
            "last_analysis_stats": {
                "malicious":  malicious,
                "suspicious": suspicious,
                "harmless":   harmless,
                "undetected": undetected,
            },
            "reputation": reputation,
            "country":  countries[seed % len(countries)],
            "as_owner": owners[(seed >> 3) % len(owners)],
        }

    if not VT_API_KEY:
        return {"error": "VirusTotal: VT_API_KEY не задан, а заглушка отключена."}
    headers = {"x-apikey": VT_API_KEY, "Accept": "application/json"}
    try:
        response = requests.get(VT_URL.format(ip=ip), headers=headers, timeout=15)
        if response.status_code == 401:
            return {"error": "VirusTotal: 401 Unauthorized (неверный ключ)."}
        if response.status_code == 429:
            return {"error": "VirusTotal: 429 Too Many Requests (лимит исчерпан)."}
        response.raise_for_status()
        attrs = response.json().get("data", {}).get("attributes", {})
        return {
            "is_stub": False,
            "ip": ip,
            "last_analysis_stats": attrs.get("last_analysis_stats", {}),
            "reputation": attrs.get("reputation"),
            "country": attrs.get("country"),
            "as_owner": attrs.get("as_owner"),
        }
    except requests.exceptions.RequestException as e:
        return {"error": f"Ошибка запроса к VirusTotal: {e}"}
    except (KeyError, ValueError) as e:
        return {"error": f"Неожиданный формат ответа VirusTotal: {e}"}


def check_malwarebazaar(sha256: str) -> Dict[str, Any]:
    """Проверяет SHA256 в MalwareBazaar (abuse.ch)."""
    headers = {"Auth-Key": MALWAREBAZAAR_AUTH_KEY}
    data = {"query": "get_info", "hash": sha256}
    try:
        response = requests.post(MALWAREBAZAAR_URL, headers=headers, data=data, timeout=15)
        if response.status_code == 401:
            return {"error": "MalwareBazaar: 401 (неверный Auth-Key)."}
        response.raise_for_status()
        result = response.json()
        status = result.get("query_status")
        if status == "hash_not_found":
            return {"status": "not_found"}
        if status == "illegal_hash":
            return {"error": "MalwareBazaar: illegal_hash (проверьте формат SHA256)."}
        if status != "ok":
            return {"error": f"MalwareBazaar: неожиданный статус {status}"}
        samples = result.get("data", [])
        if not samples:
            return {"status": "not_found"}
        sample = samples[0]
        return {
            "status": "malicious",
            "signature": sample.get("signature"),
            "file_type": sample.get("file_type"),
            "tags": sample.get("tags") or [],
            "first_seen": sample.get("first_seen"),
            "reporter": sample.get("reporter"),
        }
    except requests.exceptions.RequestException as e:
        return {"error": f"Ошибка запроса к MalwareBazaar: {e}"}
    except (KeyError, ValueError) as e:
        return {"error": f"Неожиданный формат ответа MalwareBazaar: {e}"}


# ==================== ЧАСТЬ 2: РЕАГИРОВАНИЕ ====================

def simulate_block(ip: str) -> Dict[str, Any]:
    """Имитация блокировки IP: только выводим команду iptables, ничего не выполняем."""
    cmd = f"iptables -A INPUT -s {ip} -j DROP"
    print(f"   🛡️  [BLOCK] Имитация блокировки: {cmd}")
    return {
        "ip": ip,
        "command": cmd,
        "timestamp": datetime.now().isoformat(),
        "mode": "simulation",
    }


# ==================== ЧАСТЬ 3: ОТЧЁТ ====================

def save_report(report: Dict[str, Any], path: str = REPORT_PATH) -> None:
    """Сохраняем отчёт в JSON-файл."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"\n💾 Отчёт сохранён: {path}")


# ==================== ЧАСТЬ 4: ВИЗУАЛИЗАЦИЯ ====================

def plot_threats(report: Dict[str, Any], path: str = CHART_PATH) -> None:
    """Строим двойную диаграмму: AbuseIPDB score (слева) + VT malicious (справа)."""
    import matplotlib
    matplotlib.use("Agg")                        # Неинтерактивный backend — для сохранения в файл
    import matplotlib.pyplot as plt              # Импорт pyplot после установки backend
    import numpy as np                           # Для позиционирования столбцов по X

    # --- 1. Собираем данные по каждому IP через pandas ---
    df_abuse = pd.DataFrame(report.get("abuseipdb", []))         # Секция AbuseIPDB
    df_vt    = pd.DataFrame(report.get("virustotal", []))        # Секция VirusTotal

    # Приводим к нужным колонкам (на случай, если секция пуста)
    if df_abuse.empty:
        df_abuse = pd.DataFrame(columns=["ip", "score"])
    if df_vt.empty:
        df_vt = pd.DataFrame(columns=["ip", "last_analysis_stats"])

    # Берём только нужные колонки — score из AbuseIPDB и stats из VT
    df_abuse = df_abuse.reindex(columns=["ip", "score"])
    df_vt    = df_vt.reindex(columns=["ip", "last_analysis_stats"])

    # Outer merge по IP: в результате остаются все IP из обеих секций
    df = pd.merge(df_abuse, df_vt, on="ip", how="outer")

    if df.empty:                                             # Если данных нет — выходим
        print("⚠️  Нет данных для построения графика.")
        return

    # Извлекаем malicious из вложенного словаря — безопасно, с обработкой None/ошибок
    def _malicious(stats: Any) -> int:
        if isinstance(stats, dict):
            return int(stats.get("malicious", 0) or 0)
        return 0

    df["vt_malicious"] = df["last_analysis_stats"].apply(_malicious)
    # score может прийти как None/строка — приводим к int, подставляя 0
    df["score"] = pd.to_numeric(df["score"], errors="coerce").fillna(0).astype(int)

    # Сортируем по IP для стабильного порядка столбцов на графике
    df = df.sort_values("ip").reset_index(drop=True)

    all_ips      = df["ip"].tolist()                         # Список IP по X
    abuse_scores = df["score"].tolist()                      # Значения AbuseIPDB
    vt_malicious = df["vt_malicious"].tolist()               # Значения VT

    # --- 2. Готовим фигуру с двумя осями Y ---
    fig, ax1 = plt.subplots(figsize=(13, 6.5))               # Основная ось (AbuseIPDB)
    x = np.arange(len(all_ips))                              # Позиции столбцов по X
    width = 0.4                                              # Ширина столбца

    # Цвета для AbuseIPDB по уровню риска
    colors_abuse = [
        "#e74c3c" if s >= 50 else ("#f39c12" if s >= 25 else "#27ae60")
        for s in abuse_scores
    ]

    bars1 = ax1.bar(                                         # Столбцы AbuseIPDB (слева от центра)
        x - width / 2, abuse_scores, width,
        color=colors_abuse, edgecolor="black", linewidth=0.5,
        label="AbuseIPDB score (0–100)",
    )
    ax1.set_ylabel("AbuseIPDB score (0–100)", fontsize=11, color="#2c3e50")
    ax1.set_ylim(0, 105)                                     # Фиксируем шкалу 0–100
    ax1.axhline(y=50, color="#e74c3c", linestyle="--",     # Пунктир — порог высокого риска
                linewidth=1, alpha=0.6, label="Порог высокого риска (50)")
    ax1.tick_params(axis="y", labelcolor="#2c3e50")

    ax2 = ax1.twinx()                                        # Вторая ось Y (VT)
    bars2 = ax2.bar(                                         # Столбцы VT (справа от центра)
        x + width / 2, vt_malicious, width,
        color="#3498db", edgecolor="black", linewidth=0.5, alpha=0.85,
        label=f"VT malicious (порог {report.get('vt_threshold', 2)})",
    )
    ax2.set_ylabel("VirusTotal: malicious-детекты", fontsize=11, color="#2980b9")
    ax2.set_ylim(0, max((max(vt_malicious) + 2) if vt_malicious else 6, 6))  # Шкала с запасом
    ax2.tick_params(axis="y", labelcolor="#2980b9")

    # --- 3. Подписи значений над столбцами ---
    for bar, val in zip(bars1, abuse_scores):
        ax1.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 1.5,
                 str(val), ha="center", va="bottom",
                 fontsize=9, fontweight="bold", color="#2c3e50")
    for bar, val in zip(bars2, vt_malicious):
        ax2.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.1,
                 str(val), ha="center", va="bottom",
                 fontsize=9, fontweight="bold", color="#2980b9")

    # --- 4. Оформление ---
    ax1.set_xticks(x)                                        
    ax1.set_xticklabels(all_ips, rotation=45, ha="right", fontsize=9)
    ax1.set_xlabel("Публичные IP из trafic.json", fontsize=11)
    mode_note = " (VT: заглушка)" if report.get("vt_mode") == "stub" else " (VT: реальный API)"
    ax1.set_title(f"Корреляция источников: AbuseIPDB vs VirusTotal{mode_note}",
                  fontsize=13, fontweight="bold", pad=15)

    # Объединённая легенда с двух осей
    handles1, labels1 = ax1.get_legend_handles_labels()
    handles2, labels2 = ax2.get_legend_handles_labels()
    ax1.legend(handles1 + handles2, labels1 + labels2,
               loc="upper left", fontsize=9, framealpha=0.9)

    ax1.grid(axis="y", linestyle=":", alpha=0.4)             # Сетка по Y
    plt.tight_layout()                                       # Плотная компоновка
    os.makedirs(os.path.dirname(path), exist_ok=True)        # Гарантируем наличие папки
    plt.savefig(path, dpi=120, bbox_inches="tight")          # Сохраняем PNG
    plt.close()                                              # Освобождаем память
    print(f"📈 График сохранён: {path}")


# ==================== ОРКЕСТРАЦИЯ ====================

def main(traffic_file: str = "trafic.json"):
    print("=" * 70)
    print(f"АНАЛИЗ ФАЙЛА: {traffic_file}")
    print("=" * 70)

    report: Dict[str, Any] = {
        "generated_at": datetime.now().isoformat(),
        "source_file": traffic_file,
        "vt_mode": "stub" if VT_USE_STUB else "real",
        "vt_threshold": VT_MALICIOUS_THRESHOLD,
        "abuseipdb": [],
        "virustotal": [],
        "malwarebazaar": [],
        "blocked_ips": [],
    }

    # --- ЧАСТЬ 1: AbuseIPDB ---
    print("\n--- ЧАСТЬ 1: Проверка IP в AbuseIPDB ---\n")
    ips = extract_public_ips_from_traffic(traffic_file)
    print(f"Найдено {len(ips)} публичных IP.\n")

    for ip in ips:
        print(f"🔍 IP: {ip}")
        res = check_abuseipdb(ip)
        report["abuseipdb"].append({"ip": ip, **res})
        if "error" in res:
            print(f"   ❌ {res['error']}")
        else:
            score = res.get("score") or 0
            reports_n = res.get("total_reports") or 0
            country = res.get("country") or "—"
            isp = res.get("isp") or "—"
            tor = res.get("is_tor")
            whitelist = res.get("is_whitelisted")
            if score >= 50:
                verdict = "🚨 ВЫСОКИЙ РИСК"
            elif score >= 25:
                verdict = "⚠️  СРЕДНИЙ РИСК"
            elif reports_n > 0:
                verdict = "❕ Единичные отчёты"
            else:
                verdict = "✅ Чисто"
            print(f"   {verdict}: score={score}/100, reports={reports_n}")
            print(f"      country={country}, ISP={isp}, tor={tor}, whitelist={whitelist}")
        print()

    # --- ЧАСТЬ 2: VirusTotal (заглушка) + имитация блокировки ---
    print("\n--- ЧАСТЬ 2: Проверка IP в VirusTotal (режим заглушки) ---\n")
    for ip in ips:
        print(f"🔍 IP: {ip}")
        res = check_virustotal(ip)
        report["virustotal"].append({"ip": ip, **res})
        if "error" in res:
            print(f"   ❌ {res['error']}")
        else:
            stats = res.get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            harmless = stats.get("harmless", 0)
            reputation = res.get("reputation")
            country = res.get("country") or "—"
            as_owner = res.get("as_owner") or "—"
            stub_flag = " [stub]" if res.get("is_stub") else ""

            if malicious >= VT_MALICIOUS_THRESHOLD:
                verdict = "🚨 ВРЕДОНОСНЫЙ"
            elif malicious == 1 or suspicious >= 1:
                verdict = "⚠️  ПОДОЗРИТЕЛЬНЫЙ"
            else:
                verdict = "✅ ЧИСТО"

            print(f"   {verdict}{stub_flag}: malicious={malicious}, suspicious={suspicious}, harmless={harmless}")
            print(f"      reputation={reputation}, country={country}, as_owner={as_owner}")

            if malicious >= VT_MALICIOUS_THRESHOLD:      # Реагирование по порогу
                block_info = simulate_block(ip)
                report["blocked_ips"].append(block_info)
        print()

    # --- ЧАСТЬ 3: MalwareBazaar ---
    print("\n--- ЧАСТЬ 3: Проверка SHA256 в MalwareBazaar (abuse.ch) ---\n")
    hashes = extract_hashes_from_traffic(traffic_file, hash_type="sha256")
    print(f"Найдено {len(hashes)} SHA256-хешей.\n")

    for h in hashes:
        print(f"🔍 Хеш: {h[:20]}...")
        res = check_malwarebazaar(h)
        report["malwarebazaar"].append({"sha256": h, **res})
        if "error" in res:
            print(f"   ❌ {res['error']}")
        elif res.get("status") == "not_found":
            print("   ✅ Не найден в MalwareBazaar")
        elif res.get("status") == "malicious":
            print(f"   🚨 ВРЕДОНОСНЫЙ: signature={res.get('signature')}, file_type={res.get('file_type')}")
            print(f"      tags={res.get('tags')}, first_seen={res.get('first_seen')}")
        print()

    # --- Сводка ---
    report["summary"] = {
        "total_public_ips": len(ips),
        "total_hashes": len(hashes),
        "vt_malicious": sum(
            1 for r in report["virustotal"]
            if r.get("last_analysis_stats", {}).get("malicious", 0) >= VT_MALICIOUS_THRESHOLD
        ),
        "abuseipdb_high_risk": sum(
            1 for r in report["abuseipdb"] if (r.get("score") or 0) >= 50
        ),
        "malwarebazaar_malicious": sum(
            1 for r in report["malwarebazaar"] if r.get("status") == "malicious"
        ),
        "blocked_count": len(report["blocked_ips"]),
    }

    print("=" * 70)
    print("СВОДКА:")
    print(f"  Публичных IP:                  {report['summary']['total_public_ips']}")
    print(f"  SHA256-хешей:                  {report['summary']['total_hashes']}")
    print(f"  VT: вредоносных (≥{VT_MALICIOUS_THRESHOLD}):      {report['summary']['vt_malicious']}")
    print(f"  AbuseIPDB: высокий риск:       {report['summary']['abuseipdb_high_risk']}")
    print(f"  MalwareBazaar: вредоносных:    {report['summary']['malwarebazaar_malicious']}")
    print(f"  Заблокировано (имитация):      {report['summary']['blocked_count']}")
    print("=" * 70)

    save_report(report)                    # Сохраняем report.json
    plot_threats(report, CHART_PATH)       # Сохраняем reports/threats.png


if __name__ == "__main__":
    main("trafic.json")