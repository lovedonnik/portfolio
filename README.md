# Reverse Engineering & Malware Analysis Portfolio

Структурированный архив моих практических исследований в области **Reverse Engineering**, **Malware Analysis** (Windows PE), **Firmware Research** и прикладной автоматизации на Python.

> **Цель репозитория:** демонстрация практических навыков статического и динамического анализа, ручной распаковки, обхода базовых защит и разработки собственных инструментов анализатора.

---

## Каталог проектов

### 1. Malware Analysis (`malware-analysis/`)
Разборы реальных сэмплов в изолированной Windows VM *(сами бинарники малваря в репозиторий не загружаются — публикуются только хэши, обезвреженные IOC, скриншоты и отчёты)*.

| Дата | Проект | Платформа / Тип | Ключевые техники | Статус |
| :--- | :--- | :--- | :--- | :--- |
| 2026-12 | [Mislabeled MalwareBazaar Sample (`Amadey` tag → `GProxy` Chrome Cookie Extractor)](./malware-analysis/2026-12-gproxy-amadey-tag/README.md) | Windows PE32 (x86) | Ручная распаковка битого UPX (`ESP Trick`, `x32dbg` + `Scylla`), энтропия (`DIE`), статика в `IDA` (`XREF`/thunk, `F5`, DPAPI + SQLite Chrome Cookies), динамика в `Procmon` (`update.bat → cmd → PowerShell -Verb RunAs`) | Статика + динамика готовы |

### 2. Crackmes & Challenges (`crackmes-and-challenges/`)
Учебные бинари и задачи на отработку конкретных техник (антиотладка, патчинг, шифры).

| Проект | Платформа | Ключевые техники | Артефакты |
| :--- | :--- | :--- | :--- |
| [PEB Anti-Debug & XOR PIN CrackMe (`2.2.exe`)](./crackmes-and-challenges/01-peb-antidebug-x64/README.md) | Windows PE64 (x64) | Обход `PEB.BeingDebugged` (`gs:[60h]+2`) патчингом в `x64dbg`, восстановление XOR-ключа `0x5A`, поиск утечки флага в `.rdata` | Отчёт + учебный бинарь |
| [MalwareTech `shellcode1` & `shellcode2`](./crackmes-and-challenges/02-malwaretech-shellcode1-2/README.md) | Windows PE64 (x64) | RWX-шеллкод (`VirtualAlloc` + `ROL 5`), живая отладка в `x64dbg`, чистый x64 асм без `F5`, динамический резолв API (`LoadLibraryA`/`GetProcAddress`), stack strings, чтение собственного DOS Stub как XOR-ключа | Отчёт + скриншоты |

### 3. Firmware & Embedded (`firmware-embedded/`)
Исследование прошивок и проприетарных модулей сетевого оборудования.

| Проект | Архитектура | Ключевые техники | Артефакты |
| :--- | :--- | :--- | :--- |
| [MikroTik RouterOS v7.22 — модуль CALEA](./firmware-embedded/mikrotik-routeros-calea/README.md) | ARM v7 (ELF, Little-Endian) | Распаковка `.npk` / SquashFS (`binwalk`), статика C++ в `Ghidra` (VTable, структуры данных, шаблоны XML CBI, сокеты `AF_INET`/`SOCK_DGRAM` и `event-loop`) | Отчёт + бинарь `calea` + скриншоты |

### 4. Analyst Toolkit (`tools/`)
Собственные утилиты на Python для ускорения первичного триажа и деобфускации.

| Инструмент | Описание |
| :--- | :--- |
| [`pe_triage.py`](./tools/pe_triage.py) | Базовый PE-разведчик v1.0: валидация `MZ`/`PE\0\0`, архитектура `x86`/`x64`, `SHA256`, поиск маркеров WinAPI/упаковщиков, извлечение `ASCII` и `UTF-16LE` строк и фильтрация IOC |
| [`xor_tool.py`](./tools/xor_tool.py) | Компактный 1-байтовый XOR-брутфорсер (`0x00..0xFF`) для быстрого извлечения скрытых строк/URL из hex-дампов |

*(Подробности запуска — в [tools/README.md](./tools/README.md).)*

---

## Инструментарий

- **Disassemblers & Decompilers:** IDA Pro (Hex-Rays), Ghidra, dnSpy
- **Debuggers & Unpacking:** x64dbg / x32dbg, Scylla
- **PE & Binary Triage:** Detect It Easy (DIE), PE-bear, binwalk, HxD
- **Dynamic & Network Monitoring:** Process Monitor (Procmon), Process Hacker, Wireshark
- **Languages:** Python, C/C++, x86/x64 & ARM Assembly

---

## Дисклеймер

Все материалы, отчёты и инструменты в этом репозитории опубликованы исключительно в образовательных и исследовательских целях. Вредоносные бинарные файлы в публичный репозиторий не загружаются.
