# Malware Analyst Toolkit (Python)

Небольшие прикладные скрипты, написанные в процессе анализа Windows PE и деобфускации строк.

## 1. `pe_triage.py` (v1.0)
Быстрый первичный статический триаж исполняемого файла без внешних зависимостей:
- Безопасное чтение бинарника с обработкой `FileNotFoundError` / `PermissionError` / `OSError`.
- Расчёт `SHA256`.
- Валидация заголовков PE (`MZ` → `e_lfanew` на `0x3C..0x40` → `PE\x00\x00`) и определение архитектуры (`x86` `0x014C` / `x64` `0x8664`).
- Поиск характерных маркеров (`URLDownloadToFile`, `CryptUnprotectData`, `RegSetValueEx`, `VirtualAlloc`, `LoadLibrary`, `UPX`, `http://`).
- Извлечение `ASCII` и `UTF-16LE` строк и фильтрация потенциальных IOC.

```bash
python pe_triage.py
```

## 2. `xor_tool.py`
Компактный 1-байтовый XOR-брутфорсер (`0x00..0xFF`): переводит hex-дамп в байты через `bytes.fromhex()`, перебирает все возможные ключи и фильтрует читаемый вывод по ключевому слову (`http`).

```bash
python xor_tool.py
```
