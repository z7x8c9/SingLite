<div align="center">

# SingLite

Клиент `sing-box` для Windows с раздельным фоновым процессом и графическим интерфейсом на Slint (рендерер Skia).

[![Release](https://img.shields.io/github/v/release/z7x8c9/SingLite?label=Release&color=ffbe00&style=flat-square)](https://github.com/z7x8c9/SingLite/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/z7x8c9/SingLite/release.yml?label=Release%20CI&style=flat-square)](https://github.com/z7x8c9/SingLite/actions/workflows/release.yml)
![Platform](https://img.shields.io/badge/Windows-x64-0078d4?style=flat-square)
![Stack](https://img.shields.io/badge/Rust%20%2B%20Slint-Skia-f74c00?style=flat-square)

[Скачать релиз](https://github.com/z7x8c9/SingLite/releases) · [Workflow сборки](.github/workflows/release.yml)

</div>

---

## Архитектура

`SingLite` разделён на два процесса:

1. **Фоновый демон** управляет дочерним `sing-box.exe`, держит иконку в системном трее, глобальный хоткей (`RegisterHotKey`) и локальный HTTP API на случайном порту `127.0.0.1` с авторизацией по токену `X-SingLite-Token`.
2. **Окно интерфейса (`--ui`)** подключается к API демона и выгружается из памяти при закрытии в трей без остановки туннеля.

## Возможности

| Раздел | Реализация |
| --- | --- |
| Протоколы | VLESS (Reality, `xtls-rprx-vision`), VMess, Trojan, Shadowsocks, Hysteria2, TUIC, SOCKS5 |
| Транспорт | TCP, WebSocket, gRPC, HTTPUpgrade |
| Импорт и группы | Ссылки, base64-подписки, JSON-массивы Xray / `sing-box`; группы узлов с `urltest` и ручным выбором ноды |
| Режимы работы | `System Proxy` (mixed-инбаунд на порту `2080` с откатом `proxy_backup.json`) и `TUN` (`172.19.0.1/30`, стек `mixed`) |
| Маршрутизация | Режимы «Умное разделение» (обход LAN и `.ru`), «Весь трафик» и «Только список» по доменам и IP/CIDR |
| Фильтр рекламы | Автоматическая загрузка списка доменов AdGuard DNS в `rule_set` |
| Программы (TUN) | Белый и чёрный списки процессов (`.exe` или полный путь) с выбором из проводника |
| Индикатор и хоткей | Определение внешнего IP и страны через подключённый туннель, настраиваемый хоткей (пример: `Ctrl+Alt+V`) |
| DNS | DoH Cloudflare, Google, Quad9 или системный резолвер |
| Интерфейс | Русский и английский языки, светлая и тёмная темы, автозапуск через `HKCU\...\Run` |

## Установка и первый запуск

1. Скачайте `singlite.exe` со страницы [Releases](https://github.com/z7x8c9/SingLite/releases) и поместите файл в отдельную папку.
2. Запустите `singlite.exe`, откройте вкладку «Настройки» и нажмите «Обновить sing-box» (скачает ядро `SagerNet/sing-box` для `windows-amd64`), либо положите свой `sing-box.exe` рядом с `singlite.exe` или в `data\bin\sing-box.exe`.
3. Для режима `TUN` запустите клиент от имени администратора (кнопка перезапуска с правами доступна на главной вкладке).

<details>
<summary>Структура папки <code>data</code> рядом с <code>singlite.exe</code></summary>

| Путь | Назначение |
| --- | --- |
| `data\config.json` | Настройки, профили, подписки, списки доменов и приложений |
| `data\runtime_singbox.json` | Итоговый конфиг, передаваемый в `sing-box run -c` |
| `data\bin\sing-box.exe` | Исполняемый файл ядра `sing-box` |
| `data\adguard_dns.srs` / `.json` | Локальный кэш фильтра доменов AdGuard DNS |
| `data\daemon.json` | Порт и токен локального HTTP API |
| `data\proxy_backup.json` | Исходные настройки прокси Windows до подключения |
| `data\emoji_cache\` | Кэш PNG-флагов стран для списка серверов |

При отсутствии `data\config.json` клиент переносит существующую конфигурацию, ядро и кэш флагов из `%LOCALAPPDATA%\SingLite`.

</details>

## Обновление

Во вкладке «Настройки» работают две независимые проверки через GitHub Releases API:

- **Обновить sing-box**: загружает последний архив `SagerNet/sing-box` и распаковывает `sing-box.exe` в `data\bin\`.
- **Обновить SingLite**: загружает новый `singlite.exe` из релизов `z7x8c9/SingLite`, проверяет сигнатуру `MZ`, переименовывает текущий бинарник в `singlite.exe.old`, ставит обновление и перезапускает демон.

## Сборка из исходников и CLI

Требуется Rust с тулчейном `x86_64-pc-windows-msvc`:

```powershell
cargo test
cargo build --release --locked
```

Готовый файл собирается в `target\release\singlite.exe`.

| Флаг | Назначение |
| --- | --- |
| `--minimized` | Запуск фонового процесса и иконки трея без открытия окна |
| `--ui` | Открытие окна интерфейса с подключением к уже запущенному демону |
| `--updated` | Служебный запуск после обновления или перезапуска с правами администратора |
