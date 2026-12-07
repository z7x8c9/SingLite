<div align="center">

# SingLite

Клиент `sing-box` для Windows с раздельным фоновым процессом и графическим интерфейсом на Slint (рендерер Skia).

[![Release](https://img.shields.io/github/v/release/z7x8c9/SingLite?label=Release&color=ffbe00&style=flat-square)](https://github.com/z7x8c9/SingLite/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/z7x8c9/SingLite/release.yml?label=Release%20CI&style=flat-square)](https://github.com/z7x8c9/SingLite/actions/workflows/release.yml)
![Platform](https://img.shields.io/badge/Windows-x64-0078d4?style=flat-square)
![Stack](https://img.shields.io/badge/Rust%20%2B%20Slint-Skia-f74c00?style=flat-square)

[Скачать релиз](https://github.com/z7x8c9/SingLite/releases) · [Workflow сборки](.github/workflows/release.yml) · [Скилл кастомных тем](skills/singlite-custom-theme/SKILL.md)

</div>

---

## Интерфейс и темы

`SingLite` поддерживает два встроенных стиля интерфейса (iOS и плоский минимализм, каждый в светлой и тёмной палитрах) и движок полностью кастомных тем через `slint-interpreter`.

| iOS стиль (Тёмная) | Маршруты и пресеты (Светлая) |
| --- | --- |
| ![Обзор iOS](docs/screenshots/overview-ios-dark.png) | ![Маршруты](docs/screenshots/routing-ios-light.png) |

| Минималистичная тема | Кастомный скин (`data/themes/starter`) |
| --- | --- |
| ![Минимализм](docs/screenshots/overview-minimal-dark.png) | ![Кастомная тема](docs/screenshots/custom-starter.png) |

## Архитектура и память

`SingLite` разделён на два процесса:

1. **Фоновый демон** управляет дочерним `sing-box.exe`, держит иконку в системном трее, глобальный хоткей (`RegisterHotKey`), автообновление подписок и локальный HTTP API на `127.0.0.1` (`X-SingLite-Token`).
2. **Окно интерфейса (`--ui`)** подключается к API демона и выгружается из памяти при закрытии в трей без разрыва туннеля.

| Процесс / состояние | Потребление RAM (Windows Working Set) |
| --- | --- |
| Фоновый процесс в трее (UI выгружен) | ~31 МБ |
| Открытое окно UI (`Slint` + `Skia`) | ~167 МБ |

## Возможности

| Раздел | Реализация |
| --- | --- |
| Протоколы | VLESS (Reality, `xtls-rprx-vision`), VMess, Trojan, Shadowsocks, Hysteria2, TUIC, SOCKS5, WireGuard |
| Импорт | Ссылки, base64, JSON (Xray / `sing-box`), WireGuard `.conf` / `wg://`, буфер обмена, QR-код с экрана или из буфера, deep-link (`singlite://`, `vless://`, `happ://`, `hiddify://`, `v2raytun://`) |
| Совместимость с панелями | Remnawave, Marzban, 3x-ui: чтение `Subscription-Userinfo` (трафик и дата окончания), `Profile-Title` (включая `base64:`), `Profile-Update-Interval` и фоновое автообновление |
| Режимы работы | `System Proxy` (порт `2080`, откат через `proxy_backup.json` даже после сбоя) и `TUN` (`172.19.0.1/30`, `Kill Switch` через Windows Firewall при падении ядра) |
| Маршрутизация и `.srs` | «Умное разделение» (обход LAN и `.ru`), «Весь трафик», «Только список», пресеты `SagerNet` `.srs` (РФ, реклама, YouTube, Discord, OpenAI), AdGuard DNS и списки `.exe` программ в TUN |
| Сеть и отладка | Живая таблица соединений (`/connections`), диагностика ядра/DNS/TUN/пинга, лог падений в `data\crash.log`, внешний IP и флаг страны, экспорт профиля в QR |
| Темы и автозапуск | Стили `iOS`, `Минимализм` и `Кастомная` (`data\themes\<id>\ui.slint`), автозапуск с Windows в трее (`--minimized` через `HKCU\...\Run` или Планировщик задач при правах администратора) |

## Установка

### Вариант 1: Scoop

```powershell
scoop bucket add singlite https://github.com/z7x8c9/SingLite
scoop install singlite
```

### Вариант 2: Скачать бинарник

1. Скачайте `singlite.exe` (и файл контрольной суммы `singlite.exe.sha256`) со страницы [Releases](https://github.com/z7x8c9/SingLite/releases) и поместите в отдельную папку.
2. Запустите `singlite.exe`, откройте «Настройки» и нажмите «Обновить sing-box» для загрузки ядра `SagerNet/sing-box` (`windows-amd64`), либо положите свой `sing-box.exe` рядом с `singlite.exe` или в `data\bin\sing-box.exe`.
3. Для работы `TUN` и `Kill Switch` запустите клиент от имени администратора (кнопка перезапуска доступна на вкладке «Обзор»).

Манифесты для `WinGet` находятся в каталоге [`packaging/winget/`](packaging/winget/).

## Полностью кастомные темы

Чтобы заменить весь интерфейс программы:

1. В папке `data\themes\<id>\` создайте файл `ui.slint` (с `export component MainWindow inherits Window`) и при необходимости `theme.json` (`{"name": "...", "author": "..."}`). Готовый рабочий шаблон автоматически создаётся в `data\themes\starter\`.
2. Выберите тему в «Настройки -> Стиль интерфейса -> Кастомная». При ошибке компиляции `.slint` программа откатывается на встроенный интерфейс и показывает текст ошибки.
3. Подробная спецификация свойств, структур и коллбэков для написания тем вручную или через нейросеть приведена в скилле [`skills/singlite-custom-theme/SKILL.md`](skills/singlite-custom-theme/SKILL.md).

<details>
<summary>Структура папки <code>data</code> рядом с <code>singlite.exe</code></summary>

| Путь | Назначение |
| --- | --- |
| `data\config.json` | Настройки, профили, подписки, списки доменов и приложений |
| `data\runtime_singbox.json` | Итоговый конфиг, передаваемый в `sing-box run -c` |
| `data\bin\sing-box.exe` | Исполняемый файл ядра `sing-box` |
| `data\rulesets\*.srs` | Локальные бинарные базы правил SagerNet |
| `data\adguard_rules.json` | Кэш фильтра доменов AdGuard DNS |
| `data\themes\` | Пользовательские интерфейсы `.slint` |
| `data\daemon.json` | Порт и токен локального HTTP API |
| `data\proxy_backup.json` | Исходные настройки системного прокси Windows до подключения |
| `data\crash.log` | Журнал критических ошибок процесса |

</details>

## Сборка из исходников и CLI

Требуется Rust с тулчейном `x86_64-pc-windows-msvc` и Windows SDK (`rc.exe`):

```powershell
cargo test --locked
cargo build --release --locked
```

| Флаг / аргумент | Назначение |
| --- | --- |
| `--minimized` | Запуск фонового процесса в трее без открытия окна |
| `--ui` | Запуск окна интерфейса к работающему демону |
| `--updated` | Служебный перезапуск после обновления или повышения прав |
| `<uri или путь>` | Импорт ссылки (`singlite://`, `vless://`, `happ://`, `hiddify://`) или `.conf`/`.json` файла |
