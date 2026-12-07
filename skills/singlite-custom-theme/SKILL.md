---
name: singlite-custom-theme
description: Design and build completely custom full-UI Slint skins for SingLite (`data/themes/<id>/ui.slint`). Use when the user asks to create, edit, restyle, or design a custom SingLite interface, widget, dashboard, or skin.
---

# SingLite Custom Theme Authoring

SingLite loads custom user interfaces at runtime via `slint-interpreter` (`Slint 1.19`) from `<app_dir>/data/themes/<theme-id>/ui.slint`. A custom theme replaces the entire `MainWindow` — layout, navigation, typography, animations, custom assets, and controls — while staying connected to the SingLite Rust daemon backend.

## 1. Directory Structure

Create a folder inside `data/themes/<theme-id>/` (lowercase ID without dots or slashes, e.g. `data/themes/cyber-hud/`):

```text
data/themes/<theme-id>/
  theme.json    # optional metadata: { "name": "...", "author": "..." }
  ui.slint      # required entry file exporting `component MainWindow inherits Window`
  assets/       # optional custom .ttf fonts, .png/.svg icons, sub-.slint modules
```

Relative imports (e.g. `import "./fonts/Inter.ttf";` or `import { Widget } from "./widget.slint";`) resolve automatically relative to `data/themes/<theme-id>/`.

## 2. Exported Structs Contract

Declare only the structs your UI references. If `profiles` or `subscriptions` are declared, their structs MUST match these exact field names and types:

```slint
export struct GroupNodeItem {
    idx: int,
    title: string,
    subtitle: string,
    ping_text: string,
    ping_state: int, // 0=none, 1=ok, 2=timeout
    active: bool,
}

export struct ProfileItem {
    id: string,
    title: string,
    subtitle: string,
    country: string,
    ping_text: string,
    ping_state: int, // 0=none, 1=ok, 2=timeout
    selected: bool,
    has_flag: bool,
    flag_icon: image,
    is_group: bool,
    expanded: bool,
    nodes: [GroupNodeItem],
}

export struct SubItem {
    id: string,
    name: string,
    url: string,
    meta: string,     // e.g. "3.2 GB / 100 GB · до 2027-01-01"
    interval: string, // e.g. "12ч"
}

export struct ConnItem {
    process: string,
    host: string,
    chain: string,
    traffic: string,
}

export struct CustomThemeItem {
    id: string,
    name: string,
    author: string,
}
```

## 3. Bound Properties on `MainWindow`

All bindings are optional — declare only what your skin uses. SingLite ignores missing properties safely.

| Property | Type | Meaning |
| --- | --- | --- |
| `conn_status` | `int` | `0`=disconnected, `1`=connecting, `2`=connected |
| `status_title` | `string` | Localized status label |
| `profile_title` | `string` | Active profile name |
| `profile_sub` | `string` | Active profile protocol and endpoint |
| `speed_down` / `speed_up` | `string` | Live speeds (`"1.4 MB/s"`) |
| `traffic_text` | `string` | Session totals (`"12.0 MB / 3.4 MB"`) |
| `connections_count` | `string` | Active connection count |
| `ext_ip_text` | `string` | External IP and country (`"1.2.3.4 · DE"`) |
| `error_text` | `string` | Last runtime error (empty if none) |
| `is_tun` | `bool` | `false`=System Proxy, `true`=TUN |
| `routing_mode` | `int` | `0`=SmartSplit, `1`=Global, `2`=Whitelist |
| `dark_mode` | `bool` | Dark/light preference |
| `en_lang` | `bool` | `false`=RU, `true`=EN |
| `ui_style` | `string` | Current style ID (e.g. `"custom:my-skin"`) |
| `profiles` | `[ProfileItem]` | Server list and expandable node groups |
| `subscriptions` | `[SubItem]` | Subscriptions with traffic/expiry metadata |
| `custom_themes` | `[CustomThemeItem]` | All discovered themes in `data/themes/` |
| `toast_text` / `toast_visible` | `string` / `bool` | Runtime notification text and visibility |
| `active_tab` | `int` | Helper state for tab navigation |

## 4. Supported Callbacks on `MainWindow`

| Callback | Effect |
| --- | --- |
| `toggle-connect()` | Connect or disconnect active VPN profile |
| `set-proxy-mode(bool)` | `false`=System Proxy, `true`=TUN |
| `set-routing-mode(int)` | `0`=SmartSplit, `1`=Global, `2`=Whitelist |
| `select-profile(string)` | Activate profile by `id` |
| `toggle-expand-group(string)` | Toggle node list expansion for group profile `id` |
| `select-group-node(string, int)` | Switch active node (`profile_id`, `node_idx` or `-1` for auto `urltest`) |
| `ping-all()` | TCP-ping all profiles |
| `import-profiles(string)` | Import share links, base64, WireGuard `.conf`, or JSON |
| `import-clipboard()` | Import link/text/QR image directly from Windows clipboard |
| `import-screen-qr()` | Scan QR code directly from screen |
| `add-subscription(string, string)` | Add subscription `(name, url)` |
| `copy-text(string)` | Copy text to Windows clipboard |
| `set-theme(bool)` / `set-lang(bool)` | Persist dark mode / English preference |
| `set-ui-style(string)` | Switch style (`"ios"`, `"minimal"`, or `"custom:<id>"`) and reload UI |
| `open-themes-dir()` | Open `data/themes/` in Windows Explorer |
| `reload-ui()` | Recompile and restart the UI window (preserves VPN daemon!) |
| `drag-delta(length, length)` | Move frameless window from custom title bar `TouchArea` |
| `minimize-window()` / `toggle-maximize()` | Window controls |
| `hide-to-tray()` / `quit-app()` | Close window to tray or terminate daemon + VPN |

## 5. Rules & Best Practices

1. **Pure Slint primitives (`Rectangle`, `TouchArea`, `Path`, `Text`, `Flickable`) over `std-widgets.slint`**: avoids style mismatch and guarantees fast compilation in `slint-interpreter`.
2. **Always include an escape hatch**: provide controls calling `root.set-ui-style("ios")` or `root.set-ui-style("minimal")` and `root.reload-ui()` so the user can always return or hot-reload after edits.
3. **Never touch `sing-box` configs directly from theme code**: all networking happens through callbacks above.
4. **Verify before finishing**: test compilation inside `SingLite` (select theme in Settings -> Apply UI, or check via `slint_interpreter::Compiler` / `cargo test` in SingLite repo). If a custom `ui.slint` fails to compile, SingLite automatically falls back to its built-in UI and displays the exact Slint compiler diagnostic.
