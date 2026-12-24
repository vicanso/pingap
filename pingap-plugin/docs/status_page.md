# status_page

Renders a public, self-contained HTML or JSON status page summarizing Pingap
locations opted in with `portal_show = true`.

The same location metadata (`portal_show`, `portal_name`, `portal_description`,
`portal_icon`, `portal_url`) also drives the **Service Portal** cards in Web
Admin (`/api/portal`).

- **Step:** `request` (fixed)
- **Registered as:** `status_page`

## Configuration

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `category` | string | — | Must be `status_page`. |
| `step` | string | `request` | Execution step (`request` only). |
| `remark` | string | `""` | Optional plugin remark. |
| `path` | string | `"/status"` | Route path served directly by this plugin (must start with `/`). |
| `refresh_interval` | duration | `"10s"` | Auto-refresh interval (`>= 1s`) embedded as `<meta http-equiv="refresh">` in HTML and returned as `refresh_interval_secs` in JSON. |
| `title` | string | `"Service Status"` | Heading and HTML `<title>` shown on the status page. |
| `description` | string | `""` | Optional subtitle rendered below the heading. |
| `show_health` | bool | `true` | Include derived operational status (`healthy`, `degraded`, `down`, `static`) and aggregate `healthy_backends` / `total_backends` counts. |
| `show_availability` | bool | `true` | Include 1-hour availability percentage (`100.0 * (requests - status_5xx) / requests`) when traffic samples exist. |

## Location portal metadata

Only locations with `portal_show = true` appear on `status_page`:

| Location field | Type | Description |
| --- | --- | --- |
| `portal_show` | bool | Opt this location into the public status page and Service Portal (`true` to show). |
| `portal_name` | string | Public display name (falls back to the location key when omitted). |
| `portal_description` | string | Short service summary shown on the card. |
| `portal_icon` | string | Short text/emoji/icon badge displayed next to the service title. |
| `portal_url` | string | Clickable destination URL (`https://`, `http://`, or `/` paths only). |

## Behavior and security guarantees

- **Response format:** Responds to `GET` and `HEAD` requests whose path equals
  `path` (`405 Method Not Allowed` for other methods). Returns JSON when
  `?format=json` is passed or the `Accept` header includes `application/json`;
  otherwise renders responsive, dark/light-aware HTML with inline styles and
  zero external assets.
- **No internal topology leaks:** Public HTML and JSON **never** expose
  un-opted-in locations (`portal_show != true`), internal upstream names, or
  backend IP/port addresses.
- **Safe links and escaping:** Dynamic text is HTML-escaped, and clickable links
  are restricted to `https://`, `http://`, and `/` URLs.

## Example

```toml
[locations.public_api]
path = "/api"
upstream = "api_pool"
portal_show = true
portal_name = "Public API"
portal_description = "Core REST and GraphQL endpoints"
portal_url = "https://api.example.com"

[plugins.publicStatus]
category = "status_page"
path = "/status"
refresh_interval = "15s"
title = "Acme Edge Status"
description = "Real-time availability of customer-facing services"
show_health = true
show_availability = true

[locations.status]
path = "/status"
plugins = ["publicStatus"]
```
