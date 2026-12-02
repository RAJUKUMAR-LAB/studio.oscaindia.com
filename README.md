# Osca India Political Social Media Studio

A mobile-first, offline-capable Progressive Web App (PWA) built with vanilla HTML, Tailwind CSS, and JavaScript for managing daily `4:5` political campaign posters, `500` numbered leader profiles (`#1`–`#500`), dual PNG frame overlays, high-resolution composite exports, and cross-device Google Drive synchronization.

---

## Key Features

- **Admin Security Gate & Client Route Guard**: Protects the admin panel behind `ADMIN_ACCESS_PASSWORD` (`app.js`), while shared leader links (`?leader=<id>`) bypass the admin screen cleanly before first paint via `route-guard.js`.
- **12-Month Calendar & Daily 4:5 Poster Engine**: Organize and upload multiple `1080x1350` posters per date (`YYYY-MM-DD`) or attach Google Drive image links. Only the live current date (`liveTodayStr`) unlocks on shared client links.
- **Numbered Leaders Directory (`#1`–`#500`)**:
  - Fast chunked rendering with CSS `content-visibility: auto`, quick range jump pills (`#1`, `#100`–`#500`), dedicated `?view=leaders` directory view, and a sticky bottom search bar (name, phone, or `#slot`).
  - Supports Leader Name, Phone Number, dedicated **Bill Upload Box** (images or PDFs), **Dual PNG Frame 1 & Frame 2** (single or simultaneous both-frame upload), and editable WhatsApp/copy share links.
- **Complete Delete & Share Link Lock**: Deleting a leader clears local state, IndexedDB assets, and Google Drive files/subfolders (`deleteLeaderCompletely`), records tombstones (`isDeleted`, `deletedLeaderIds`, `deletedAssetIds`), and disables that leader's `?leader=<id>` portal with a `"Link Disabled"` notice unless explicitly reopened via **Reuse Slot #N**.
- **2x / 4x Enhanced Poster Export**:
  - Select **`1x HD` (`1080×1350`)**, **`2x Ultra HD` (`2160×2700`)**, or **`4x 4K` (`4320×5400`)** alongside a **Clarity Enhance** toggle (with an automatic `16.2 MP` iOS WebKit ceiling and `4x -> 2x` retry safety fallback).
  - Performs multi-pass progressive upscaling (`<= 1.75x` per step), contrast LUT + vibrance tuning, and an $O(1)$ separable luminance Unsharp Mask with alpha clamping so transparent PNG overlays sharpen without dark border halos.
- **Multi-Layer Local & Google Drive Storage**:
  - **Local**: Split IndexedDB v3 database (`OscaIndiaPoliticalDB_Final`) separating metadata (`politicalStore`), configuration (`configStore`), and binary data URLs (`assetsStore`) with transaction-safe `dbCachedAssetIds` tracking and a `localStorage` metadata fallback (`osca_state_meta_backup`).
  - **Cloud Sync**: Google Apps Script v2 backend storing assets in the `Osca_India_Political_Assets` Drive folder with `saveBatch`, `getLeaderFast`, `scanDriveFolders`, `deleteLeaderCompletely`, and chunked `CacheService` caching.
- **Installable Mobile & Desktop App (PWA)**: Responsive layout for `320px` phones through `1280px+` desktops, fixed mobile bottom navigation dock (`#mobile-app-nav`), offline app-shell caching (`sw.js`), Web App Manifest (`manifest.webmanifest`), PNG app icons, and in-app **Download App** modal (`beforeinstallprompt` + iOS/Android/Desktop steps).

---

## Project Structure

All project files reside in a single flat folder:

| File | Purpose |
| :--- | :--- |
| `index.html` | Main HTML shell, modals (Drive Setup, Share Link, Promo Popup, Install App), Client View, Admin View, and embedded Apps Script v2 code (`#apps-script-code`) |
| `app.js` | Core application state, IndexedDB v3 persistence, Drive batch sync, 500-leader directory rendering, client portal, PWA installer, and 2x/4x image enhancer |
| `styles.css` | Route-guard visibility rules, `content-visibility: auto`, `.aspect-4-5`, safe-area mobile utilities, and keyframe animations |
| `route-guard.js` | Pre-render query guard switching `is-client-link` on `?leader=` URLs to prevent admin UI flashes |
| `tailwind-config.js` | Tailwind CSS CDN theme extension (`Inter`, `Poppins`, `Noto Sans Devanagari`, `saffron`, and `navy` palettes) |
| `manifest.webmanifest` | PWA manifest configuring `standalone` display, theme colors, app shortcuts, and icons |
| `sw.js` | Service Worker for offline app-shell caching while bypassing Google Apps Script (`script.google.com`), external `oscaindia.com`, and Google verification files |
| `icon-192.png`, `icon-512.png`, `apple-touch-icon.png` | PNG app icons (`192x192`, `512x512` maskable, and `180x180` Apple touch icon) |
| `googlef5157d5a05adca06.html` | Google Search Console HTML site ownership verification file |
| `README.md` | Project documentation and setup guide |

---

## Running Locally

Service Workers and Chrome/Edge PWA install prompts require `http://localhost` (or HTTPS in production) rather than `file://`.

```powershell
python -m http.server 8123 --bind 127.0.0.1
```

Then open `http://127.0.0.1:8123/` in your browser.

---

## Google Drive Cloud Sync Setup

1. Open **Google Drive** in the Admin header (`openGDriveModal`) and click **Copy Script Code** (`#apps-script-code`).
2. Visit [script.google.com](https://script.google.com/), create or open your Apps Script project, and paste the copied code.
3. Deploy as **Web App**:
   - **Execute as**: `Me`
   - **Who has access**: `Anyone`
4. Copy the generated `/exec` Web App URL and either:
   - Paste it into the **Google Drive Sync Setup** modal inside the Admin panel and click **Connect & Sync**, or
   - Set `DEFAULT_GDRIVE_URL` inside `app.js` before uploading your static files so all devices auto-connect.

> **Important**: Whenever you update the embedded Apps Script code in `index.html` (for example, to enable `deleteLeaderCompletely` or `getLeaderFast`), create a **New version** under **Deploy → Manage deployments** on `script.google.com`.

---

## Deploying to Production & Verification

1. Upload all files from the project root directory to your static web host (e.g., `https://studio.oscaindia.com/`). Ensure HTTPS is enabled so mobile and desktop browsers offer **Install App**.
2. Keep `googlef5157d5a05adca06.html` at the site root (`https://studio.oscaindia.com/googlef5157d5a05adca06.html`) to retain Google Search Console verification.
3. Update `ADMIN_ACCESS_PASSWORD` and `DEFAULT_GDRIVE_URL` in `app.js` prior to public deployment if customizing credentials or pre-linking a Drive Web App endpoint.
