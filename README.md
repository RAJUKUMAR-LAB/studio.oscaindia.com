# Osca India Political Social Media Studio

A mobile-first, offline-capable Progressive Web App (PWA) built with vanilla HTML, Tailwind CSS, and JavaScript for managing daily `4:5` political campaign posters, `500` numbered leader profiles (`#1`–`#500`), dual PNG frame overlays, high-resolution composite exports, and cross-device Google Drive synchronization.

---

## Key Features

- **High-Security Password Gates & Client Route Guard**:
  - Admin Panel is protected by volatile RAM-only unlock sessions (re-authenticates on every reload/re-open/Back), configurable password types (Numeric PIN, Alphanumeric, Strong Passphrase) + ON/OFF Security Settings (`#admin-security-settings-modal`), brute-force lockout with `3×` exponential escalation, inactivity auto-lock, and browser media copy/long-press shields.
  - Each Leader's **Personal Details Form** supports an optional per-leader **Portal Password** (unlimited retries on leader portal) and generates ultra-short 15-character encrypted `v4` links (`?l=4...`), keeping `#client-active-content` hidden behind `#client-lock-screen` until unlocked.
  - Pre-render `route-guard.js` hides admin panels immediately on `?l=` / `?leader=` / `?share=` URLs.
- **12-Month Calendar & Daily 4:5 Poster Engine**: Organize and upload multiple `1080x1350` posters per date (`YYYY-MM-DD`) or attach Google Drive image links. Only the live current date (`liveTodayStr`) unlocks on shared client links.
- **Numbered Leaders Directory (`#1`–`#500`)**:
  - Fast chunked rendering with CSS `content-visibility: auto`, quick range jump pills (`#1`, `#100`–`#500`), dedicated `?view=leaders` directory view, and a sticky bottom search bar (name, phone, or `#slot`).
  - Supports **Personal Details Form** (Name, Phone Number, Address, Portal Password), **Official PDF Bill Customizer** (auto-fills leader details into downloadable/shareable A4 PDFs), **Dual PNG Frame 1 & Frame 2** (independent PNG overlays shown across all calendar dates with Single Date or All Dates permanent delete, while 4:5 campaign posters remain strictly date-specific), high-resolution PNG composite exports (`Normal` and `Highest` up to `10 MB`), and WhatsApp/copy share links.
- **Selected-Photos Sharing & Fast Download (`?share=...`)**:
  - Select specific posters from any calendar date to generate a unique share link (`?share=<id>`). Unselected assets return HTTP `403` when requested via Google Apps Script.
  - Paginated lazy thumbnail loading, one-click individual file downloads, retry recovery, and pure-JS CRC-32 ZIP export.
- **Clean Export Quality Options**:
  - Select **`Normal`** or **`Highest`** quality across Admin, Leader View, and Client Portals (PNG composite downloads capped cleanly under `10 MB`).
- **Multi-Layer Local & Google Drive Storage**:
  - **Local**: Split IndexedDB database (`OscaIndiaPoliticalDB_Final`) separating metadata (`politicalStore`), configuration (`configStore`), and binary data URLs (`assetsStore`) with transaction-safe `dbCachedAssetIds` tracking and a redacted `localStorage` metadata fallback (`osca_state_meta_backup`).
  - **Cloud Sync**: Google Apps Script v5 backend storing assets in the `Osca_India_Political_Assets` Drive folder with `ping`, `saveBatch`, unlimited chunked uploads (`saveAssetChunk` / `finalizeAssetChunks`), `getLeaderFast`, `getDateState`, `getShareBundle`, unlimited `getDriveFile` range streaming, `scanDriveFolders`, and `deleteLeaderCompletely`.
- **Installable Mobile & Desktop Web App (PWA)**: Styled in `oscaindia.com`'s dark cyber-navy (`#070a12`) and neon cyan (`#00f0ff`) theme (`Plus Jakarta Sans`, `Space Grotesk`, `Noto Sans Devanagari`), responsive across phones and desktops with offline app-shell caching (`sw.js`) and Web App Manifest (`manifest.webmanifest`).

---

## Project Structure

All production files reside in the project root directory:

| File                          | Purpose                                                                                                                                                                                                                         |
| :---------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `index.html`                  | Main HTML shell, modals (Drive Setup, Selected-Photos Share Link, Photo Lightbox, Leader Share Link, Bill PDF Customizer), Client Portal, Share Gallery, Admin View, and embedded Apps Script v5 (`#apps-script-code`)          |
| `app.js`                      | Consolidated application state, SHA-256 security gates, IndexedDB persistence, 500-leader directory, unlimited Google Drive chunk/Blob streaming sync, Client Portal, Share Gallery & A4 PDF bill generator |
| `styles.css`                  | Route-guard visibility rules, `content-visibility: auto`, `.glass-clean`/`.glass-card` dark glass styling, `.aspect-4-5`, safe-area mobile utilities, and `overflow-x: clip` scroll preservation                                |
| `route-guard.js`              | Pre-render query guard switching `is-client-link` / `is-share-link` on `?leader=` and `?share=` URLs to prevent admin UI flashes                                                                                                |
| `tailwind-config.js`          | Tailwind CSS CDN theme extension matching `oscaindia.com`                                                                                                                                                                       |
| `manifest.webmanifest`        | PWA manifest configuring `standalone` display, theme colors, shortcuts, and OSCA INDIA app icons                                                                                                                                      |
| `sw.js`                       | Service Worker for offline app-shell caching while bypassing Google Apps Script (`script.google.com`) and verification files                                                                                                    |
| `googlef5157d5a05adca06.html` | Google Search Console HTML site ownership verification file                                                                                                                                                                     |
| `CNAME`                       | GitHub Pages custom domain binding (`studio.oscaindia.com`)                                                                                                                                                                     |
| `README.md`                   | Project documentation and setup guide                                                                                                                                                                                           |
| `.github/workflows/static.yml`| Two-job GitHub Pages Actions workflow (`build` + `deploy`) preventing duplicate `github-pages` artifact errors on re-runs                                                                                                       |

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

## Deploying to GitHub Pages (`studio.oscaindia.com`)

1. Upload all 10 root files (`index.html`, `app.js`, `styles.css`, `route-guard.js`, `tailwind-config.js`, `manifest.webmanifest`, `sw.js`, `googlef5157d5a05adca06.html`, `CNAME`, `README.md`) and `.github/workflows/static.yml` to the `main` branch of your GitHub repository.
2. **Recommended (Zero Actions Setup)**: Go to repository **Settings -> Pages -> Build and deployment -> Source**, select **`Deploy from a branch`**, choose Branch **`main`** and folder **`/ (root)`**, then click **Save**. GitHub reads `CNAME` (`studio.oscaindia.com`) automatically.
3. **If using GitHub Actions instead**: Use the included `.github/workflows/static.yml` with separate `build` (`actions/upload-pages-artifact@v4` with `path: '.'`) and `deploy` (`needs: build`, `actions/deploy-pages@v5`) jobs so `deploy-pages` finds a single `github-pages` artifact cleanly. If an older failed run already has multiple `github-pages` artifacts, start a fresh workflow run instead of re-running that old run.
4. Keep `googlef5157d5a05adca06.html` at the site root (`https://studio.oscaindia.com/googlef5157d5a05adca06.html`) to retain Google Search Console verification, and ensure **Enforce HTTPS** is checked for PWA support.
