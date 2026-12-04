# Osca India Political Social Media Studio

A mobile-first, offline-capable Progressive Web App (PWA) built with vanilla HTML, Tailwind CSS, and JavaScript for managing daily `4:5` political campaign posters, `500` numbered leader profiles (`#1`–`#500`), dual PNG frame overlays, high-resolution composite exports, and cross-device Google Drive synchronization.

---

## Key Features

- **High-Security Password Gates & Client Route Guard**:
  - Admin Panel is protected by SHA-256 hash verification (`ADMIN_ACCESS_PASSWORD_HASH` / `ADMIN_ACCESS_PASSWORD_CUSTOM` in `app.js`), session-token validation, 30-minute inactivity auto-lock, DOM wiping on lock, and a 5-attempt brute-force cooldown shield.
  - Each Leader's **Personal Details Form** supports a per-leader **Portal Password** (with auto 6-digit PIN generator) that strictly locks `#client-active-content` behind `#client-lock-screen` (posters, PNG frames, and bills are not rendered into the DOM until unlocked) and generates named leader URLs (`?leader=<leader-slug>&id=<num>`).
  - Pre-render `route-guard.js` hides admin panels immediately on `?leader=` URLs.
- **12-Month Calendar & Daily 4:5 Poster Engine**: Organize and upload multiple `1080x1350` posters per date (`YYYY-MM-DD`) or attach Google Drive image links. Only the live current date (`liveTodayStr`) unlocks on shared client links.
- **Numbered Leaders Directory (`#1`–`#500`)**:
  - Fast chunked rendering with CSS `content-visibility: auto`, quick range jump pills (`#1`, `#100`–`#500`), dedicated `?view=leaders` directory view, and a sticky bottom search bar (name, phone, or `#slot`).
  - Supports **Personal Details Form** (Name, Phone Number, Address, Portal Password), **Official PDF Bill Customizer** (auto-fills leader details into downloadable/shareable A4 PDFs), **Dual PNG Frame 1 & Frame 2** (strictly scoped by upload date), **4:5 MP4 Reel 1 & Reel 2** with PNG overlay composition, and WhatsApp/copy share links.
- **Selected-Photos Sharing & Fast Download (`?share=...`)**:
  - Select specific posters and/or reels from any calendar date to generate a unique share link (`?share=<id>`). Unselected assets return HTTP `403` when requested via Google Apps Script.
  - Paginated lazy thumbnail loading, one-click individual file downloads, retry recovery, and pure-JS CRC-32 ZIP export.
- **Clean Export Quality Options**:
  - Select **`Normal`** or **`Highest`** quality across Admin, Leader View, and Client Portals (for both Frame Posters and MP4 Reel + PNG composites).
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
| `app.js`                      | Consolidated application state, SHA-256 security gates, IndexedDB persistence, 500-leader directory, MP4+PNG compositor, unlimited Google Drive chunk/Blob streaming sync, Client Portal, Share Gallery & A4 PDF bill generator |
| `styles.css`                  | Route-guard visibility rules, `content-visibility: auto`, `.glass-clean`/`.glass-card` dark glass styling, `.aspect-4-5`, safe-area mobile utilities, and `overflow-x: clip` scroll preservation                                |
| `route-guard.js`              | Pre-render query guard switching `is-client-link` / `is-share-link` on `?leader=` and `?share=` URLs to prevent admin UI flashes                                                                                                |
| `tailwind-config.js`          | Tailwind CSS CDN theme extension matching `oscaindia.com`                                                                                                                                                                       |
| `manifest.webmanifest`        | PWA manifest configuring `standalone` display, theme colors, shortcuts, and official icons                                                                                                                                      |
| `sw.js`                       | Service Worker for offline app-shell caching while bypassing Google Apps Script (`script.google.com`) and verification files                                                                                                    |
| `googlef5157d5a05adca06.html` | Google Search Console HTML site ownership verification file                                                                                                                                                                     |
| `README.md`                   | Project documentation and setup guide                                                                                                                                                                                           |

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

1. Upload all files from the project root directory to your static web host (e.g., `https://studio.oscaindia.com/`). Ensure HTTPS is enabled so mobile and desktop browsers support PWA installation.
2. Keep `googlef5157d5a05adca06.html` at the site root (`https://studio.oscaindia.com/googlef5157d5a05adca06.html`) to retain Google Search Console verification.
3. Set `ADMIN_ACCESS_PASSWORD_CUSTOM` and `DEFAULT_GDRIVE_URL` inside `app.js` prior to public deployment if customizing the Admin password or pre-linking a Drive Web App endpoint.
