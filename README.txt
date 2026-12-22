VynaaKH V9 — NEW, INDEPENDENT WEBSITE (Render backend)
====================================================
Based on the exact V8 member page, retaining the 72 video collection,
search, saves, authorized offline media, membership, autoplay, local audio,
custom background and logo. The old V8 service is NOT modified.

1. Create a NEW GitHub repo (suggested: vynaakh-v9).
   Extract this ZIP and upload ALL files INSIDE it to the NEW repo root.
   Do not upload them to the old vynaagrab repository.
2. Create a NEW Render Web Service from the new repo.
   Name: vynaakh-v9 (suggested; verify assigned HTTPS URL).
   Runtime: Docker. Choose an available plan (Free for testing if available).
3. Create a separate PostgreSQL database for V9 using a suitable provider and
   copy its private PostgreSQL URI with SSL. Do NOT reuse the V8 database:
   separate databases keep user keys and sessions independent.
   Add these Render Environment variables:
      LICENSE_DATABASE_URL = your new PostgreSQL URI
      LICENSE_OWNER_PASSWORD = your NEW random private password (24+ chars)
      VYNAA_FRONTEND_ORIGINS = https://vynaakh-v9.netlify.app
   Replace the origin with the actual NEW Netlify website address when known;
   do not add a trailing path. Use comma-separated explicit HTTPS origins if needed.
   Do not share either secret in screenshots, GitHub or chat.
   Never set LICENSE_LOCAL_TEST in production.
4. Deploy. Verify https://YOUR-NEW-RENDER-URL/license/health returns
   status ok and membership true. Then visit /license/admin, log in with
   the private Owner password, generate new permanent or timed access keys.
   Old V8 keys remain on V8 and are not automatically imported.
5. Follow the matching V9 Netlify ZIP README. If Render assigned a different
   service URL, edit config.js before publishing the frontend.
   Add the new Netlify domain to your Google YouTube API key restrictions
   or create a separate browser-restricted key for V9. Put it in Settings.
   Do not expose any server-side secret in the frontend.
6. On V9: click a video from Home/Search/Up next to play in the app. The
   minimized YouTube dock is only a compact resume row; it pauses/stops the
   embedded player while browsing and restores the approximate position.
   YouTube's own links, logo, ads, and end screen remain functional. The
   official player may still open YouTube when its own links are clicked.
   Native authorized MP4/MP3 audio mode remains available; OS support varies.
7. Keep V8 project, Render service, database and deploys intact. Hosting
   allowances may be shared between projects in your account. The suggested
   names are not registered or reserved. Test on your phone after deployment.

Tests: JavaScript syntax, HTML identifiers, unchanged seed list, 11 Python
API and SQLite local-test integration tests passed. Production PostgreSQL,
real YouTube playback and mobile deployment not tested here.
