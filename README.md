# Vending (Cloudflare Worker + D1)
Step 1: board polls /d/poll every ~1.5 s. Step 2 (later): WebSocket.
Files: worker.js (server), wrangler.jsonc, package.json | app.py cloud.py robo.py (board code, fetched by board updater)
Secrets (Cloudflare dashboard > Worker > Settings > Variables and Secrets): DEVICE_KEY, ADMIN_PASSWORD
Pages: / (public button, 5 s global cooldown) , /admin (password login, cookie, stock/sales/refill/reboot)
Device API (header X-Key): GET /d/poll?s=<stock> -> NO|GO|RF|RB ; GET /d/log
Free plan: 100k requests/day; 1.5 s polling = 57,600/day.
Tested only in simulation (node + sqlite mock of D1, python stubs). Not deployed.
