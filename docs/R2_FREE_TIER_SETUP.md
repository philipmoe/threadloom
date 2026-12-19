# Free-Tier Cloudflare R2 Setup (3 Minutes, $0/month)

`chatsync` is open-source and has **no hosted backend**. To sync chats even when your other PC is closed or on a different Wi-Fi network, you connect **your own** free Cloudflare R2 bucket (or any S3-compatible store such as Backblaze B2 or MinIO).

## Cloudflare R2 Free Tier (Standard Storage)
- **10 GB-month** storage free
- **1,000,000 Class A operations/month** (writes/lists) free
- **10,000,000 Class B operations/month** (reads/heads) free
- **$0.00 unlimited egress**
- *Note:* Cloudflare requires a payment method on file even if you stay inside the free tier. Want **no credit card**? Use **Backblaze B2** (10 GB free, no card required, 3× stored volume free egress) with its S3 endpoint URL.

## Setup Steps
1. Open the Cloudflare Dashboard → **R2 Object Storage** → **Create bucket** (e.g., `chatsync-private`). Keep it **private** (do NOT enable public access).
2. Go to **R2 → Manage API Tokens → Create API Token**.
3. Choose permission: **Object Read & Write**, scoped strictly to your `chatsync-private` bucket.
4. Copy:
   - **Account ID** (endpoint URL: `https://<ACCOUNT_ID>.r2.cloudflarestorage.com`)
   - **Bucket Name**
   - **Access Key ID**
   - **Secret Access Key**
5. In the `chatsync` tray menu → **Open Dashboard…** → **Sync Mode & R2 Setup**, paste these values and click **Save & Test**. Your secret key is saved in your **OS Keyring**, never in plaintext config.

## How `chatsync` Keeps You Far Below Free Limits (~1–2% usage)
- **Direct Wi-Fi first:** When both PCs are awake on the same Wi-Fi in `Auto` mode, `chatsync` transfers directly over your LAN and skips R2 during active turns.
- **No `LIST` polling:** Polling uses `GET`/`HEAD` with `If-None-Match` (ETag) on a single per-device pointer key `heads/<device_id>.enc` (Class B only, 0 Class A ops).
- **Packed deltas:** Multiple updates coalesce into one Zstd-compressed, XChaCha20-Poly1305 encrypted pack per flush.
- **Local circuit breaker:** Built-in monthly operation meter warns at 80% and auto-pauses cloud pushes before crossing free limits.
