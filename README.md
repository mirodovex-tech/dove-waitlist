# Dove (Mirodove) Waitlist

Standalone monochrome waiting list website built for **Dove / Mirodove**, designed to match the app's light-mode black-and-white aesthetic and deploy cleanly on **Sevalla**.

Live URL: `https://dove-waitlist-79zsy.sevalla.app/`

## Features
- **Exact Dove Branding & Form UI**: Uses Dove's SVG mark and `bad-cheetah-74`-styled **Join Waitlist** card.
- **Live Telemetry**: Starts at **5,676** people waiting and live-streams site visitors, total visits, and new registrations via Server-Sent Events (`/api/stream`).
- **Real Referral & Share Climbing**: Every share channel (`+5`), unique referral link click (`+5`), and referred signup (`+25`) genuinely moves the member higher up the waitlist (`max(1, basePosition - boostSpots)`).
- **Private Admin Dashboard (`/admin`)**: Protected by `ADMIN_KEY`, showing all registered users, goals, referral stats, live search/sorting, and one-click CSV export (`/api/admin/export.csv`) with `X-Robots-Tag: noindex, nofollow`.
- **Google Search & Search Console Ready**: Serves `/robots.txt`, dynamic `/sitemap.xml`, `canonical` link, Open Graph / Twitter cards, JSON-LD `WebSite` + `SoftwareApplication` structured data, and automatic Google Search Console verification injection.

## Environment Variables
- `PORT` (default `8080`)
- `HOST` (default `0.0.0.0`)
- `DATA_DIR` (default `./data`; mount a persistent disk at `/app/data` on Sevalla if not using PostgreSQL)
- `DATABASE_URL` (PostgreSQL connection string for persistent waitlist entries & metrics)
- `ADMIN_KEY` (required to unlock `/admin` and `/api/admin/*`)
- `PUBLIC_URL` (optional; defaults to `https://dove-waitlist-79zsy.sevalla.app`)
- `GOOGLE_SITE_VERIFICATION` (optional; paste either your Google Search Console meta `content` token or `googleXXXXXXXX.html` filename)

## Google Search Console Setup (3 Steps)
1. Go to [Google Search Console](https://search.google.com/search-console) → **Add property** → **URL prefix** → enter `https://dove-waitlist-79zsy.sevalla.app/`.
2. Choose **HTML tag** (or **HTML file**), copy the token (or filename), add it to Sevalla Environment Variables as `GOOGLE_SITE_VERIFICATION`, redeploy, and click **Verify**.
3. Open **Sitemaps** in Search Console, submit `sitemap.xml`, and use **URL Inspection → Request Indexing** on `https://dove-waitlist-79zsy.sevalla.app/`.
