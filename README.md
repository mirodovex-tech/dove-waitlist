# Dove (Mirodove) Waitlist

Standalone monochrome waiting list website built for **Dove / Mirodove**, designed to match the app's light-mode black-and-white aesthetic and deploy cleanly on **Sevalla**.

## Features
- **Exact Dove Branding & Form UI**: Uses Dove's SVG mark and `bad-cheetah-74`-styled **Join Waitlist** card.
- **Live Telemetry**: Starts at **5,676** people waiting and live-streams site visitors, total visits, and new registrations via Server-Sent Events (`/api/stream`).
- **Real Referral & Share Climbing**: Every share channel (`+5`), unique referral link click (`+5`), and referred signup (`+25`) genuinely moves the member higher up the waitlist (`max(1, basePosition - boostSpots)`).
- **Private Admin Dashboard (`/admin`)**: Protected by `ADMIN_KEY`, showing all registered users, goals, referral stats, live search/sorting, and one-click CSV export (`/api/admin/export.csv`).

## Environment Variables
- `PORT` (default `8080`)
- `HOST` (default `0.0.0.0`)
- `DATA_DIR` (default `./data`; mount a persistent disk at `/app/data` on Sevalla)
- `ADMIN_KEY` (required to unlock `/admin` and `/api/admin/*`)
