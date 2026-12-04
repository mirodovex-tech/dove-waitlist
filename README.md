# Dove Waitlist

Monochrome live waiting list site for **Dove (Mirodove)** featuring:
- **Join Waitlist** card matching the Dove app sign-in design
- **Live Waiting Count** starting at **5,676** and incrementing in real time as people register
- **Live Site Visitor Tracking** (active visitors online right now + total visits via SSE)
- **Share & Climb Referral Boost** where sharing your link and referring friends moves your rank higher up the waitlist

## Deploy on Sevalla
1. Push this folder (`dove-waitlist`) to a GitHub repository.
2. In **Sevalla** (`https://app.sevalla.com`), create an **Application** pointing to that repository (`Dockerfile` build, port `8080`).
3. Optional: attach a persistent volume at `/app/data` to preserve registrations across container redeploys.
