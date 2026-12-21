# Dashboard (`dashboard/`)

*Status: Phase 3 implemented and verified (`tsc -b && vite build`). Microsoft Entra ID sign-in (Phase 5), AI findings view (Phase 6) and isolation approval controls (Phase 7) are planned next.*

## Stack and design choices

- **React, TypeScript and Vite:** Strict TypeScript interfaces (`src/types.ts`) mirror the Spring Boot REST DTOs, catching schema mismatches at compile time while keeping builds fast.
- **Vanilla CSS (`src/index.css`):** Custom precision light-mode console palette with semantic risk colors (`low`, `medium`, `high`, `critical`) and monospace typography (`JetBrains Mono`) for IPs, MACs, ports and banners.
- **Untrusted text handling:** Device hostnames, banners, HTTP titles and software hints render strictly as React text nodes (no `dangerouslySetInnerHTML`) inside clearly badged "Untrusted device text" boxes.
- **Live updates:** Connects to `/api/events/stream` (SSE) to refresh immediately when new scans arrive, with automatic 15-second polling fallback.
- **Nginx container (`Dockerfile` and `nginx.conf`):** Serves the static production bundle on port 3000 in Docker Compose and reverse-proxies `/api/` (with unbuffered SSE) to the Spring Boot platform container.

## Local development

```bash
cd dashboard
npm install
npm run dev
```

For production build check:

```bash
npm run build
```
