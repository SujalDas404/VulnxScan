# Cyber Security Port Scanner

A web-based vulnerability and port intelligence scanner with a React frontend and Node.js backend.
It analyzes target IPs/domains and returns open-port risk insights using InternetDB and HackerTarget (both no-key).

## Tech Stack

- React 18
- TypeScript
- Vite
- Tailwind CSS
- shadcn/ui (Radix UI components)
- Node.js + Express
- Axios
- Vitest + Testing Library

## Work Done

- Built a multi-phase scanner UI (input -> scanning -> results).
- Added backend API (`/api/scan`) with server-side target validation.
- Implemented DNS/IP resolution for domain targets.
- Integrated real scan data sources:
  - InternetDB (free, no key)
  - HackerTarget Nmap API (free, no key fallback)
- Mapped exposed ports to risk levels, attack vectors, and remediation guidance.
- Added host-level CVE exposure handling and risk escalation logic.
- Added health endpoint (`/api/health`) and local full-stack dev workflow.

## API Sources

- InternetDB (free, no key)
- HackerTarget Nmap API (free, no key)

## Getting Started

```sh
npm install
npm run dev:full
```

Frontend runs on `http://localhost:8080` (Vite default) and backend on `http://localhost:3001`.

To run frontend/backend separately:

```sh
npm run dev
npm run server
```

## Environment Variables

Create a `.env` file in the project root:

```env
PORT=3001
```

## Authors

- Anish
- Sujal
