# NetGuard SOC Dashboard

A dashboard for looking at the traffic captured in the NetGuard lab: the flows, the packets,
and the attacks the pipeline found.

| Folder | What it is |
|---|---|
| `dashboard/Frontend/` | The dashboard (React + Vite), this folder. Everything below about `npm` runs here. |
| `dashboard/backend/` | The offline-analysis server (Python): uploads, jobs, flows, alerts. See [backend/README.md](../backend/README.md). |

## How to open it

You need [Node.js](https://nodejs.org) installed.

1. Open a terminal in the repository's top folder.
2. Run:

   ```
   cd dashboard/Frontend
   npm install
   npm run dev
   ```

   `npm install` is needed the first time only.
3. Open the address it prints, usually <http://localhost:5173>.
4. The first page is **Sign in**. Accounts are not ready yet, so click
   **Continue without signing in**.

## How to upload files

1. Open **Data sources** in the menu on the left.
2. Choose **Opened files**.
3. Drag your files onto **Drop files here**, or click **Choose files**.

Files you can open:

| File | Example |
|---|---|
| Flow CSV | `*.pcap_Flow.csv` (from CICFlowMeter or the repo's flow extractor) |
| NetGuard records | `.json` or `.jsonl` |
| Packet capture | `.pcap` or `.pcapng` |

The files are read inside your browser only; nothing is sent anywhere. They stay open after you
refresh the page. To close one, click the bin icon next to it.

After that, every tab shows the data from these files.

## How to upload captures to the backend (analysed on the server)

This uses the Python backend in `dashboard/backend/` (see [backend/README.md](../backend/README.md)).

1. Start the backend in one terminal, from the repository's top folder:

   ```
   cd dashboard/backend
   .venv\Scripts\python -m app serve
   ```

2. Start the dashboard in a second terminal (`cd dashboard/Frontend`, then `npm run dev`) and open it.
3. On the sign-in page, click **Use the offline-analysis backend instead**, then sign in with
   your backend account.
4. Open **Data sources**. Under **Uploads and analysis jobs**, drop `.pcap` / `.pcapng` files or
   click **Choose captures** (Tier 2 or 3). The upload bar shows progress, and each capture's job
   (waiting → indexing % → analysed) updates by itself.
5. When classified results are imported (`python -m app import-results`), every page reloads
   them by itself. Alert status (acknowledge / close) is saved on the backend.

The dashboard reaches the backend through `/offline-api` (port 8091; change it with
`NETGUARD_OFFLINE_URL` in `dashboard/Frontend/.env`). It shows the newest 20,000 flows; choose a session in
**Filters** to narrow the view.

## What each tab shows

| Tab | What you see there |
|---|---|
| **Overview** | A summary: how many flows and packets, how many are attacks, how many are **Unclassified** (no label from the pipeline), open alerts, traffic over time, flows by label, protocols, and the top sources, destinations and ports. |
| **Alerts** | The attacks the pipeline found, grouped by attack type, source and destination. Tabs at the top split them by severity. Click an alert to see its timeline and flows. |
| **Hunt** | Every flow (connection) in one table. You can group them by conversation, destination or service, click a row for its details, and export what you see with **Export CSV**. |
| **PCAP** | The packets inside the opened `.pcap` files. Filter by protocol, click a packet to see its headers and raw bytes, follow a whole conversation, or copy a filter for tcpdump. |
| **Network map** | A drawing of the lab: routers, clients, attackers and servers, with lines for who talked to whom. Red lines are attacks. |
| **Devices** | Every device, split into servers, clients, attackers, routers and devices outside the lab. Click one to see its alerts, who it talked to, and its timeline. |
| **Analytics** | Numbers by label, protocol, port and time, and a comparison of two time periods or two capture sessions. |
| **Data sources** | Where the data comes from: opened files, or the NetGuard service (live). Live mode is still in progress. |
| **Settings** | The service token, how often to refresh, and the name shown when you are not signed in. |

**Filters** (top left) narrows what every tab shows: capture session, time range, source and
destination IP, protocol and label. You can also type a device's IP or name there to open its
page. Each active filter shows as a small chip next to the button; click its ✕ to remove it.
