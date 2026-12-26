// One icon set (Lucide) behind the names the app already uses.
import {
  Activity, AppWindow, ArrowLeftRight, Binary, Bell, Cable, ChartColumn, Check, ChevronDown, CircleHelp, Database, Download, LogOut,
  ExternalLink, EyeOff, FileText, Funnel, Globe, HardDrive, History, Info, LayoutDashboard, Laptop, Monitor, Network,
  Pause, Play, Plug, RefreshCw, Router, Search, Server, Settings, Skull, Trash2, TriangleAlert, Upload, X,
} from 'lucide-react'

const ICONS = {
  chevronDown: ChevronDown,
  logout: LogOut,
  overview: LayoutDashboard,
  alerts: TriangleAlert,
  traffic: ArrowLeftRight,
  packets: Binary,
  map: Network,
  devices: Monitor,
  analytics: ChartColumn,
  settings: Settings,
  upload: Upload,
  download: Download,
  search: Search,
  bell: Bell,
  close: X,
  filter: Funnel,
  trash: Trash2,
  file: FileText,
  plug: Plug,
  router: Router,
  server: Server,
  client: Laptop,
  windows: AppWindow,
  attacker: Skull,
  dns: Globe,
  unknown: CircleHelp,
  refresh: RefreshCw,
  external: ExternalLink,
  info: Info,
  capture: HardDrive,
  sensor: Activity,
  database: Database,
  pause: Pause,
  play: Play,
  check: Check,
  link: Cable,
  hidden: EyeOff,
  history: History,
}

export default function Icon({ name, className = 'nav-icon', size, title }) {
  const Component = ICONS[name] ?? CircleHelp
  return <Component className={className} size={size} strokeWidth={1.75} aria-hidden={title ? undefined : true} aria-label={title} />
}
