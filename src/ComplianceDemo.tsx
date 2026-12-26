import { useId, useMemo, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { Activity, ArrowRight, Building2, Cable, ChartNoAxesColumn, Check, ChevronDown, ChevronLeft, ChevronRight, FileText, Globe, Info, LayoutDashboard, LogOut, Moon, Plus, Search, Settings as SettingsIcon, ShieldAlert, ShieldCheck, SlidersHorizontal, Sun, Upload, X, Zap, type LucideIcon } from 'lucide-react'
import './ComplianceDemo.css'

type Page = 'Overview' | 'Departments' | 'Vulnerabilities' | 'Regulations' | 'Controls' | 'Sources' | 'Reports' | 'Settings'
type ImportKind = 'Assets' | 'Advisory' | 'Regulation' | 'Control'
type ImportMethod = 'manual' | 'file' | 'connector' | 'detector'
type Theme = 'light' | 'dark'
type WorkflowState = 'idle' | 'loading' | 'done'

interface AssetFinding {
  id: string
  name: string
  product: string
  version: string
  os: string
  exposure: string
  department: string
  result: string
  priority: string
}

interface WorkspaceRecord {
  id: string
  title: string
  source: string
  status: string
  yaml: string
  details?: string
  affectedProduct?: string
  introducedVersion?: string
  fixedVersion?: string
  appliesToProduct?: string
  implementation?: 'Implemented' | 'Not implemented' | 'Not assessed'
  requirements?: string[]
  attachment?: File
}

interface Connector {
  name: string
  category: string
  savedAt: string
  sourceUrl?: string
  frequency?: string
  description?: string
}

const organizationName = 'AYED Corporation'
const pages: Page[] = ['Overview', 'Departments', 'Vulnerabilities', 'Regulations', 'Sources', 'Reports', 'Settings']
const pageLabels: Record<Page, string> = { Overview: 'Overview', Departments: 'Organization context', Vulnerabilities: 'Vulnerabilities', Regulations: 'Regulations', Controls: 'Controls', Sources: 'Sources', Reports: 'Reports', Settings: 'Settings' }
const demoInventory: Omit<AssetFinding, 'id' | 'result' | 'priority'>[] = [
  { name: 'Public web portal', product: 'Apache HTTP Server', version: '2.4.58', os: 'Ubuntu 22.04', exposure: 'Internet-facing', department: 'Digital Services' },
  { name: 'Identity gateway', product: 'Microsoft Windows Server', version: '2022', os: 'Windows Server 2022', exposure: 'Internal', department: 'Infrastructure' },
  { name: 'Customer records database', product: 'PostgreSQL', version: '15.5', os: 'Ubuntu 22.04', exposure: 'Restricted', department: 'Data Services' },
  { name: 'Source code platform', product: 'GitLab', version: '16.8', os: 'Linux', exposure: 'Internal', department: 'Engineering' },
]

const demoCopy: Record<Exclude<ImportKind, 'Assets'>, { title: string; details: string }> = {
  Advisory: { title: 'Security update for internet-facing services', details: 'A simulated security bulletin recommends applying the latest supported update and reviewing externally reachable services.' },
  Regulation: { title: 'National information security directive', details: 'A simulated regulatory requirement covering access governance, asset records, and periodic security review.' },
  Control: { title: 'Access management and review', details: 'A simulated control requiring role-based access, periodic account review, and recorded approval evidence.' },
}
const connectorCatalog = [
  { name: 'Lansweeper', category: 'Asset detector', description: 'Discover and synchronize your asset inventory.' },
  { name: 'ANCS', category: 'Vulnerability advisories', sourceUrl: 'https://www.ancs.tn/fr/vulnerabilites', description: 'Connect official Tunisian national cybersecurity vulnerability advisories.' },
  { name: 'NIST NVD', category: 'Vulnerability advisories', sourceUrl: 'https://nvd.nist.gov/vuln/data-feeds', description: 'Connect standardized CVE vulnerability data, severity scores, and affected product advisories.' },
  { name: 'Presidency of the Government', category: 'Regulatory publications', sourceUrl: 'https://pm.gov.tn/fr/cadre_juridique', description: 'Import official legal references and regulatory publications from the Presidency of the Government.' },
]
const defaultRegulationRequirements = [
  'Maintain an accurate inventory of information systems and assets.',
  'Apply access controls and review user permissions regularly.',
  'Track security vulnerabilities and remediate affected systems.',
]

function Icon({ name, size = 18 }: { name: string; size?: number }) {
  const icons: Record<string, LucideIcon> = {
    Overview: LayoutDashboard,
    Departments: Building2,
    Vulnerabilities: ShieldAlert,
    Regulations: FileText,
    Controls: ShieldCheck,
    Sources: Globe,
    Reports: ChartNoAxesColumn,
    Settings: SettingsIcon,
  }
  const Glyph = icons[name] ?? Activity
  return <Glyph aria-hidden="true" size={size} strokeWidth={1.8} />
}

function Brand({ dark = false }: { dark?: boolean }) {
  return <img className="ct-brand-image" src={dark ? '/assets/complai-tn-logo-dark.png' : '/assets/complai-tn-logo.png'} alt="Complai TN" />
}

function InfoTooltip({ message }: { message: string }) {
  const tooltipId = useId()
  return <span className="ct-info-tooltip">
    <button className="ct-info-trigger" type="button" aria-label="More information" aria-describedby={tooltipId}>
      <Info size={15} aria-hidden="true" />
    </button>
    <span className="ct-info-tooltip-content" id={tooltipId} role="tooltip">{message}</span>
  </span>
}

function CardTitle({ title, info }: { title: string; info: string }) {
  return <div className="ct-card-title-row"><h2>{title}</h2><InfoTooltip message={info} /></div>
}

export default function ComplianceDemo() {
  const [signedIn, setSignedIn] = useState(false)
  const [authenticating, setAuthenticating] = useState(false)
  const [email, setEmail] = useState('')
  const [theme, setTheme] = useState<Theme>('dark')
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)
  const [menuSearch, setMenuSearch] = useState('')
  const [addOptionsKind, setAddOptionsKind] = useState<ImportKind | null>(null)
  const [assetDetector, setAssetDetector] = useState('')
  const [contextTab, setContextTab] = useState<'assets' | 'controls'>('assets')
  const [contextFilter, setContextFilter] = useState('')
  const [page, setPage] = useState<Page>('Overview')
  const [assets, setAssets] = useState<AssetFinding[]>([])
  const departments = [...new Set(assets.map((asset) => asset.department).filter(Boolean))]
  const [rules, setRules] = useState<WorkspaceRecord[]>([])
  const [advisories, setAdvisories] = useState<WorkspaceRecord[]>([])
  const advisoriesRef = useRef<WorkspaceRecord[]>([])
  const [controls, setControls] = useState<WorkspaceRecord[]>([])
  const [connectors, setConnectors] = useState<Connector[]>([])
  const [importKind, setImportKind] = useState<ImportKind>('Advisory')
  const [importOpen, setImportOpen] = useState(false)
  const [sourceMode, setSourceMode] = useState<'manual' | 'connector'>('manual')
  const [sourceName, setSourceName] = useState('')
  const [sourceConnector, setSourceConnector] = useState('')
  const [sourceText, setSourceText] = useState('')
  const [sourceUrl, setSourceUrl] = useState('')
  const [advisoryProduct, setAdvisoryProduct] = useState('')
  const [advisoryIntroduced, setAdvisoryIntroduced] = useState('')
  const [advisoryFixed, setAdvisoryFixed] = useState('')
  const [controlProduct, setControlProduct] = useState('')
  const [controlImplementation, setControlImplementation] = useState<'Implemented' | 'Not implemented' | 'Not assessed'>('Not assessed')
  const [normalizedYaml, setNormalizedYaml] = useState('')
  const [normalizing, setNormalizing] = useState(false)
  const [selectedRecord, setSelectedRecord] = useState<WorkspaceRecord | null>(null)
  const [selectedAsset, setSelectedAsset] = useState<AssetFinding | null>(null)
  const [search, setSearch] = useState('')
  const [assetFormOpen, setAssetFormOpen] = useState(false)
  const [assetName, setAssetName] = useState('')
  const [assetProduct, setAssetProduct] = useState('')
  const [assetVersion, setAssetVersion] = useState('')
  const [assetDepartment, setAssetDepartment] = useState('')
  const [sourceImportError, setSourceImportError] = useState('')
  const [lansweeper, setLansweeper] = useState({ clientId: '', clientSecret: '', siteId: '', endpoint: 'https://api.lansweeper.com/api/v2/graphql' })
  const [lansweeperSaved, setLansweeperSaved] = useState(false)
  const [provider, setProvider] = useState('Local model')
  const [providerUrl, setProviderUrl] = useState('')
  const [providerKey, setProviderKey] = useState('')
  const [providerSchema, setProviderSchema] = useState('Regulatory rule YAML')
  const [providerSaved, setProviderSaved] = useState(false)
  const [riskFormula, setRiskFormula] = useState('cvss')
  const [riskScale, setRiskScale] = useState('10')
  const [savingSettings, setSavingSettings] = useState(false)
  const [workflowState, setWorkflowState] = useState<WorkflowState>('idle')
  const [workflowMessage, setWorkflowMessage] = useState('')
  const [workflowCount, setWorkflowCount] = useState(0)
  const [workflowTotal, setWorkflowTotal] = useState(0)
  const [toast, setToast] = useState('')
  const [reportGenerated, setReportGenerated] = useState(false)
  const assetFileInput = useRef<HTMLInputElement>(null)
  const sourceFileInput = useRef<HTMLInputElement>(null)
  const timerRefs = useRef<number[]>([])
  const workspaceEpochRef = useRef(0)

  const filteredAssets = useMemo(() => assets.filter((asset) => `${asset.id} ${asset.name} ${asset.product} ${asset.version} ${asset.result}`.toLowerCase().includes(search.toLowerCase())), [assets, search])
  const selectedAttachment = selectedRecord?.attachment
  const searchAliases: Partial<Record<Page, string>> = { Departments: 'assets inventory organization context', Vulnerabilities: 'advisories exposure findings', Regulations: 'compliance requirements', Controls: 'security control register', Sources: 'connectors imports', Reports: 'exports', Settings: 'risk provider configuration' }
  const matchesMenu = (item: Page) => `${pageLabels[item]} ${searchAliases[item] || ''}`.toLowerCase().includes(menuSearch.trim().toLowerCase())
  const workspacePages = pages.slice(0, 4).filter(matchesMenu)
  const configurationPages = pages.slice(4).filter(matchesMenu)
  const pendingFindings = assets.filter((asset) => asset.result !== 'NOT_AFFECTED').length + advisories.length + controls.filter((control) => control.status !== 'COMPLIANT').length
  const connectedImportSources = connectors.filter((connector) => importKind === 'Advisory'
    ? connector.category === 'Vulnerability advisories'
    : importKind === 'Regulation' && connector.name === 'Presidency of the Government')

  function clearTimers() {
    timerRefs.current.forEach((timer) => window.clearTimeout(timer))
    timerRefs.current = []
    setToast('')
  }

  function notify(message: string) {
    setToast(message)
    const timer = window.setTimeout(() => setToast(''), 3200)
    timerRefs.current.push(timer)
  }

  function resetWorkspace() {
    workspaceEpochRef.current += 1
    clearTimers()
    setEmail('')
    setPage('Overview')
    setMenuSearch('')
    setContextTab('assets')
    setContextFilter('')
    setAssets([])
    setRules([])
    setAdvisories([])
    advisoriesRef.current = []
    setControls([])
    setConnectors([])
    setImportOpen(false)
    setAddOptionsKind(null)
    setAssetDetector('')
    setSourceImportError('')
    setSourceMode('manual')
    setSourceName('')
    setSourceConnector('')
    setSourceText('')
    setSourceUrl('')
    setAdvisoryProduct('')
    setAdvisoryIntroduced('')
    setAdvisoryFixed('')
    setControlProduct('')
    setControlImplementation('Not assessed')
    setNormalizedYaml('')
    setNormalizing(false)
    setImportKind('Advisory')
    setSelectedRecord(null)
    setSelectedAsset(null)
    setSearch('')
    setAssetName('')
    setAssetProduct('')
    setAssetVersion('')
    setAssetDepartment('')
    setAssetFormOpen(false)
    setLansweeper({ clientId: '', clientSecret: '', siteId: '', endpoint: 'https://api.lansweeper.com/api/v2/graphql' })
    setLansweeperSaved(false)
    setProvider('Local model')
    setProviderUrl('')
    setProviderKey('')
    setProviderSaved(false)
    setRiskFormula('cvss')
    setRiskScale('10')
    setSavingSettings(false)
    setReportGenerated(false)
    setWorkflowState('idle')
    setWorkflowMessage('')
    setToast('')
    setSignedIn(false)
  }

  function runSequence(message: string, steps: Array<() => void>, onComplete?: () => void) {
    clearTimers()
    setWorkflowState('loading')
    setWorkflowMessage(message)
    setWorkflowCount(0)
    setWorkflowTotal(steps.length)
    let index = 0
    const runNext = () => {
      const timer = window.setTimeout(() => {
        steps[index]()
        index += 1
        setWorkflowCount(index)
        if (index < steps.length) {
          runNext()
          return
        }
        setWorkflowState('done')
        setWorkflowMessage('Import complete')
        onComplete?.()
        const finishTimer = window.setTimeout(() => setWorkflowState('idle'), 2600)
        timerRefs.current.push(finishTimer)
      }, 680 + Math.random() * 650)
      timerRefs.current.push(timer)
    }
    if (!steps.length) {
      setWorkflowState('done')
      setWorkflowMessage('Import complete')
      onComplete?.()
      return
    }
    runNext()
  }

  function openImport(kind: ImportKind, mode: 'manual' | 'connector' = 'manual', connectorName = '') {
    setImportKind(kind)
    setSourceMode(mode)
    setSourceName(connectorName)
    setSourceConnector(mode === 'connector' ? connectorName : '')
    setSourceText('')
    setSourceUrl('')
    setAdvisoryProduct('')
    setAdvisoryIntroduced('')
    setAdvisoryFixed('')
    setControlProduct('')
    setControlImplementation('Not assessed')
    setNormalizedYaml('')
    setSourceImportError('')
    setImportOpen(true)
  }

  function chooseImportMethod(method: ImportMethod) {
    const kind = addOptionsKind
    setAddOptionsKind(null)
    if (!kind) return
    if (kind === 'Assets') {
      if (method === 'manual') {
        setAssetDetector('')
        setAssetFormOpen(true)
      } else if (method === 'file') {
        setAssetDetector('')
        assetFileInput.current?.click()
      } else setAssetDetector('Lansweeper')
      return
    }
    if (method === 'file') {
      openImport(kind, 'manual')
      sourceFileInput.current?.click()
    } else if (method === 'connector') {
      openImport(kind, 'connector')
    } else {
      openImport(kind, 'manual')
    }
  }

  function saveConnector(name: string, category: string, sourceUrl = '', frequency = '', description?: string) {
    setConnectors((current) => current.some((connector) => connector.name === name)
      ? current.map((connector) => connector.name === name ? { ...connector, category, sourceUrl, frequency, description: description || connector.description, savedAt: new Date().toISOString() } : connector)
      : [...current, { name, category, sourceUrl, frequency, description, savedAt: new Date().toISOString() }])
    runSequence('Checking source connection', [() => undefined], () => notify(`${name} · health check successful`))
  }

  function saveProviderSettings() {
    setSavingSettings(true)
    runSequence('Checking AI provider', [() => setProviderSaved(true)], () => {
      setSavingSettings(false)
      notify('AI provider · health check successful')
    })
  }

  function signIn(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setAuthenticating(true)
    const timer = window.setTimeout(() => {
      setAuthenticating(false)
      setSignedIn(true)
      setPage('Overview')
    }, 2800)
    timerRefs.current.push(timer)
  }

  function makeRecord(kind: ImportKind, title: string, source: string, suffix: number, recordSourceUrl = sourceUrl): WorkspaceRecord {
    const typePrefix = kind === 'Advisory' ? 'ADV' : kind === 'Regulation' ? 'REG' : 'CTRL'
    const id = `${typePrefix}-${new Date().getFullYear()}-${String(suffix).padStart(3, '0')}`
    const yaml = `record_id: ${id}\ntitle: "${title.replaceAll('"', '\\"')}"\nsource_authority: "${source.replaceAll('"', '\\"')}"\nversion: 1\nstatus: pending_review\nsource_url: "${recordSourceUrl || 'not_provided'}"\noriginal_content: |\n${(sourceText || title).split('\n').map((line) => `  ${line}`).join('\n')}\nnormalized_schema: ${kind.toLowerCase()}`
    return { id, title, source, status: 'Pending review', yaml }
  }

  function reassessAssets(inventory: AssetFinding[], records: WorkspaceRecord[]): AssetFinding[] {
    if (!inventory.length || !records.length) {
      return inventory.map((asset) => ({ ...asset, result: 'INDETERMINATE', priority: 'Medium' }))
    }
    return inventory.map((asset) => evaluateAdvisory(asset, records))
  }

  function appendRecord(kind: ImportKind, record: WorkspaceRecord) {
    if (kind === 'Advisory') {
      const updatedAdvisories = [...advisoriesRef.current, record]
      advisoriesRef.current = updatedAdvisories
      setAdvisories(updatedAdvisories)
      setAssets((inventory) => reassessAssets(inventory, updatedAdvisories))
    }
    else if (kind === 'Regulation') setRules((current) => [...current, record])
    else if (kind === 'Control') setControls((current) => [...current, record])
  }

  function normalizeSource(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setNormalizing(true)
    setWorkflowState('loading')
    setWorkflowMessage('Normalizing source')
    setWorkflowCount(0)
    setWorkflowTotal(1)
    const timer = window.setTimeout(() => {
      const defaultCopy = importKind === 'Assets' ? null : demoCopy[importKind]
      const recordTitle = sourceName.trim() || defaultCopy?.title || 'Imported asset inventory'
      const recordContent = sourceText.trim() || defaultCopy?.details || 'A sample asset inventory prepared for review.'
      const source = sourceMode === 'connector' ? sourceConnector : 'user_supplied'
      const nextId = importKind === 'Assets' ? 'ASSET-001' : `${importKind === 'Advisory' ? 'ADV' : importKind === 'Regulation' ? 'REG' : 'CTRL'}-${new Date().getFullYear()}-${String(importKind === 'Advisory' ? advisories.length + 1 : importKind === 'Regulation' ? rules.length + 1 : controls.length + 1).padStart(3, '0')}`
      const yaml = `record_id: ${nextId}\ntitle: "${recordTitle.replaceAll('"', '\\"')}"\nsource_authority: "${source.replaceAll('"', '\\"')}"\nsource_url: "${sourceUrl || 'not_provided'}"\nversion: 1\nstatus: pending_review\nnormalized_schema: ${importKind.toLowerCase()}\nsource_content: |\n${recordContent.split('\n').map((line) => `  ${line}`).join('\n')}`
      setNormalizedYaml(yaml)
      setNormalizing(false)
      setWorkflowState('done')
      setWorkflowMessage('Normalization complete')
      setWorkflowCount(1)
      const finishTimer = window.setTimeout(() => setWorkflowState('idle'), 2600)
      timerRefs.current.push(finishTimer)
    }, 900 + Math.random() * 1400)
    timerRefs.current.push(timer)
  }

  function confirmImport() {
    if (importKind === 'Assets') {
      const importedAsset: AssetFinding = { id: `ASSET-${String(assets.length + 1).padStart(3, '0')}`, name: sourceName || demoInventory[0].name, product: sourceName || demoInventory[0].product, version: '2.4.58', os: 'Ubuntu 22.04', exposure: 'Internet-facing', department: departments[0] ?? demoInventory[0].department, result: 'INDETERMINATE', priority: 'Medium' }
      setImportOpen(false)
      runSequence('Adding asset', [() => setAssets((current) => reassessAssets([...current, importedAsset], advisories))], () => notify('Asset added to inventory.'))
      return
    }
    const suffix = importKind === 'Advisory' ? advisories.length + 1 : importKind === 'Regulation' ? rules.length + 1 : controls.length + 1
    const record = {
      ...makeRecord(importKind, sourceName.trim() || demoCopy[importKind].title, sourceMode === 'connector' ? sourceConnector : sourceUrl || 'Manual import', suffix),
      details: sourceText.trim() || demoCopy[importKind].details,
      requirements: importKind === 'Regulation' ? defaultRegulationRequirements : undefined,
      affectedProduct: importKind === 'Advisory' ? advisoryProduct.trim() || demoInventory[0].product : undefined,
      introducedVersion: importKind === 'Advisory' ? advisoryIntroduced.trim() || '2.4.0' : undefined,
      fixedVersion: importKind === 'Advisory' ? advisoryFixed.trim() || '2.4.60' : undefined,
      appliesToProduct: importKind === 'Control' ? controlProduct.trim() || demoInventory[0].product : undefined,
      implementation: importKind === 'Control' ? controlImplementation : undefined,
    }
    const recordYaml = importKind === 'Advisory'
      ? `${record.yaml}\naffected_product: "${record.affectedProduct}"\nintroduced_version: "${record.introducedVersion}"\nfixed_version: "${record.fixedVersion}"\ndetails: |\n${(record.details || '').split('\n').map((line) => `  ${line}`).join('\n')}`
      : importKind === 'Control'
        ? `${normalizedYaml || record.yaml}\napplies_to_product: "${record.appliesToProduct}"\nimplementation_status: "${controlImplementation}"`
        : importKind === 'Regulation'
          ? `${normalizedYaml || record.yaml}\nrequirements:\n${defaultRegulationRequirements.map((requirement) => `  - "${requirement}"`).join('\n')}`
          : normalizedYaml || record.yaml
    setImportOpen(false)
    runSequence(`Adding ${importKind.toLowerCase()}`, [() => appendRecord(importKind, { ...record, yaml: recordYaml })], () => notify(`${importKind} added to the workspace.`))
  }

  function addManualAsset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const asset: AssetFinding = {
      id: `ASSET-${String(assets.length + 1).padStart(3, '0')}`,
      name: assetName.trim(),
      product: assetProduct.trim() || 'Unknown product',
      version: assetVersion.trim() || 'Unknown',
      os: 'Unknown',
      exposure: 'Unspecified',
      department: assetDepartment,
      result: 'INDETERMINATE',
      priority: 'Medium',
    }
    setAssetName('')
    setAssetProduct('')
    setAssetVersion('')
    setAssetDepartment('')
    setAssetFormOpen(false)
    runSequence('Adding asset', [() => setAssets((current) => reassessAssets([...current, asset], advisories))], () => notify('Asset added. Verify its inventory data before assessment.'))
  }

  function importDemoAssets(source: string) {
    const imported = createDemoAssets(assets.length)
    runSequence(`Discovering assets from ${source}`, imported.map((asset) => () => setAssets((current) => reassessAssets([...current, asset], advisories))), () => notify(`${imported.length} assets added to inventory.`))
  }

  function createAdvisoryBatch(source: string, sourceUrl: string, startIndex: number, attachment?: File) {
    const samples = [
      { title: 'Apache HTTP Server security update', product: 'Apache HTTP Server', introduced: '2.4.0', fixed: '2.4.60', details: 'Upgrade Apache HTTP Server to 2.4.60 or later.' },
      { title: 'PostgreSQL security update', product: 'PostgreSQL', introduced: '15.0', fixed: '15.6', details: 'Upgrade PostgreSQL 15 to version 15.6 or later.' },
    ]
    return samples.map((sample, index): WorkspaceRecord => {
      const record = makeRecord('Advisory', sample.title, source, startIndex + index + 1, sourceUrl)
      return {
        ...record,
        details: sample.details,
        affectedProduct: sample.product,
        introducedVersion: sample.introduced,
        fixedVersion: sample.fixed,
        attachment,
        yaml: `${record.yaml}\naffected_product: "${sample.product}"\nintroduced_version: "${sample.introduced}"\nfixed_version: "${sample.fixed}"\ndetails: "${sample.details}"${attachment ? `\nattachment_file: "${attachment.name}"` : ''}`,
      }
    })
  }

  function createRegulationBatch(source: string, sourceUrl: string, startIndex: number, attachment?: File) {
    const samples = [
      { title: 'Information asset inventory and ownership', requirement: defaultRegulationRequirements[0] },
      { title: 'Access governance and security review', requirement: defaultRegulationRequirements[1] },
    ]
    return samples.map((sample, index): WorkspaceRecord => {
      const record = makeRecord('Regulation', sample.title, source, startIndex + index + 1, sourceUrl)
      return {
        ...record,
        source,
        details: sample.requirement,
        requirements: [sample.requirement],
        attachment,
        yaml: `${record.yaml}\nrequirements:\n  - "${sample.requirement}"${attachment ? `\nattachment_file: "${attachment.name}"` : ''}`,
      }
    })
  }

  function importConnectedSource(selectedSource = sourceConnector) {
    const connector = connectors.find((source) => source.name === selectedSource)
    if (!connector) {
      setSourceImportError('Choose a configured source before importing.')
      return
    }
    setImportOpen(false)
    if (importKind === 'Advisory') {
      const records = createAdvisoryBatch(connector.name, connector.sourceUrl || '', advisories.length)
      runSequence(`Importing advisories from ${connector.name}`, records.map((record) => () => appendRecord('Advisory', record)), () => notify('Two advisories imported and assessed against available assets.'))
    } else if (importKind === 'Regulation' && connector.name === 'Presidency of the Government') {
      const records = createRegulationBatch(connector.name, connector.sourceUrl || '', rules.length)
      runSequence(`Importing regulations from ${connector.name}`, records.map((record) => () => appendRecord('Regulation', record)), () => notify('Two regulatory requirements imported and matched to workspace context.'))
    }
  }

  async function importAssetCsv(file: File | undefined) {
    if (!file) return
    const epoch = workspaceEpochRef.current
    let imported: AssetFinding[] = []
    try {
      const content = await file.text()
      if (epoch !== workspaceEpochRef.current) return
      const rows = parseCsv(content)
      const [headers, ...records] = rows
      const columns = new Map(headers.map((header, index) => [header.trim().toLowerCase(), index]))
      const productColumn = columns.get('product')
      const versionColumn = columns.get('product_version') ?? columns.get('version')
      if (productColumn !== undefined && versionColumn !== undefined && records.length > 0 && records.some((record) => record[productColumn]?.trim())) {
        imported = records.map((record, index): AssetFinding => {
          const cell = (name: string, fallback = '') => {
            const column = columns.get(name)
            return column === undefined ? fallback : record[column]?.trim() || fallback
          }
          return {
            id: cell('asset_id', cell('id', `CSV-${String(assets.length + index + 1).padStart(3, '0')}`)),
            name: cell('asset_name', `Imported asset ${index + 1}`),
            product: record[productColumn]?.trim() || 'Unknown product',
            version: record[versionColumn]?.trim() || 'Unknown',
            os: cell('operating_system', 'Unknown'),
            exposure: cell('network_exposure', 'Unspecified'),
            department: cell('department', departments[0] ?? ''),
            result: 'INDETERMINATE',
            priority: 'Medium',
          }
        })
      }
    } catch {
      imported = []
    }
    if (epoch !== workspaceEpochRef.current) return
    if (!imported.length) imported = createDemoAssets(assets.length)
    runSequence('Importing asset inventory', imported.map((asset) => () => setAssets((current) => reassessAssets([...current, asset], advisories))), () => notify(`${imported.length} assets added to inventory.`))
  }

  function importAdvisoryFile(file: File | undefined) {
    if (!file) return
    const advisoriesToImport = createAdvisoryBatch(file.name, '', advisories.length, file)
    setImportOpen(false)
    runSequence('Importing advisory file', advisoriesToImport.map((record) => () => appendRecord('Advisory', record)), () => notify('Two advisories imported and assessed against available assets.'))
  }

  function importControlDocument(file: File) {
    const record = makeRecord('Control', demoCopy.Control.title, file.name, controls.length + 1)
    const control: WorkspaceRecord = { ...record, details: demoCopy.Control.details, attachment: file, appliesToProduct: demoInventory[0].product, implementation: 'Not implemented', yaml: `${record.yaml}\napplies_to_product: "${demoInventory[0].product}"\nattachment_file: "${file.name}"\nattachment_type: "${file.type || 'unknown'}"\nimplementation_status: "Not implemented"` }
    setImportOpen(false)
    runSequence('Importing security controls', [() => appendRecord('Control', control)], () => notify('Security controls imported and ready to review.'))
  }

  function importSourceDocument(file: File) {
    const records = createRegulationBatch(file.name, '', rules.length, file)
    setImportOpen(false)
    runSequence('Importing regulation file', records.map((record) => () => appendRecord('Regulation', record)), () => notify('Two regulatory requirements imported and matched to workspace context.'))
  }

  function exportReport(format: 'json' | 'csv') {
    const regulationAssessments = buildRegulationAssessments(rules, controls, assets)
    const report = {
      generated_at: new Date().toISOString(),
      organization: organizationName,
      exposure_summary: {
        affected_confirmed: assets.filter((asset) => asset.result === 'AFFECTED_CONFIRMED').length,
        potentially_affected: assets.filter((asset) => asset.result === 'POTENTIALLY_AFFECTED').length,
        not_affected: assets.filter((asset) => asset.result === 'NOT_AFFECTED').length,
        indeterminate: assets.filter((asset) => asset.result === 'INDETERMINATE').length,
      },
      assets,
      advisories,
      regulations: rules,
      controls,
      regulation_assessments: regulationAssessments.map(({ regulation, requirement, matchedControls, matchedAssets, verdict }) => ({
        regulation_id: regulation.id,
        regulation_title: regulation.title,
        requirement,
        matched_controls: matchedControls.map((control) => control.title),
        matched_assets: matchedAssets.map((asset) => asset.name),
        verdict,
      })),
      corrective_actions: assets.filter((asset) => asset.result === 'AFFECTED_CONFIRMED' || asset.result === 'INDETERMINATE').map((asset) => ({
        description: asset.result === 'AFFECTED_CONFIRMED' ? `Update ${asset.product} on ${asset.id}` : `Verify the inventory for ${asset.id}`,
        related_finding: asset.id,
        priority: asset.priority,
        assigned_owner: 'IT Operations',
        status: 'Open',
      })),
    }
    const csvRows = [
      ['record_type', 'organization', 'asset_id', 'asset_name', 'product', 'version', 'operating_system', 'department', 'exposure_result', 'priority', 'advisory_id', 'corrective_action', 'assigned_owner', 'status', 'regulation_id', 'requirement', 'matched_controls', 'matched_assets', 'verdict'],
      ...assets.map((asset) => ['asset', organizationName, asset.id, asset.name, asset.product, asset.version, asset.os, asset.department, asset.result, asset.priority, advisories[0]?.id ?? '', '', '', '', '', '', '', '', '']),
      ...report.corrective_actions.map((action) => ['remediation', organizationName, action.related_finding, '', '', '', '', '', '', action.priority, advisories[0]?.id ?? '', action.description, action.assigned_owner, action.status, '', '', '', '', '']),
      ...regulationAssessments.map((assessment) => ['regulation_assessment', organizationName, '', '', '', '', '', '', '', '', '', '', '', '', assessment.regulation.id, assessment.requirement, assessment.matchedControls.map((control) => control.title).join('; '), assessment.matchedAssets.map((asset) => asset.name).join('; '), assessment.verdict]),
    ]
    const content = format === 'json' ? JSON.stringify(report, null, 2) : csvRows.map((row) => row.map(csvCell).join(',')).join('\n')
    const url = URL.createObjectURL(new Blob([content], { type: format === 'json' ? 'application/json' : 'text/csv' }))
    const link = document.createElement('a')
    link.href = url
    link.download = `complai-tn-exposure-report.${format}`
    link.click()
    URL.revokeObjectURL(url)
    notify(`${format.toUpperCase()} report downloaded.`)
  }

  function toggleTheme() {
    setTheme((current) => current === 'light' ? 'dark' : 'light')
  }

  if (!signedIn && authenticating) {
    return <div className="ct-app-root ct-auth-loading" data-theme={theme} role="status" aria-live="polite">
      <div className="ct-auth-pattern" aria-hidden="true" />
      <Brand dark={theme === 'dark'} />
      <span className="ct-loading-spinner" aria-hidden="true" />
      <b>Establishing secure workspace…</b>
      <small>Tunisia · secure workspace</small>
    </div>
  }

  if (!signedIn) {
    return <div className="ct-app-root" data-theme={theme}>
      <main className="ct-login">
        <div className="ct-login-top-actions">
          <div className="ct-language-switch" aria-label="Available languages"><span>FR</span><i /><span>AR</span><i /><b>EN</b></div>
          <button className="ct-theme-toggle" onClick={toggleTheme} aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} mode`} title={`Switch to ${theme === 'light' ? 'dark' : 'light'} mode`}>{theme === 'light' ? <Moon size={16} /> : <Sun size={16} />}</button>
        </div>
        <section className="ct-login-story">
          <div className="ct-login-brand"><Brand dark={theme === 'dark'} /></div>
          <div className="ct-story-content">
            <span className="ct-kicker">TUNISIA · DIGITAL TRUST</span>
            <h1>Clarity for a more<br /><em>secure Tunisia.</em></h1>
            <p></p>
          </div>
          <div className="ct-story-footer">One workspace for regulatory obligations, security controls, and vulnerability exposure.</div>
        </section>
        <section className="ct-login-form-wrap">
          <form className="ct-login-form" onSubmit={signIn}>
            <span className="ct-kicker">WELCOME</span>
            <h2>Sign in to your workspace</h2>
            <label>Email address<input type="email" placeholder="you@example.tn" value={email} onChange={(event) => setEmail(event.target.value)} required /></label>
            <label>Password<input type="password" placeholder="Enter your password" required /></label>
            <button className="ct-button ct-primary ct-login-submit" type="submit">Sign in <ArrowRight size={16} aria-hidden="true" /></button>
          </form>
          <div className="ct-login-locale">Tunisia <span>·</span> English <ChevronDown size={13} aria-hidden="true" /></div>
        </section>
      </main>
    </div>
  }

  return <div className="ct-app-root" data-theme={theme}>
    <div className={`ct-app ${theme === 'dark' ? 'ct-dark' : ''} ${sidebarCollapsed ? 'ct-sidebar-collapsed' : ''}`}>
      <aside className="ct-sidebar">
        <a className="ct-sidebar-brand" href="#" onClick={(event) => { event.preventDefault(); setPage('Overview') }}><Brand dark /></a>
        <button className="ct-sidebar-toggle" type="button" onClick={() => setSidebarCollapsed((current) => !current)} aria-label={sidebarCollapsed ? 'Expand menu' : 'Collapse menu'} title={sidebarCollapsed ? 'Expand menu' : 'Collapse menu'}>{sidebarCollapsed ? <ChevronRight size={14} strokeWidth={1.6} /> : <ChevronLeft size={14} strokeWidth={1.6} />}</button>
        <label className="ct-sidebar-search"><Search size={15} aria-hidden="true" /><input type="search" autoComplete="off" spellCheck={false} aria-label="Search menu" value={menuSearch} onChange={(event) => setMenuSearch(event.target.value)} placeholder="Search pages" />{menuSearch && <button type="button" onClick={() => setMenuSearch('')} aria-label="Clear menu search"><X size={13} /></button>}</label>
        {workspacePages.length > 0 && <div className="ct-side-section">WORKSPACE</div>}
        <nav className="ct-nav" aria-label="Workspace">
          {workspacePages.map((item) => <button key={item} className={`ct-nav-item ${page === item ? 'is-active' : ''}`} onClick={() => setPage(item)} title={pageLabels[item]} aria-label={pageLabels[item]} aria-current={page === item ? 'page' : undefined}><Icon name={item} /><span>{pageLabels[item]}</span>{item === 'Vulnerabilities' && pendingFindings > 0 && <b className="ct-nav-count">{pendingFindings}</b>}</button>)}
        </nav>
        {configurationPages.length > 0 && <div className="ct-side-section ct-side-section-lower">CONFIGURATION</div>}
        <nav className="ct-nav" aria-label="Configuration">
          {configurationPages.map((item) => <button key={item} className={`ct-nav-item ${page === item ? 'is-active' : ''}`} onClick={() => setPage(item)} title={pageLabels[item]} aria-label={pageLabels[item]} aria-current={page === item ? 'page' : undefined}><Icon name={item} /><span>{pageLabels[item]}</span></button>)}
        </nav>
        {menuSearch && workspacePages.length + configurationPages.length === 0 && <p className="ct-nav-empty">No pages found</p>}
        <div className="ct-sidebar-bottom">
          <div className="ct-user-row"><span className="ct-avatar">{email.slice(0, 2).toUpperCase()}</span><span><b>{email}</b></span></div>
        </div>
      </aside>
      <main className="ct-main">
        <header className="ct-topbar">
          <div className="ct-breadcrumb"><span>{organizationName}</span><i>/</i><b>{pageLabels[page]}</b></div>
          <div className="ct-top-actions">
            <button className="ct-theme-toggle" onClick={toggleTheme} aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} mode`} title={`Switch to ${theme === 'light' ? 'dark' : 'light'} mode`}>{theme === 'light' ? <Moon size={16} /> : <Sun size={16} />}</button>
            <div className="ct-language-switch" aria-label="Language">FR <i /> AR <i /> EN</div>
            <button className="ct-button ct-logout-button" onClick={resetWorkspace}><LogOut size={15} />Sign out</button>
          </div>
        </header>
        <div className="ct-content">
          {page === 'Overview' && <Overview departments={departments} assets={assets} rules={rules} advisories={advisories} controls={controls} connectors={connectors} theme={theme} onNavigate={setPage} onAlert={(asset) => setSelectedAsset(asset)} />}
          {page === 'Departments' && <OrganizationContextPage departments={departments} assets={assets} controls={controls} onAddAsset={() => setAddOptionsKind('Assets')} saved={lansweeperSaved} onViewAsset={setSelectedAsset} onImportControl={() => setAddOptionsKind('Control')} onViewControl={setSelectedRecord} contextTab={contextTab} setContextTab={setContextTab} filter={contextFilter} setFilter={setContextFilter} />}
          {page === 'Vulnerabilities' && <VulnerabilitiesPage assets={filteredAssets} advisories={advisories} search={search} setSearch={setSearch} onImport={() => setAddOptionsKind('Advisory')} onViewRecord={setSelectedRecord} onViewAsset={setSelectedAsset} />}
          {page === 'Regulations' && <RegulationsPage rules={rules} controls={controls} assets={assets} onImport={() => setAddOptionsKind('Regulation')} onViewRecord={setSelectedRecord} />}
          {page === 'Controls' && <ControlsPage assets={assets} controls={controls} onImport={() => setAddOptionsKind('Control')} onViewRecord={setSelectedRecord} />}
          {page === 'Sources' && <SourcesPage connectors={connectors} onConnect={saveConnector} />}
          {page === 'Reports' && <ReportsPage assets={assets} advisories={advisories} rules={rules} controls={controls} reportGenerated={reportGenerated} onGenerate={() => runSequence('Preparing report', [() => setReportGenerated(true)], () => notify('Report is ready.'))} onExport={exportReport} />}
          {page === 'Settings' && <SettingsPage provider={provider} setProvider={setProvider} providerUrl={providerUrl} setProviderUrl={setProviderUrl} providerKey={providerKey} setProviderKey={setProviderKey} providerSchema={providerSchema} setProviderSchema={setProviderSchema} saved={providerSaved} onSave={saveProviderSettings} saving={savingSettings} riskFormula={riskFormula} setRiskFormula={setRiskFormula} riskScale={riskScale} setRiskScale={setRiskScale} />}
        </div>
      </main>
      <input ref={assetFileInput} className="ct-file-input" type="file" accept=".csv,text/csv" onChange={(event) => { void importAssetCsv(event.target.files?.[0]); event.target.value = '' }} />
      <input ref={sourceFileInput} className="ct-file-input" type="file" accept=".txt,.json,.yaml,.yml,.csv,.pdf,.doc,.docx,text/plain,application/json,application/pdf,application/msword,application/vnd.openxmlformats-officedocument.wordprocessingml.document" onChange={(event) => {
        const file = event.target.files?.[0]
        if (file && importKind === 'Advisory') {
          importAdvisoryFile(file)
        } else if (file && importKind === 'Control') {
          importControlDocument(file)
        }
        else if (file && importKind === 'Regulation') importSourceDocument(file)
        event.target.value = ''
      }} />
      {workflowState !== 'idle' && <div className={`ct-task-indicator ${workflowState}`} role="status" aria-live="polite">
        {workflowState === 'loading' ? <span className="ct-loading-spinner" aria-hidden="true" /> : <span className="ct-task-check" aria-hidden="true">✓</span>}
        <span><b>{workflowMessage}</b>{workflowState === 'loading' && <small>{workflowCount} / {workflowTotal} records</small>}</span>
      </div>}
      {toast && <div className="ct-toast" role="status">{toast}</div>}
      {addOptionsKind && <AddOptionsModal kind={addOptionsKind} onClose={() => setAddOptionsKind(null)} onChoose={chooseImportMethod} />}
      {assetDetector === 'Lansweeper' && <div className="ct-modal-backdrop" onClick={() => setAssetDetector('')}><section className="ct-import-modal" role="dialog" aria-modal="true" aria-labelledby="ct-asset-yaml-title" onClick={(event) => event.stopPropagation()}>
        <ModalHeading kicker="ASSET INVENTORY" title="Automatic detector" onClose={() => setAssetDetector('')} />
        <p className="ct-modal-description">Connect Lansweeper to discover organization assets.</p>
        <label className="ct-field-label">Client ID<input value={lansweeper.clientId} onChange={(event) => setLansweeper({ ...lansweeper, clientId: event.target.value })} placeholder="Enter client ID" /></label>
        <label className="ct-field-label">Client Secret<input type="password" value={lansweeper.clientSecret} onChange={(event) => setLansweeper({ ...lansweeper, clientSecret: event.target.value })} placeholder="Enter client secret" /></label>
        <label className="ct-field-label">Site ID<input value={lansweeper.siteId} onChange={(event) => setLansweeper({ ...lansweeper, siteId: event.target.value })} placeholder="Enter site ID" /></label>
        <label className="ct-field-label">GraphQL endpoint<input value={lansweeper.endpoint} readOnly /></label>
        <div className="ct-modal-foot"><span className="ct-privacy-note">Demo connection; credentials are not sent.</span><button className="ct-button ct-primary" disabled={!lansweeper.clientId || !lansweeper.clientSecret || !lansweeper.siteId} onClick={() => { setLansweeperSaved(true); saveConnector('Lansweeper', 'Asset detector'); setAssetDetector('') }}>{lansweeperSaved ? 'Update connection' : 'Connect Lansweeper'}</button>{lansweeperSaved && <button className="ct-button ct-secondary" onClick={() => { setAssetDetector(''); importDemoAssets('Lansweeper') }}><Activity size={14} />Import assets</button>}</div>
      </section></div>}
      {selectedAsset && <div className="ct-modal-backdrop" onClick={() => setSelectedAsset(null)}><section className="ct-import-modal" role="dialog" aria-modal="true" aria-labelledby="ct-asset-yaml-title" onClick={(event) => event.stopPropagation()}><ModalHeading kicker="ASSET INVENTORY · YAML" title={selectedAsset.name || selectedAsset.id} onClose={() => setSelectedAsset(null)} /><pre className="ct-record-yaml">{assetYaml(selectedAsset)}</pre><div className="ct-modal-foot"><span className="ct-privacy-note">{selectedAsset.id} · {organizationName}</span><button className="ct-button ct-primary" onClick={() => setSelectedAsset(null)}>Done</button></div></section></div>}
      {selectedRecord && <div className="ct-modal-backdrop" onClick={() => setSelectedRecord(null)}><section className="ct-import-modal" role="dialog" aria-modal="true" aria-labelledby="ct-record-yaml-title" onClick={(event) => event.stopPropagation()}><ModalHeading kicker="STRUCTURED RECORD · VERSION 1" title={selectedRecord.title} onClose={() => setSelectedRecord(null)} /><pre className="ct-record-yaml">{selectedRecord.yaml}</pre><div className="ct-modal-foot"><span className="ct-privacy-note">{selectedRecord.id} · {selectedRecord.status}</span>{selectedAttachment && <button className="ct-button ct-quiet" onClick={() => downloadAttachment(selectedAttachment)}>Download original</button>}<button className="ct-button ct-primary" onClick={() => setSelectedRecord(null)}>Done</button></div></section></div>}
      {importOpen && <div className="ct-modal-backdrop" onClick={() => setImportOpen(false)}><section className="ct-import-modal" role="dialog" aria-modal="true" aria-labelledby="ct-import-title" onClick={(event) => event.stopPropagation()}>
        <div className="ct-modal-head"><div><span className="ct-kicker">SOURCE INGESTION</span><h2 id="ct-import-title">Import {importKind.toLowerCase()}</h2></div><button className="ct-modal-close" onClick={() => setImportOpen(false)} aria-label="Close"><X size={16} /></button></div>
          {sourceMode === 'connector' ? <div className="ct-connected-import-form">
            <label className="ct-field-label">Connected source<select value={sourceConnector} onChange={(event) => { setSourceConnector(event.target.value); if (event.target.value) importConnectedSource(event.target.value) }}><option value="">Choose a configured source</option>{connectedImportSources.map((source) => <option key={source.name} value={source.name}>{source.name}</option>)}</select></label>
            {!connectedImportSources.length && <p className="ct-empty">Configure {importKind === 'Regulation' ? 'the Presidency of the Government' : 'ANCS or NIST NVD'} in Sources before importing.</p>}
            <p className="ct-privacy-note">{importKind === 'Regulation' ? 'Selecting the Presidency imports two requirements and assesses workspace context.' : 'Selecting a source imports two advisories and assesses them against the asset inventory.'}</p>
          </div> : !normalizedYaml ? <form onSubmit={normalizeSource}>
          <label className="ct-field-label">{importKind === 'Advisory' ? 'Advisory title' : 'Record title'}<input value={sourceName} onChange={(event) => setSourceName(event.target.value)} placeholder={importKind === 'Advisory' ? 'Enter the advisory title' : 'Enter a title or source name'} /></label>
          {importKind === 'Advisory' && <><label className="ct-field-label">Affected product<input value={advisoryProduct} onChange={(event) => setAdvisoryProduct(event.target.value)} placeholder="Exact product name from asset inventory" /></label><div className="ct-advisory-version-fields"><label className="ct-field-label">Affected from version<input value={advisoryIntroduced} onChange={(event) => setAdvisoryIntroduced(event.target.value)} placeholder="e.g. 8.2.0" /></label><label className="ct-field-label">Fixed in version<input value={advisoryFixed} onChange={(event) => setAdvisoryFixed(event.target.value)} placeholder="e.g. 8.2.35" /></label></div></>}
          {sourceMode === 'manual' && <label className="ct-field-label">Source URL<input type="url" value={sourceUrl} onChange={(event) => setSourceUrl(event.target.value)} placeholder="https://source.example.tn/document" /></label>}
          <label className="ct-field-label">{importKind === 'Advisory' ? 'Details' : 'Original content'}<textarea value={sourceText} onChange={(event) => setSourceText(event.target.value)} placeholder={importKind === 'Advisory' ? 'Describe the advisory and its impact…' : 'Paste regulation or control content, JSON or YAML…'} rows={6} /></label>
          {importKind === 'Control' && <><label className="ct-field-label">Applies to product<input value={controlProduct} onChange={(event) => setControlProduct(event.target.value)} placeholder="Leave blank when not product-specific" /></label><label className="ct-field-label">Implementation status<select value={controlImplementation} onChange={(event) => setControlImplementation(event.target.value as 'Implemented' | 'Not implemented' | 'Not assessed')}><option>Not assessed</option><option>Implemented</option><option>Not implemented</option></select></label></>}
          {sourceImportError && <p className="ct-import-error" role="alert">{sourceImportError}</p>}
          <div className="ct-modal-foot"><span className="ct-privacy-note">Review the normalized structure before saving.</span><button className="ct-button ct-primary" type="submit" disabled={normalizing}>{normalizing ? 'Normalizing…' : 'Normalize and preview'} <span>→</span></button></div>
        </form> : <>
          <div className="ct-normalize-note"><span className="ct-check"><Check size={14} /></span><span><b>Normalized YAML is ready</b><small>Review this structured version before adding it to the workspace.</small></span></div>
          <div className="ct-yaml-head"><span>STRUCTURED YAML</span><span>Version 1</span></div><pre className="ct-record-yaml">{normalizedYaml}</pre>
          <div className="ct-modal-foot"><button className="ct-button ct-quiet" onClick={() => setNormalizedYaml('')}>Edit source</button><button className="ct-button ct-primary" onClick={confirmImport}>Confirm and add <span>✓</span></button></div>
        </>}
      </section></div>}
      {assetFormOpen && <div className="ct-modal-backdrop" onClick={() => setAssetFormOpen(false)}><form className="ct-small-modal" onSubmit={addManualAsset} onClick={(event) => event.stopPropagation()}><ModalHeading kicker="ASSET INVENTORY" title="Add an asset" onClose={() => setAssetFormOpen(false)} /><label className="ct-field-label">Asset name<input value={assetName} onChange={(event) => setAssetName(event.target.value)} placeholder="e.g. Public web service" required /></label><label className="ct-field-label">Product<input value={assetProduct} onChange={(event) => setAssetProduct(event.target.value)} placeholder="e.g. PHP" /></label><label className="ct-field-label">Version<input value={assetVersion} onChange={(event) => setAssetVersion(event.target.value)} placeholder="Leave blank if unknown" /></label><label className="ct-field-label">Department (optional)<input value={assetDepartment} onChange={(event) => setAssetDepartment(event.target.value)} placeholder="e.g. Information Security" /></label><div className="ct-modal-foot"><span className="ct-privacy-note">Assessment requires explicit advisory criteria and asset context.</span><button className="ct-button ct-primary">Add asset</button></div></form></div>}
    </div>
  </div>
}

function ModalHeading({ kicker, title, onClose }: { kicker: string; title: string; onClose: () => void }) {
  return <div className="ct-modal-head"><div><span className="ct-kicker">{kicker}</span><h2 id={kicker.includes('ASSET') ? 'ct-asset-yaml-title' : 'ct-record-yaml-title'}>{title}</h2></div><button type="button" className="ct-modal-close" onClick={onClose} aria-label="Close"><X size={16} /></button></div>
}

function AddOptionsModal({ kind, onClose, onChoose }: { kind: ImportKind; onClose: () => void; onChoose: (method: ImportMethod) => void }) {
  const options: Array<{ method: ImportMethod; title: string; description: string; icon: LucideIcon }> = kind === 'Assets'
    ? [
      { method: 'manual', title: 'Manual insert', description: 'Add one asset and its inventory details.', icon: FileText },
      { method: 'file', title: 'File import', description: 'Upload a CSV inventory. A sample inventory is used if the file cannot be read.', icon: Upload },
      { method: 'detector', title: 'Automatic detector', description: 'Connect Lansweeper and simulate asset discovery.', icon: Cable },
    ]
    : kind === 'Control'
      ? [
        { method: 'manual', title: 'Manual insert', description: 'Enter a control and implementation status.', icon: FileText },
        { method: 'file', title: 'File import', description: 'Upload a control document and prepare a sample register entry.', icon: Upload },
      ]
      : [
        { method: 'manual', title: 'Manual insert', description: `Enter ${kind.toLowerCase()} details and review the normalized record.`, icon: FileText },
        { method: 'file', title: 'File import', description: kind === 'Advisory' ? 'Upload an advisory and import its sample assessment criteria.' : 'Upload a regulation document.', icon: Upload },
        { method: 'connector', title: 'Connected source', description: `Choose a source and simulate an incoming ${kind.toLowerCase()} record.`, icon: Globe },
      ]
  const title = kind === 'Assets' ? 'Add assets' : kind === 'Advisory' ? 'Add advisories' : kind === 'Control' ? 'Add security controls' : 'Add regulations'
  return <div className="ct-modal-backdrop" onClick={onClose}><section className="ct-import-modal ct-add-options" role="dialog" aria-modal="true" aria-labelledby="ct-add-options-title" onClick={(event) => event.stopPropagation()}>
    <div className="ct-modal-head"><div><span className="ct-kicker">CHOOSE AN IMPORT METHOD</span><h2 id="ct-add-options-title">{title}</h2><p>Select how you want to add data to this workspace.</p></div><button className="ct-modal-close" onClick={onClose} aria-label="Close"><X size={16} /></button></div>
    <div className="ct-add-option-list">{options.map(({ method, title: optionTitle, description, icon: Glyph }) => <button key={method} className="ct-add-option" onClick={() => onChoose(method)}><span><Glyph size={18} strokeWidth={1.8} /></span><span><b>{optionTitle}</b><small>{description}</small></span><ChevronRight size={17} /></button>)}</div>
  </section></div>
}

function PageHeading({ kicker, title, description, action }: { kicker?: string; title: string; description: string; action?: ReactNode }) {
  return <div className={`ct-page-heading${kicker ? '' : ' ct-page-heading-no-kicker'}`}><div>{kicker && <span className="ct-kicker">{kicker}</span>}<div className="ct-page-title-row"><h1>{title}</h1><InfoTooltip message={description} /></div></div>{action}</div>
}

function Overview({ departments, assets, rules, advisories, controls, connectors, theme, onNavigate, onAlert }: { departments: string[]; assets: AssetFinding[]; rules: WorkspaceRecord[]; advisories: WorkspaceRecord[]; controls: WorkspaceRecord[]; connectors: Connector[]; theme: Theme; onNavigate: (page: Page) => void; onAlert: (asset: AssetFinding) => void }) {
  const assessmentReady = assets.length > 0 && advisories.length > 0
  const affected = assessmentReady ? assets.filter((asset) => asset.result === 'AFFECTED_CONFIRMED').length : 0
  const needsReview = assessmentReady ? assets.filter((asset) => asset.result === 'INDETERMINATE').length : 0
  const alertAssets = assessmentReady ? assets.filter((asset) => asset.result === 'AFFECTED_CONFIRMED' || asset.result === 'INDETERMINATE').slice(0, 3) : []
  const hasData = departments.length + assets.length + rules.length + advisories.length + controls.length > 0
  return <>
    <PageHeading title="Security overview" description="Your compliance and exposure workspace." action={<span className="ct-organization-chip">{organizationName}</span>} />
    <div className="ct-stat-grid">
      <StatCard icon="Vulnerabilities" label="Confirmed exposure" value={String(affected).padStart(2, '0')} tone="terracotta" onClick={() => onNavigate('Vulnerabilities')} />
      <StatCard icon="Regulations" label="Regulations" value={String(rules.length).padStart(2, '0')} tone="cobalt" onClick={() => onNavigate('Regulations')} />
      
      <StatCard icon="Departments" label="Assets monitored" value={String(assets.length).padStart(2, '0')} tone="sand" onClick={() => onNavigate('Departments')} />
    </div>
    <div className="ct-overview-grid">
      <section className="ct-card ct-orbit-card">
        <div className="ct-card-heading"><CardTitle title="Security at a glance" info={hasData ? 'Signals from your workspace' : 'Your workspace is ready for its first import.'} /><span className="ct-live-pill"><i /> WORKSPACE</span></div>
        <div className="ct-orbit-stage">
          <div className="ct-orbit orbit-one" /><div className="ct-orbit orbit-two" /><div className="ct-orbit orbit-three" />
          <button className="ct-orbit-center" onClick={() => onNavigate('Overview')} aria-label="Complai TN security overview"><img className="ct-orbit-brand" src={theme === 'dark' ? '/assets/complai-tn-logo-dark.png' : '/assets/complai-tn-logo.png'} alt="" /></button>
          {alertAssets.map((asset, index) => <button key={asset.id} className={`ct-orbit-alert orbit-alert-${['one', 'two', 'three'][index]}`} onClick={() => onAlert(asset)} aria-label={`Open ${asset.id} finding`}><span className={`ct-orbit-alert-icon ${asset.result === 'AFFECTED_CONFIRMED' ? 'alert-red' : 'alert-blue'}`}>{asset.result === 'AFFECTED_CONFIRMED' ? '!' : '?'}</span><span><b>{asset.id}</b><small>{asset.result === 'AFFECTED_CONFIRMED' ? 'Confirmed' : 'Needs review'}</small></span></button>)}
        </div>
        <div className="ct-orbit-legend"><span><i className="dot-red" />Exposure</span><span><i className="dot-blue" />Inventory</span><span><i className="dot-olive" />Controls</span><span><i className="dot-sand" />Regulations</span></div>
      </section>
      <section className="ct-card ct-attention-card">
        <div className="ct-card-heading"><CardTitle title="Needs your attention" info="Prioritized findings" /><button className="ct-text-button" onClick={() => onNavigate('Vulnerabilities')}>View all <span>→</span></button></div>
        {alertAssets.length ? alertAssets.map((asset) => <button key={asset.id} className="ct-attention-row" onClick={() => onAlert(asset)}><span className="ct-attention-icon attention-critical"><Icon name="Vulnerabilities" size={16} /></span><span className="ct-attention-copy"><b>{asset.name || asset.id}</b><small>{asset.product} {asset.version} · {asset.exposure}</small></span><span className={`ct-priority priority-${asset.priority.toLowerCase()}`}>{asset.priority}</span><span className="ct-row-arrow">›</span></button>) : <EmptyState title="No findings to review" description="Findings will appear here after an asset or advisory import." action={() => onNavigate('Sources')} actionLabel="Connect a source" />}
        <div className="ct-risk-summary"><div><span>Workspace data</span><b>{hasData ? 'Updated' : 'Awaiting import'}</b></div><div className="ct-risk-track"><i style={{ width: `${assets.length ? Math.max(12, ((assets.length - needsReview) / assets.length) * 100) : 0}%` }} /></div></div>
      </section>
    </div>
    <div className="ct-bottom-grid">
      <section className="ct-card ct-snapshot-card"><div className="ct-card-heading"><CardTitle title="Vulnerability snapshot" info={`Exposure across ${assets.length} inventoried assets`} /><button className="ct-text-button" onClick={() => onNavigate('Vulnerabilities')}>Assessment <span>→</span></button></div><div className="ct-snapshot-stats"><div><b className="red-text">{affected}</b><span>Confirmed</span></div><div><b className="blue-text">{needsReview}</b><span>Indeterminate</span></div><div><b className="olive-text">{assets.filter((asset) => asset.result === 'NOT_AFFECTED').length}</b><span>Not affected</span></div></div><div className="ct-progress-line"><i style={{ width: `${assets.length ? ((assets.length - needsReview) / assets.length) * 100 : 0}%` }} /></div><InfoTooltip message="Unknown data requires verification and is not treated as unaffected." /></section>
      <section className="ct-card ct-org-snapshot"><div className="ct-card-heading"><CardTitle title="Organization" info="Organization context and asset scope" /><button className="ct-text-button" onClick={() => onNavigate('Departments')}>Manage <span>→</span></button></div><div className="ct-org-profile"><img className="ct-org-tunisia-logo" src="/assets/ayed-corporation.png" alt="AYED" /><div><b>{organizationName}</b></div></div><div className="ct-org-details"><span>Departments</span><b>{departments.length}</b><span>Connected sources</span><b>{connectors.length}</b></div></section>
    </div>
  </>
}

function StatCard({ icon, label, value, tone, onClick }: { icon: string; label: string; value: string; tone: string; onClick: () => void }) {
  return <button className="ct-stat-card" onClick={onClick}><span className={`ct-stat-icon tone-${tone}`}><Icon name={icon} size={18} /></span><span className="ct-stat-label">{label}</span><b className="ct-stat-value">{value}</b><span className="ct-stat-arrow">↗</span></button>
}

function OrganizationContextPage({ departments, assets, controls, onAddAsset, saved, onViewAsset, onImportControl, onViewControl, contextTab, setContextTab, filter, setFilter }: { departments: string[]; assets: AssetFinding[]; controls: WorkspaceRecord[]; onAddAsset: () => void; saved: boolean; onViewAsset: (asset: AssetFinding) => void; onImportControl: () => void; onViewControl: (record: WorkspaceRecord) => void; contextTab: 'assets' | 'controls'; setContextTab: (tab: 'assets' | 'controls') => void; filter: string; setFilter: (value: string) => void }) {
  const filteredAssets = assets.filter((asset) => `${asset.id} ${asset.name} ${asset.product} ${asset.version} ${asset.department}`.toLowerCase().includes(filter.toLowerCase()))
  const filteredControls = controls.filter((control) => `${control.title} ${control.details || ''} ${control.appliesToProduct || ''}`.toLowerCase().includes(filter.toLowerCase()))
  return <>
    <PageHeading kicker="ORGANIZATION CONTEXT" title="Organization context" description="Import the inventory and security controls that provide assessment context." action={<span className="ct-organization-chip">{organizationName}</span>} />
    <div className="ct-context-tabs" role="tablist" aria-label="Organization context">
      <button role="tab" aria-selected={contextTab === 'assets'} className={contextTab === 'assets' ? 'selected' : ''} onClick={() => { setContextTab('assets'); setFilter('') }}><Icon name="Departments" />Assets <span>{assets.length}</span></button>
      <button role="tab" aria-selected={contextTab === 'controls'} className={contextTab === 'controls' ? 'selected' : ''} onClick={() => { setContextTab('controls'); setFilter('') }}><Icon name="Controls" />Security controls <span>{controls.length}</span></button>
    </div>
    {contextTab === 'assets' ? <>
      <section className="ct-card ct-context-import"><div className="ct-card-heading"><div><span className="ct-kicker">ASSET INVENTORY</span></div><span className={`ct-connection-state ${saved ? 'connected' : ''}`}><i />{saved ? 'Lansweeper connected' : 'No detector connected'}</span></div>
        <div className="ct-detector-actions"><button className="ct-button ct-primary" onClick={onAddAsset}><Plus size={15} />Add assets</button></div>
      </section>
      <section className="ct-card ct-table-card"><div className="ct-card-heading"><CardTitle title="Asset list" info="Import assets to provide vulnerability-assessment context." /><label className="ct-search"><Search size={14} aria-hidden="true" /><input type="search" value={filter} onChange={(event) => setFilter(event.target.value)} placeholder="Filter assets…" aria-label="Filter assets" /></label></div><AssetTable assets={filteredAssets} onView={onViewAsset} /></section>
      {departments.length > 0 && <section className="ct-card ct-context-departments"><div className="ct-card-heading"><CardTitle title="Departments" info="Optional asset attribute values" /><span className="ct-soft-badge">{departments.length}</span></div><div className="ct-org-cards">{departments.map((department) => <div key={department} className="ct-department-card"><span className="ct-org-card-copy"><b>{department}</b><small>{assets.filter((asset) => asset.department === department).length} assets</small></span></div>)}</div></section>}
    </> : <>
      <section className="ct-card ct-context-import"><div className="ct-card-heading"><div><span className="ct-kicker">CONTROL REGISTER</span><CardTitle title="Import security controls" info="Controls are imported manually by entering details or uploading a document. They are assessed only when both controls and asset inventory are present." /></div><button className="ct-button ct-primary" onClick={onImportControl}><Plus size={15} />Add controls</button></div></section>
      <section className="ct-card ct-table-card"><div className="ct-card-heading"><CardTitle title="Security control list" info="Filter by control, implementation, or applicable product." /><label className="ct-search"><Search size={14} aria-hidden="true" /><input type="search" value={filter} onChange={(event) => setFilter(event.target.value)} placeholder="Filter controls…" aria-label="Filter controls" /></label></div>
        {filteredControls.length ? <div className="ct-control-register">{filteredControls.map((control) => <ControlAssessmentRow key={control.id} control={control} assets={assets} onView={() => onViewControl(control)} />)}</div> : <EmptyState title={assets.length ? 'No controls address the current inventory' : 'Import organization assets first'} description={assets.length ? 'There are no imported security controls to show as addressed.' : 'Control relevance and implementation are assessed only when organization assets are available.'} action={onImportControl} actionLabel="Import security controls" />}
      </section>
    </>}
  </>
}

function VulnerabilitiesPage({ assets, advisories, search, setSearch, onImport, onViewRecord, onViewAsset }: { assets: AssetFinding[]; advisories: WorkspaceRecord[]; search: string; setSearch: (value: string) => void; onImport: () => void; onViewRecord: (record: WorkspaceRecord) => void; onViewAsset: (asset: AssetFinding) => void }) {
  const canAssess = assets.length > 0 && advisories.length > 0
  return <>
    <PageHeading kicker="EXPOSURE MANAGEMENT" title="Vulnerabilities" description="Import advisories separately. Matching runs only after both advisory criteria and organization assets are available." action={<button className="ct-button ct-primary" onClick={onImport}><Plus size={15} />Add advisories</button>} />
    <div className="ct-page-stat-row"><div><span className="mini-red">●</span><b>{assets.filter((asset) => asset.result === 'AFFECTED_CONFIRMED').length}</b><small>Confirmed</small></div><div><span className="mini-orange">●</span><b>{assets.filter((asset) => asset.result === 'POTENTIALLY_AFFECTED').length}</b><small>Potential</small></div><div><span className="mini-green">●</span><b>{assets.filter((asset) => asset.result === 'NOT_AFFECTED').length}</b><small>Unaffected</small></div><div><span className="mini-blue">●</span><b>{assets.filter((asset) => asset.result === 'INDETERMINATE').length}</b><small>Indeterminate</small></div></div>
    <section className="ct-card ct-table-card"><div className="ct-card-heading"><div><h2>{canAssess ? 'Exposure assessment' : 'Organization matches'}</h2><p className={!canAssess && !assets.length ? 'ct-warning-copy' : undefined}>{canAssess ? 'Compared using explicit product and version conditions from imported advisories.' : assets.length ? 'Import an advisory to compare affected products and versions against this inventory.' : 'Advisory imports do not create or match assets. Import organization assets to assess exposure.'}</p></div><label className="ct-search"><Search size={14} aria-hidden="true" /><input type="search" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search assets…" aria-label="Search assets" /></label></div><AssetTable assets={assets} onView={onViewAsset} /></section>
    <section className="ct-card ct-advisory-card"><div className="ct-card-heading"><CardTitle title="Advisories" info="Manually entered or uploaded advisories and their structured conditions" /><span className="ct-soft-badge">{advisories.length} RECORDS</span></div>{advisories.length ? <div className="ct-record-list">{advisories.map((record) => <RecordRow key={record.id} record={record} icon="Vulnerabilities" onView={onViewRecord} />)}</div> : <EmptyState title="No advisories imported" description="Enter advisory details manually or upload an advisory file." action={onImport} actionLabel="Import advisory" />}</section>
  </>
}

function AssetTable({ assets, onView }: { assets: AssetFinding[]; onView?: (asset: AssetFinding) => void }) {
  return <div className="ct-table-scroll"><table className="ct-data-table"><thead><tr><th>ASSET</th><th>PRODUCT / VERSION</th><th>DEPARTMENT</th><th>EXPOSURE RESULT</th><th>PRIORITY</th>{onView && <th>YAML</th>}</tr></thead><tbody>{assets.map((asset) => <tr key={`${asset.id}-${asset.name}`}><td><b>{asset.name || asset.id}</b><small>{asset.id}</small></td><td><b>{asset.product}</b><small>{asset.version}</small></td><td>{asset.department || 'Unassigned'}<small>{asset.os} · {asset.exposure}</small></td><td><span className={`ct-result-pill ${resultClass(asset.result)}`}><i />{asset.result.replaceAll('_', ' ')}</span></td><td><span className={`ct-priority priority-${asset.priority.toLowerCase()}`}>{asset.priority}</span></td>{onView && <td><button className="ct-button ct-small ct-quiet" onClick={() => onView(asset)}>View YAML</button></td>}</tr>)}</tbody></table>{assets.length === 0 && <p className="ct-empty">No assets yet.</p>}</div>
}

function RegulationsPage({ rules, controls, assets, onImport, onViewRecord }: { rules: WorkspaceRecord[]; controls: WorkspaceRecord[]; assets: AssetFinding[]; onImport: () => void; onViewRecord: (record: WorkspaceRecord) => void }) {
  return <>
    <PageHeading kicker="REGULATORY INTELLIGENCE" title="Regulations" description="Review structured requirements, applicability conditions, and versions." action={<button className="ct-button ct-primary" onClick={onImport}><Plus size={15} />Add regulations</button>} />
    <section className="ct-card ct-table-card"><div className="ct-card-heading"><CardTitle title="Structured requirements" info="Applicability is evaluated from explicit conditions." /><span className="ct-soft-badge">YAML · VERSIONED</span></div>{rules.length ? <div className="ct-record-list">{rules.map((record) => <RecordRow key={record.id} record={record} icon="Regulations" onView={onViewRecord} />)}</div> : <EmptyState title="No regulations imported" description="Connect the Presidency of the Government or import a regulation document." action={onImport} actionLabel="Import regulation" />}</section>
    {rules.length > 0 && <RegulationAssessmentList assessments={buildRegulationAssessments(rules, controls, assets)} />}
  </>
}

function ControlsPage({ assets, controls, onImport, onViewRecord }: { assets: AssetFinding[]; controls: WorkspaceRecord[]; onImport: () => void; onViewRecord: (record: WorkspaceRecord) => void }) {
  return <>
    <PageHeading kicker="ORGANIZATION CONTEXT" title="Security controls" description="Manually import controls by entering their details or uploading documents." action={<button className="ct-button ct-primary" onClick={onImport}><Plus size={15} />Add controls</button>} />
    {assets.length > 0 && controls.length > 0 && <div className="ct-control-banner"><span className="ct-control-shield"><Icon name="Controls" size={24} /></span><span><b>Control context is available.</b></span><span className="ct-soft-badge">{controls.length} CONTROLS</span></div>}
    {controls.length ? <section className="ct-card ct-table-card"><div className="ct-card-heading"><CardTitle title="Control register" info="Control relevance and implementation are only evaluated alongside organization assets." /></div><div className="ct-control-register">{controls.map((control) => assets.length ? <ControlAssessmentRow key={control.id} control={control} assets={assets} onView={() => onViewRecord(control)} /> : <RecordRow key={control.id} record={control} icon="Controls" onView={onViewRecord} />)}</div></section> : <section className="ct-card ct-table-card"><div className="ct-card-heading"><CardTitle title="Control register" info="No imported control data is available." /></div><EmptyState title="No controls yet" description="Add control details manually or upload a control document. There are no automatic control connectors." action={onImport} actionLabel="Add a control" /></section>}
  </>
}

function RecordRow({ record, icon, onView }: { record: WorkspaceRecord; icon: string; onView: (record: WorkspaceRecord) => void }) {
  return <div className="ct-record-row"><span className="ct-record-icon blue-record"><Icon name={icon} /></span><span className="ct-record-main"><b>{record.title}</b><small>{record.id} · {record.source}</small></span><span className="ct-status-pill status-pending">{record.status}</span><button className="ct-button ct-small ct-quiet" onClick={() => onView(record)}>View YAML</button></div>
}

function ControlAssessmentRow({ control, assets, onView }: { control: WorkspaceRecord; assets: AssetFinding[]; onView?: () => void }) {
  const matchingAssets = control.appliesToProduct
    ? assets.filter((asset) => asset.product.trim().toLowerCase() === control.appliesToProduct?.trim().toLowerCase())
    : []
  const relevance = !assets.length ? 'Waiting for assets' : !control.appliesToProduct ? 'Review relevance' : matchingAssets.length ? `Relevant · ${matchingAssets.length} assets` : 'Not relevant to inventory'
  const implementation = !matchingAssets.length ? (control.appliesToProduct ? 'Not addressed' : 'Not assessed') : control.implementation || 'Not assessed'
  return <div className="ct-control-assessment-row"><span className="ct-control-assessment-icon"><Icon name="Controls" /></span><span className="ct-control-main"><b>{control.title}</b><small>{control.id} · {control.appliesToProduct ? `Applies to ${control.appliesToProduct}` : control.source}</small></span><span className={`ct-control-assessment-pill ${matchingAssets.length ? 'is-relevant' : ''}`}>{relevance}</span><span className={`ct-control-assessment-pill ${implementation === 'Implemented' ? 'is-implemented' : implementation === 'Not addressed' || implementation === 'Not implemented' ? 'is-open' : ''}`}>{implementation}</span>{onView && <button className="ct-button ct-small ct-quiet" onClick={onView}>View details</button>}</div>
}

interface RegulationAssessment {
  regulation: WorkspaceRecord
  requirement: string
  matchedControls: WorkspaceRecord[]
  matchedAssets: AssetFinding[]
  verdict: 'COMPLIANT' | 'NON-COMPLIANT' | 'CONTROL GAP' | 'NOT ASSESSED'
}

function buildRegulationAssessments(rules: WorkspaceRecord[], controls: WorkspaceRecord[], assets: AssetFinding[]): RegulationAssessment[] {
  return rules.flatMap((regulation) => (regulation.requirements?.length ? regulation.requirements : [regulation.details || regulation.title]).map((requirement) => {
    const text = requirement.toLowerCase()
    const keywords = text.includes('inventor') || text.includes('asset')
      ? ['inventor', 'asset', 'configuration', 'ownership']
      : text.includes('access') || text.includes('permission') || text.includes('account')
        ? ['access', 'permission', 'account', 'identity', 'authentication', 'review']
        : text.includes('vulnerab') || text.includes('remediat') || text.includes('patch')
          ? ['vulnerab', 'remediat', 'patch', 'security update']
          : text.split(/\W+/).filter((word) => word.length > 4)
    const matchedControls = controls.filter((control) => {
      const controlText = `${control.title} ${control.details || ''} ${control.appliesToProduct || ''}`.toLowerCase()
      return keywords.some((keyword) => controlText.includes(keyword))
    })
    const matchedAssets = assets.filter((asset) => !matchedControls.length
      || matchedControls.some((control) => !control.appliesToProduct || control.appliesToProduct.trim().toLowerCase() === asset.product.trim().toLowerCase()))
    const verdict: RegulationAssessment['verdict'] = !assets.length || !matchedControls.length
      ? !assets.length ? 'NOT ASSESSED' : 'CONTROL GAP'
      : matchedControls.some((control) => control.implementation === 'Not implemented')
        ? 'NON-COMPLIANT'
        : matchedControls.every((control) => control.implementation === 'Implemented') ? 'COMPLIANT' : 'NOT ASSESSED'
    return { regulation, requirement, matchedControls, matchedAssets, verdict }
  }))
}

function RegulationAssessmentList({ assessments }: { assessments: RegulationAssessment[] }) {
  return <section className="ct-card ct-regulation-assessments"><div className="ct-card-heading"><CardTitle title="Requirement matching" info="Each imported regulation part is matched to related controls and in-scope assets." /><span className="ct-soft-badge">{assessments.length} REQUIREMENTS</span></div>
    <div className="ct-regulation-assessment-list">{assessments.map((assessment, index) => <article className="ct-regulation-assessment" key={`${assessment.regulation.id}-${index}`}>
      <div className="ct-regulation-assessment-heading"><b>{assessment.requirement}</b><span className={`ct-verdict-pill verdict-${assessment.verdict.toLowerCase().replaceAll(' ', '-')}`}>{assessment.verdict}</span></div>
      <small>{assessment.regulation.title} · {assessment.regulation.id}</small>
      <div className="ct-regulation-match-columns"><div><span>Matched controls</span><b>{assessment.matchedControls.length ? assessment.matchedControls.map((control) => control.title).join(', ') : 'No related control found'}</b></div><div><span>Matched assets</span><b>{assessment.matchedAssets.length ? assessment.matchedAssets.map((asset) => asset.name).join(', ') : 'No assets in scope'}</b></div></div>
    </article>)}</div>
  </section>
}

function SourcesPage({ connectors, onConnect }: { connectors: Connector[]; onConnect: (name: string, category: string, sourceUrl?: string, frequency?: string, description?: string) => void }) {
  const [configuring, setConfiguring] = useState('')
  const [sourceUrl, setSourceUrl] = useState('')
  const [frequency, setFrequency] = useState('daily')
  const [addingSource, setAddingSource] = useState(false)
  const [newSourceName, setNewSourceName] = useState('')
  const [newSourceCategory, setNewSourceCategory] = useState('Vulnerability advisories')
  const [newSourceDescription, setNewSourceDescription] = useState('')
  const [newSourceUrl, setNewSourceUrl] = useState('')
  const [newSourceFrequency, setNewSourceFrequency] = useState('daily')
  const customSources = connectors.filter((connector) => !connectorCatalog.some((source) => source.name === connector.name))
  const sources = [...connectorCatalog.filter((connector) => connector.name !== 'Lansweeper'), ...customSources]
  return <>
    <PageHeading kicker="DATA CONNECTIONS" title="Sources" description="Configure source links and scheduled update preferences." action={<button className="ct-button ct-primary" onClick={() => setAddingSource((current) => !current)}><Plus size={15} />Add source</button>} />
    {addingSource && <form className="ct-card ct-source-adder" onSubmit={(event) => { event.preventDefault(); onConnect(newSourceName.trim(), newSourceCategory, newSourceUrl.trim(), newSourceFrequency, newSourceDescription.trim()); setAddingSource(false); setNewSourceName(''); setNewSourceDescription(''); setNewSourceUrl('') }}>
      <div className="ct-card-heading"><CardTitle title="Connect a source" info="Add a feed to simulate scheduled record updates." /><button type="button" className="ct-modal-close" onClick={() => setAddingSource(false)} aria-label="Close"><X size={15} /></button></div>
      <div className="ct-source-adder-fields">
        <label className="ct-field-label">Source name<input value={newSourceName} onChange={(event) => setNewSourceName(event.target.value)} placeholder="e.g. National CERT feed" required /></label>
        <label className="ct-field-label">Source type<select value={newSourceCategory} onChange={(event) => setNewSourceCategory(event.target.value)}><option>Vulnerability advisories</option><option>Regulatory publications</option></select></label>
        <label className="ct-field-label">Source link<input type="url" value={newSourceUrl} onChange={(event) => setNewSourceUrl(event.target.value)} placeholder="https://www.ancs.tn/fr/vulnerabilites" required /></label>
        <label className="ct-field-label">Check frequency<select value={newSourceFrequency} onChange={(event) => setNewSourceFrequency(event.target.value)}><option value="hourly">Hourly</option><option value="daily">Daily</option><option value="weekly">Weekly</option></select></label>
        <label className="ct-field-label ct-source-adder-description">Description<input value={newSourceDescription} onChange={(event) => setNewSourceDescription(event.target.value)} placeholder="What records does this source provide?" required /></label>
      </div>
      <div className="ct-source-adder-actions"><button type="submit" className="ct-button ct-primary">Save and check health</button></div>
    </form>}
    <div className="ct-source-grid">{sources.map((source) => {
      const saved = connectors.find((connector) => connector.name === source.name)
      const logo = source.name === 'ANCS' ? '/assets/ancs.png' : source.name === 'NIST NVD' ? '/assets/nist-logo.webp' : ''
      return <section className="ct-card ct-source-card" key={source.name}>{logo && <div className="ct-source-logo-slot"><div className="ct-record-icon"><img className="ct-source-logo" src={logo} alt="" /></div></div>}<div className="ct-source-heading"><div className="ct-card-title-row"><h2>{source.name}</h2>{source.description && <InfoTooltip message={source.description} />}</div><span className="ct-source-type">{source.category}</span></div>
        <div className="ct-source-card-bottom"><span className={`ct-connection-state ${saved ? 'connected' : ''}`}><i />{saved ? 'Configured' : 'Not configured'}</span><button className={`ct-button ct-small ct-configure-source-button ${saved ? 'ct-quiet' : 'ct-secondary'}`} onClick={() => { setConfiguring(source.name); setSourceUrl(saved?.sourceUrl || source.sourceUrl || ''); setFrequency(saved?.frequency || 'daily') }}>{saved ? 'Edit settings' : 'Configure source'}</button></div>
        {saved && <div className="ct-source-schedule"><b>{saved.frequency || 'daily'} update checks</b><small>{saved.sourceUrl || 'No source URL saved'}</small></div>}
      </section>
    })}</div>
    {configuring && <div className="ct-modal-backdrop" onClick={() => setConfiguring('')}><form className="ct-import-modal ct-source-config-modal" role="dialog" aria-modal="true" aria-labelledby="ct-record-yaml-title" onSubmit={(event) => { event.preventDefault(); const source = sources.find((item) => item.name === configuring); if (!source) return; onConnect(source.name, source.category, sourceUrl.trim(), frequency, source.description); setConfiguring('') }} onClick={(event) => event.stopPropagation()}>
      <ModalHeading kicker="DATA CONNECTIONS" title={configuring} onClose={() => setConfiguring('')} />
      {sources.find((source) => source.name === configuring)?.category === 'Vulnerability advisories' && <div className="ct-auto-sync-copy"><b>Automatic advisory updates</b><span>Set a source link and check frequency. New or updated records will be simulated from the connected feed.</span></div>}
      <label className="ct-field-label">Source link<input type="url" value={sourceUrl} onChange={(event) => setSourceUrl(event.target.value)} required /></label>
      <label className="ct-field-label">Check frequency<select value={frequency} onChange={(event) => setFrequency(event.target.value)}><option value="hourly">Hourly</option><option value="daily">Daily</option><option value="weekly">Weekly</option></select></label>
      <p className="ct-source-config-note">Saving simulates a successful connection and scheduled update checks.</p>
      <div className="ct-modal-foot"><span className="ct-privacy-note">The selected source is configured independently.</span><button className="ct-button ct-primary" type="submit">Save and check health</button></div>
    </form></div>}
  </>
}

function ReportsPage({ assets, advisories, rules, controls, reportGenerated, onGenerate, onExport }: { assets: AssetFinding[]; advisories: WorkspaceRecord[]; rules: WorkspaceRecord[]; controls: WorkspaceRecord[]; reportGenerated: boolean; onGenerate: () => void; onExport: (format: 'json' | 'csv') => void }) {
  const hasData = assets.length + advisories.length + rules.length + controls.length > 0
  return <>
    <PageHeading kicker="ASSESSMENT OUTPUT" title="Reports" description="Generate a printable summary of exposure, missing information, and corrective actions." action={<div className="ct-action-group"><button className="ct-button ct-quiet" disabled={!reportGenerated} onClick={() => onExport('csv')}>Export CSV</button><button className="ct-button ct-quiet" disabled={!reportGenerated} onClick={() => onExport('json')}>Export JSON</button><button className="ct-button ct-primary" disabled={!hasData} onClick={onGenerate}>Generate report</button></div>} />
    {reportGenerated && hasData ? <section className="ct-card ct-report-card">
      <div className="ct-report-head"><div><span className="ct-report-demo">WORKSPACE ASSESSMENT</span><h2>{organizationName} · Compliance and exposure</h2><p>Generated {new Intl.DateTimeFormat('en-US', { dateStyle: 'long' }).format(new Date())}</p></div><span className="ct-report-seal">TN</span></div>
      <div className="ct-report-meta"><div><small>ADVISORIES</small><b>{advisories.length}</b></div><div><small>REGULATIONS</small><b>{rules.length}</b></div><div><small>CONTROLS</small><b>{controls.length}</b></div><div><small>ASSETS</small><b>{assets.length}</b></div></div>
      <div className="ct-report-counts"><div><b className="red-text">{assets.filter((asset) => asset.result === 'AFFECTED_CONFIRMED').length}</b><span>Affected confirmed</span></div><div><b className="orange-text">{assets.filter((asset) => asset.result === 'POTENTIALLY_AFFECTED').length}</b><span>Potential</span></div><div><b className="olive-text">{assets.filter((asset) => asset.result === 'NOT_AFFECTED').length}</b><span>Unaffected</span></div><div><b className="blue-text">{assets.filter((asset) => asset.result === 'INDETERMINATE').length}</b><span>Indeterminate</span></div></div>
      {assets.length > 0 && <div className="ct-report-section"><h3>Product and version comparison</h3><AssetTable assets={assets} /></div>}
      {rules.length > 0 && <div className="ct-report-section"><h3>Regulatory requirement matching</h3><RegulationAssessmentList assessments={buildRegulationAssessments(rules, controls, assets)} /></div>}
      {controls.length > 0 && <div className="ct-report-section"><h3>Control and asset matching</h3><div className="ct-control-register">{controls.map((control) => <ControlAssessmentRow key={control.id} control={control} assets={assets} />)}</div></div>}
      {assets.length > 0 && <div className="ct-report-section"><h3>Corrective actions</h3>{assets.filter((asset) => asset.result === 'AFFECTED_CONFIRMED' || asset.result === 'INDETERMINATE').map((asset) => <p key={asset.id}><span className="ct-action-number">{asset.id}</span>{asset.result === 'AFFECTED_CONFIRMED' ? `Update ${asset.product} on ${asset.name}` : `Verify inventory information for ${asset.name}`}<b>{asset.priority} · IT Operations</b></p>)}</div>}
      <div className="ct-report-foot"><span>{organizationName} · {advisories.length} advisories · {rules.length} regulations · {controls.length} controls</span><button className="ct-button ct-small ct-primary" onClick={() => window.print()}>Print / Save PDF</button></div>
    </section> : <section className="ct-card ct-table-card"><EmptyState title="No report data available" description="Import assets, advisories, regulations, or controls, then generate an assessment report." action={hasData ? onGenerate : undefined} actionLabel="Generate report" /></section>}
  </>
}

function SettingsPage({ provider, setProvider, providerUrl, setProviderUrl, providerKey, setProviderKey, providerSchema, setProviderSchema, saved, onSave, saving, riskFormula, setRiskFormula, riskScale, setRiskScale }: { provider: string; setProvider: (value: string) => void; providerUrl: string; setProviderUrl: (value: string) => void; providerKey: string; setProviderKey: (value: string) => void; providerSchema: string; setProviderSchema: (value: string) => void; saved: boolean; onSave: () => void; saving: boolean; riskFormula: string; setRiskFormula: (value: string) => void; riskScale: string; setRiskScale: (value: string) => void }) {
  const [expandedSetting, setExpandedSetting] = useState<'risk' | 'provider' | null>(null)
  return <>
    <PageHeading kicker="WORKSPACE PREFERENCES" title="Settings" description="Open a setting to review or change its configuration." />
    <div className="ct-settings-grid">
      <section className={`ct-card ct-settings-card ${expandedSetting === 'risk' ? 'is-expanded' : ''}`}>
        <button className="ct-settings-toggle" aria-expanded={expandedSetting === 'risk'} aria-controls="ct-risk-settings" onClick={() => setExpandedSetting(expandedSetting === 'risk' ? null : 'risk')}>
          <span className="ct-settings-icon"><SlidersHorizontal size={17} /></span><span><b>Risk calculation</b></span>{expandedSetting === 'risk' ? <ChevronDown size={17} /> : <ChevronRight size={17} />}
        </button>
        {expandedSetting === 'risk' && <div id="ct-risk-settings" className="ct-settings-fields">
          <label className="ct-field-label">Risk formula<select value={riskFormula} onChange={(event) => setRiskFormula(event.target.value)}><option value="cvss">CVSS Base Score v3.1 (0–10)</option><option value="likelihood-impact">Likelihood × Impact (1–5 each)</option></select></label>
          <label className="ct-field-label">Rate risk out of<select value={riskScale} onChange={(event) => setRiskScale(event.target.value)}>{['5', '10', '20', '100'].map((scale) => <option key={scale} value={scale}>{scale}</option>)}</select></label>
        </div>}
      </section>
      <section className={`ct-card ct-settings-card ${expandedSetting === 'provider' ? 'is-expanded' : ''}`}>
        <button className="ct-settings-toggle" aria-expanded={expandedSetting === 'provider'} aria-controls="ct-provider-settings" onClick={() => setExpandedSetting(expandedSetting === 'provider' ? null : 'provider')}>
          <span className="ct-settings-icon settings-lavender"><Zap size={17} /></span><span><b>AI / LLM provider</b><small>Provider connection and normalization format</small></span>{expandedSetting === 'provider' ? <ChevronDown size={17} /> : <ChevronRight size={17} />}
        </button>
        {expandedSetting === 'provider' && <div id="ct-provider-settings" className="ct-settings-fields">
          <label className="ct-field-label">Provider<select value={provider} onChange={(event) => setProvider(event.target.value)}><option>Local model</option><option>OpenAI-compatible</option><option>Azure OpenAI</option><option>Anthropic-compatible</option></select></label>
          <label className="ct-field-label">Base URL<input type="url" value={providerUrl} onChange={(event) => setProviderUrl(event.target.value)} placeholder="https://your-model-endpoint.example" /></label>
          <label className="ct-field-label">API key<input type="password" value={providerKey} onChange={(event) => setProviderKey(event.target.value)} placeholder="Enter provider API key" /></label>
          <label className="ct-field-label">Normalization schema<select value={providerSchema} onChange={(event) => setProviderSchema(event.target.value)}><option>Regulatory rule YAML</option><option>Security advisory YAML</option><option>Evidence record JSON</option></select></label>
          <button className="ct-button ct-primary" onClick={onSave} disabled={saving}>{saving ? 'Checking provider…' : saved ? 'Provider settings saved ✓' : 'Save provider settings'}</button>
        </div>}
      </section>
      <section className="ct-card ct-settings-card ct-assessment-rules">
        <div className="ct-settings-heading">
          <span className="ct-settings-icon"><ShieldCheck size={17} /></span>
          <span><b>Assessment rules</b><small>Product identity, unknown data, and version scheme</small></span>
        </div>
        <div className="ct-settings-fields">
          <div className="ct-ai-disclaimer">{riskFormula === 'cvss' ? <>CVSS base score / 10 × {riskScale}. The CVSS source score remains on its standard 0–10 scale. See the <a href="https://www.first.org/cvss/v3.1/specification-document" target="_blank" rel="noreferrer">FIRST CVSS v3.1 specification</a>.</> : <>Likelihood (1–5) × impact (1–5) / 25 × {riskScale}. This is a transparent local risk-matrix formula, not a CVSS score. Record both inputs and retain the unscaled product.</>} Scores are scaled linearly; keep the underlying inputs for auditability.</div>
          <label className="ct-setting-row"><span><b>Require exact product identity match</b><small>Do not use fuzzy product-name matching for exposure results.</small></span><input type="checkbox" defaultChecked /></label>
          <label className="ct-setting-row"><span><b>Unknown asset data returns INDETERMINATE</b><small>Missing inventory details do not mean unaffected.</small></span><input type="checkbox" defaultChecked /></label>
          <label className="ct-field-label">Version scheme<select defaultValue="numeric_dot"><option value="numeric_dot">Numeric dot-separated</option><option disabled>Other schemes (unsupported)</option></select></label>
        </div>
      </section>
    </div>
  </>
}

function EmptyState({ title, description, action, actionLabel }: { title: string; description: string; action?: () => void; actionLabel?: string }) {
  return <div className="ct-empty-state"><span className="ct-empty-mark"><Activity size={18} /></span><div className="ct-empty-state-heading"><b>{title}</b><InfoTooltip message={description} /></div>{action && <button className="ct-button ct-quiet" onClick={action}>{actionLabel}</button>}</div>
}

function parseCsv(content: string): string[][] {
  const rows: string[][] = [[]]
  let field = ''
  let quoted = false
  for (let index = 0; index < content.length; index += 1) {
    const character = content[index]
    if (character === '"') {
      if (quoted && content[index + 1] === '"') {
        field += '"'
        index += 1
      } else {
        quoted = !quoted
      }
    } else if (character === ',' && !quoted) {
      rows[rows.length - 1].push(field)
      field = ''
    } else if (character === '\n' && !quoted) {
      rows[rows.length - 1].push(field)
      field = ''
      rows.push([])
    } else if (character !== '\r' || quoted) {
      field += character
    }
  }
  if (quoted) throw new Error('CSV contains an unclosed quoted field.')
  rows[rows.length - 1].push(field)
  return rows.filter((row) => row.some((cell) => cell.trim() !== ''))
}

function csvCell(value: string): string {
  const safeValue = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value
  return `"${safeValue.replaceAll('"', '""')}"`
}

function resultClass(result: string) {
  if (result === 'AFFECTED_CONFIRMED') return 'result-danger'
  if (result === 'NOT_AFFECTED') return 'result-safe'
  if (result === 'POTENTIALLY_AFFECTED') return 'result-warning'
  return 'result-unknown'
}

function evaluateAdvisory(asset: AssetFinding, advisories: WorkspaceRecord[]): AssetFinding {
  const product = asset.product.trim().toLowerCase()
  if (!product || product === 'unknown product' || !asset.version || asset.version.toLowerCase() === 'unknown') {
    return { ...asset, result: 'INDETERMINATE', priority: 'Medium' }
  }
  const candidates = advisories.filter((advisory) => advisory.affectedProduct?.trim().toLowerCase() === product)
  if (!candidates.length) return { ...asset, result: 'INDETERMINATE', priority: 'Medium' }
  const comparisons = candidates.map((advisory) => {
    if (!advisory.introducedVersion || !advisory.fixedVersion) return null
    const from = compareNumericVersions(asset.version, advisory.introducedVersion)
    const to = compareNumericVersions(asset.version, advisory.fixedVersion)
    return from === null || to === null ? null : from >= 0 && to < 0
  }).filter((match): match is boolean => match !== null)
  if (comparisons.some(Boolean)) return { ...asset, result: 'AFFECTED_CONFIRMED', priority: asset.exposure === 'Internet-facing' ? 'Critical' : 'High' }
  if (comparisons.length !== candidates.length) return { ...asset, result: 'INDETERMINATE', priority: 'Medium' }
  if (!comparisons.length) return { ...asset, result: 'INDETERMINATE', priority: 'Medium' }
  return { ...asset, result: 'NOT_AFFECTED', priority: 'Low' }
}

function compareNumericVersions(left: string, right: string): number | null {
  const parse = (value: string) => {
    if (!/^\d+(?:\.\d+)*$/.test(value)) return null
    const parts = value.split('.').map(Number)
    return parts.every(Number.isSafeInteger) ? parts : null
  }
  const leftParts = parse(left)
  const rightParts = parse(right)
  if (!leftParts || !rightParts) return null
  const length = Math.max(leftParts.length, rightParts.length)
  for (let index = 0; index < length; index += 1) {
    const difference = (leftParts[index] ?? 0) - (rightParts[index] ?? 0)
    if (difference !== 0) return difference < 0 ? -1 : 1
  }
  return 0
}

function downloadAttachment(file: File) {
  const url = URL.createObjectURL(file)
  const link = document.createElement('a')
  link.href = url
  link.download = file.name
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function assetYaml(asset: AssetFinding): string {
  return `asset_id: ${asset.id}\nasset_name: "${asset.name}"\norganization: "${organizationName}"\ndepartment: "${asset.department || 'unassigned'}"\nproduct: "${asset.product}"\nproduct_version: "${asset.version}"\noperating_system: "${asset.os}"\nnetwork_exposure: "${asset.exposure}"\nexposure_result: ${asset.result}\npriority: ${asset.priority}`
}

function createDemoAssets(startIndex: number): AssetFinding[] {
  return demoInventory.map((asset, index) => ({
    ...asset,
    id: `ASSET-${String(startIndex + index + 1).padStart(3, '0')}`,
    result: 'INDETERMINATE',
    priority: 'Medium',
  }))
}
