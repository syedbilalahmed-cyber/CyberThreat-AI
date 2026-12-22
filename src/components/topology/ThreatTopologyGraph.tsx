import {
  ArrowRight,
  Building,
  CheckCircle2,
  ChevronRight,
  Database,
  ExternalLink,
  Eye,
  FileCode,
  FileText,
  Filter,
  Globe2,
  Hash,
  Info,
  Key,
  Layers,
  Lock,
  Mail,
  Maximize2,
  Minus,
  Network,
  Plus,
  Radio,
  RefreshCw,
  RotateCcw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  Wifi,
  X,
} from 'lucide-react'
import { useMemo, useRef, useState } from 'react'
import {
  buildThreatTopology,
  type NodeType,
  type SourceAttribution,
  type TopologyEdge,
  type TopologyGraph,
  type TopologyNode,
} from '../../services/topologyBuilder'
import type { ScanResult } from '../../types'

interface ThreatTopologyGraphProps {
  scanResult?: ScanResult | Record<string, unknown> | null
  heightClass?: string
}

// Visual configuration by Node Type
const nodeTypeConfig: Record<
  NodeType,
  {
    icon: React.ComponentType<{ size?: number; className?: string }>
    bgColor: string
    borderColor: string
    textColor: string
    badgeColor: string
  }
> = {
  target: {
    icon: Shield,
    bgColor: 'bg-primarySoft',
    borderColor: 'border-primary',
    textColor: 'text-primary',
    badgeColor: 'bg-primary text-white',
  },
  domain: {
    icon: Globe2,
    bgColor: 'bg-blue-500/10',
    borderColor: 'border-blue-500/40',
    textColor: 'text-blue-600 dark:text-blue-400',
    badgeColor: 'bg-blue-600 text-white',
  },
  ipv4: {
    icon: Wifi,
    bgColor: 'bg-emerald-500/10',
    borderColor: 'border-emerald-500/40',
    textColor: 'text-emerald-600 dark:text-emerald-400',
    badgeColor: 'bg-emerald-600 text-white',
  },
  ipv6: {
    icon: Wifi,
    bgColor: 'bg-emerald-500/10',
    borderColor: 'border-emerald-500/40',
    textColor: 'text-emerald-600 dark:text-emerald-400',
    badgeColor: 'bg-emerald-600 text-white',
  },
  asn: {
    icon: Layers,
    bgColor: 'bg-purple-500/10',
    borderColor: 'border-purple-500/40',
    textColor: 'text-purple-600 dark:text-purple-400',
    badgeColor: 'bg-purple-600 text-white',
  },
  organization: {
    icon: Building,
    bgColor: 'bg-indigo-500/10',
    borderColor: 'border-indigo-500/40',
    textColor: 'text-indigo-600 dark:text-indigo-400',
    badgeColor: 'bg-indigo-600 text-white',
  },
  network: {
    icon: Network,
    bgColor: 'bg-cyan-500/10',
    borderColor: 'border-cyan-500/40',
    textColor: 'text-cyan-600 dark:text-cyan-400',
    badgeColor: 'bg-cyan-600 text-white',
  },
  location: {
    icon: Globe2,
    bgColor: 'bg-amber-500/10',
    borderColor: 'border-amber-500/40',
    textColor: 'text-amber-600 dark:text-amber-400',
    badgeColor: 'bg-amber-600 text-white',
  },
  nameserver: {
    icon: Server,
    bgColor: 'bg-sky-500/10',
    borderColor: 'border-sky-500/40',
    textColor: 'text-sky-600 dark:text-sky-400',
    badgeColor: 'bg-sky-600 text-white',
  },
  mailserver: {
    icon: Mail,
    bgColor: 'bg-pink-500/10',
    borderColor: 'border-pink-500/40',
    textColor: 'text-pink-600 dark:text-pink-400',
    badgeColor: 'bg-pink-600 text-white',
  },
  cname: {
    icon: ArrowRight,
    bgColor: 'bg-violet-500/10',
    borderColor: 'border-violet-500/40',
    textColor: 'text-violet-600 dark:text-violet-400',
    badgeColor: 'bg-violet-600 text-white',
  },
  ptr: {
    icon: RotateCcw,
    bgColor: 'bg-teal-500/10',
    borderColor: 'border-teal-500/40',
    textColor: 'text-teal-600 dark:text-teal-400',
    badgeColor: 'bg-teal-600 text-white',
  },
  certificate: {
    icon: Lock,
    bgColor: 'bg-orange-500/10',
    borderColor: 'border-orange-500/40',
    textColor: 'text-orange-600 dark:text-orange-400',
    badgeColor: 'bg-orange-600 text-white',
  },
  http_endpoint: {
    icon: Radio,
    bgColor: 'bg-lime-500/10',
    borderColor: 'border-lime-500/40',
    textColor: 'text-lime-600 dark:text-lime-400',
    badgeColor: 'bg-lime-600 text-white',
  },
  file: {
    icon: FileText,
    bgColor: 'bg-blue-500/10',
    borderColor: 'border-blue-500/40',
    textColor: 'text-blue-600 dark:text-blue-400',
    badgeColor: 'bg-blue-600 text-white',
  },
  hash: {
    icon: Hash,
    bgColor: 'bg-rose-500/10',
    borderColor: 'border-rose-500/40',
    textColor: 'text-rose-600 dark:text-rose-400',
    badgeColor: 'bg-rose-600 text-white',
  },
  virustotal: {
    icon: ShieldAlert,
    bgColor: 'bg-red-500/10',
    borderColor: 'border-red-500/40',
    textColor: 'text-red-600 dark:text-red-400',
    badgeColor: 'bg-red-600 text-white',
  },
}

export function ThreatTopologyGraph({ scanResult, heightClass = 'min-h-[580px]' }: ThreatTopologyGraphProps) {
  // Dynamically build graph topology from current scan result exclusively
  const graph: TopologyGraph = useMemo(() => {
    return buildThreatTopology(scanResult)
  }, [scanResult])

  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null)
  const [activeSourceFilter, setActiveSourceFilter] = useState<string>('ALL')
  const [zoom, setZoom] = useState(1)
  const [pan, setPan] = useState({ x: 0, y: 0 })
  const [isDragging, setIsDragging] = useState(false)
  const [dragStart, setDragStart] = useState({ x: 0, y: 0 })

  const svgRef = useRef<SVGSVGElement>(null)

  // Empty state handling
  if (!graph.nodes.length) {
    return (
      <div className={`card flex flex-col items-center justify-center p-12 text-center ${heightClass}`}>
        <span className="flex h-16 w-16 items-center justify-center rounded-2xl bg-surfaceAlt text-muted border">
          <Network size={32} />
        </span>
        <h3 className="mt-5 text-lg font-bold">No relationship data available for this target</h3>
        <p className="mt-2 text-sm text-muted max-w-md">
          The current scan did not return external infrastructure, DNS, or network relationships.
        </p>
      </div>
    )
  }

  // Filter nodes based on active source filter
  const filteredNodes = useMemo(() => {
    if (activeSourceFilter === 'ALL') return graph.nodes
    return graph.nodes.filter(n => n.source === activeSourceFilter || n.type === 'target')
  }, [graph.nodes, activeSourceFilter])

  const filteredNodeIds = useMemo(() => new Set(filteredNodes.map(n => n.id)), [filteredNodes])

  const filteredEdges = useMemo(() => {
    return graph.edges.filter(e => filteredNodeIds.has(e.source) && filteredNodeIds.has(e.target))
  }, [graph.edges, filteredNodeIds])

  // Compute layout positions for nodes (multi-tier radial/hierarchical layout)
  const layoutNodes = useMemo(() => {
    const rootNode = filteredNodes.find(n => n.id.startsWith('root_')) || filteredNodes[0]
    const otherNodes = filteredNodes.filter(n => n.id !== rootNode?.id)

    const result: (TopologyNode & { x: number; y: number })[] = []

    const centerX = 450
    const centerY = 300

    if (rootNode) {
      result.push({ ...rootNode, x: centerX, y: centerY })
    }

    // Group other nodes by category/source
    const count = otherNodes.length
    if (count > 0) {
      const radiusBase = Math.min(260 + count * 6, 380)
      otherNodes.forEach((node, i) => {
        const angle = (i / count) * 2 * Math.PI - Math.PI / 2
        // Alternate radius slightly to avoid label overlap
        const r = radiusBase * (i % 2 === 0 ? 1 : 0.82)
        const x = centerX + r * Math.cos(angle)
        const y = centerY + r * Math.sin(angle)
        result.push({ ...node, x, y })
      })
    }

    return result
  }, [filteredNodes])

  const nodePosMap = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>()
    layoutNodes.forEach(n => map.set(n.id, { x: n.x, y: n.y }))
    return map
  }, [layoutNodes])

  // Selected Node Details
  const selectedNode = useMemo(() => {
    if (!selectedNodeId) return null
    return graph.nodes.find(n => n.id === selectedNodeId) || null
  }, [selectedNodeId, graph.nodes])

  // Mouse pan handlers
  const handleMouseDown = (e: React.MouseEvent) => {
    if (e.button !== 0) return
    setIsDragging(true)
    setDragStart({ x: e.clientX - pan.x, y: e.clientY - pan.y })
  }

  const handleMouseMove = (e: React.MouseEvent) => {
    if (!isDragging) return
    setPan({ x: e.clientX - dragStart.x, y: e.clientY - dragStart.y })
  }

  const handleMouseUp = () => setIsDragging(false)

  const handleWheel = (e: React.WheelEvent) => {
    e.preventDefault()
    const zoomFactor = e.deltaY < 0 ? 1.1 : 0.9
    setZoom(z => Math.max(0.4, Math.min(2.5, z * zoomFactor)))
  }

  const resetView = () => {
    setZoom(1)
    setPan({ x: 0, y: 0 })
    setSelectedNodeId(null)
  }

  return (
    <div className={`card relative overflow-hidden flex flex-col ${heightClass}`}>
      {/* Top Controls Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b bg-surfaceAlt px-5 py-3.5 z-10">
        <div className="flex items-center gap-3">
          <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary text-white">
            <Network size={18} />
          </span>
          <div>
            <div className="flex items-center gap-2">
              <h3 className="font-bold text-sm">Security Topology & Relationships</h3>
              <span className="rounded-full bg-surface px-2 py-0.5 text-[11px] font-bold text-muted border">
                {graph.nodes.length} Nodes · {graph.edges.length} Relationships
              </span>
            </div>
            <p className="text-xs text-muted">
              Live infrastructure topology discovered for <span className="font-semibold text-text">{graph.target}</span>
            </p>
          </div>
        </div>

        {/* Action buttons & source filters */}
        <div className="flex flex-wrap items-center gap-2">
          {/* Source filters */}
          <div className="flex items-center gap-1 overflow-x-auto rounded-lg border bg-surface p-1 text-xs">
            <button
              onClick={() => setActiveSourceFilter('ALL')}
              className={`rounded px-2.5 py-1 font-bold transition-colors ${
                activeSourceFilter === 'ALL' ? 'bg-primary text-white' : 'text-muted hover:text-text'
              }`}
            >
              All Sources
            </button>
            {graph.summary.sources.map(src => (
              <button
                key={src}
                onClick={() => setActiveSourceFilter(src)}
                className={`rounded px-2 py-1 font-semibold transition-colors ${
                  activeSourceFilter === src ? 'bg-primary text-white' : 'text-muted hover:text-text'
                }`}
              >
                {src}
              </button>
            ))}
          </div>

          {/* Zoom controls */}
          <div className="flex items-center gap-1 rounded-lg border bg-surface p-1">
            <button
              onClick={() => setZoom(z => Math.min(2.5, z * 1.2))}
              className="p-1.5 text-muted hover:text-text rounded hover:bg-surfaceAlt"
              title="Zoom In"
            >
              <Plus size={14} />
            </button>
            <span className="px-1 text-[11px] font-bold text-muted w-10 text-center">
              {Math.round(zoom * 100)}%
            </span>
            <button
              onClick={() => setZoom(z => Math.max(0.4, z * 0.8))}
              className="p-1.5 text-muted hover:text-text rounded hover:bg-surfaceAlt"
              title="Zoom Out"
            >
              <Minus size={14} />
            </button>
            <button
              onClick={resetView}
              className="p-1.5 text-muted hover:text-text rounded hover:bg-surfaceAlt ml-1 border-l"
              title="Reset View"
            >
              <RotateCcw size={14} />
            </button>
          </div>
        </div>
      </div>

      {/* Main Canvas Area */}
      <div className="relative flex-1 bg-surfaceAlt/40 overflow-hidden flex">
        <svg
          ref={svgRef}
          onMouseDown={handleMouseDown}
          onMouseMove={handleMouseMove}
          onMouseUp={handleMouseUp}
          onMouseLeave={handleMouseUp}
          onWheel={handleWheel}
          className={`w-full h-full min-h-[480px] cursor-grab ${isDragging ? 'cursor-grabbing' : ''}`}
          viewBox="0 0 900 600"
        >
          <defs>
            {/* Edge arrow marker */}
            <marker
              id="edge-arrow"
              viewBox="0 0 10 10"
              refX="22"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8" />
            </marker>
            <marker
              id="edge-arrow-active"
              viewBox="0 0 10 10"
              refX="22"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#3b82f6" />
            </marker>

            {/* Background grid pattern */}
            <pattern id="topology-grid" width="40" height="40" patternUnits="userSpaceOnUse">
              <path d="M 40 0 L 0 0 0 40" fill="none" stroke="currentColor" strokeOpacity="0.04" />
            </pattern>
          </defs>

          {/* Grid Background */}
          <rect width="100%" height="100%" fill="url(#topology-grid)" />

          {/* Transform container for pan & zoom */}
          <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
            {/* Edges */}
            {filteredEdges.map(edge => {
              const srcPos = nodePosMap.get(edge.source)
              const dstPos = nodePosMap.get(edge.target)
              if (!srcPos || !dstPos) return null

              const isSelected = selectedNodeId === edge.source || selectedNodeId === edge.target
              const midX = (srcPos.x + dstPos.x) / 2
              const midY = (srcPos.y + dstPos.y) / 2

              return (
                <g key={edge.id} className="transition-opacity duration-200">
                  <line
                    x1={srcPos.x}
                    y1={srcPos.y}
                    x2={dstPos.x}
                    y2={dstPos.y}
                    stroke={isSelected ? '#3b82f6' : '#cbd5e1'}
                    strokeWidth={isSelected ? 2.5 : 1.5}
                    strokeDasharray={edge.label.includes('status') ? '4 4' : undefined}
                    markerEnd={isSelected ? 'url(#edge-arrow-active)' : 'url(#edge-arrow)'}
                    className="dark:stroke-slate-700"
                  />
                  {/* Edge Label Badge */}
                  <g transform={`translate(${midX}, ${midY})`}>
                    <rect
                      x={-(edge.label.length * 3.2 + 8)}
                      y="-9"
                      width={edge.label.length * 6.4 + 16}
                      height="18"
                      rx="9"
                      fill="#ffffff"
                      stroke={isSelected ? '#3b82f6' : '#e2e8f0'}
                      strokeWidth="1"
                      className="dark:fill-slate-900 dark:stroke-slate-800"
                    />
                    <text
                      textAnchor="middle"
                      dominantBaseline="central"
                      className="text-[9px] font-bold fill-slate-500 dark:fill-slate-400 select-none"
                    >
                      {edge.label}
                    </text>
                  </g>
                </g>
              )
            })}

            {/* Nodes */}
            {layoutNodes.map(node => {
              const cfg = nodeTypeConfig[node.type] || nodeTypeConfig.target
              const IconComp = cfg.icon
              const isSelected = selectedNodeId === node.id
              const isRoot = node.id.startsWith('root_')
              const width = isRoot ? 170 : 140
              const height = isRoot ? 58 : 46

              return (
                <g
                  key={node.id}
                  transform={`translate(${node.x}, ${node.y})`}
                  onMouseDown={e => e.stopPropagation()}
                  onClick={e => {
                    e.stopPropagation()
                    setSelectedNodeId(node.id === selectedNodeId ? null : node.id)
                  }}
                  className="group cursor-pointer"
                >
                  {/* Selection ring glow */}
                  {isSelected && (
                    <rect
                      x={-(width / 2) - 6}
                      y={-(height / 2) - 6}
                      width={width + 12}
                      height={height + 12}
                      rx="14"
                      fill="none"
                      stroke="#3b82f6"
                      strokeWidth="3"
                      strokeOpacity="0.5"
                    />
                  )}

                  {/* Node container card */}
                  <rect
                    x={-(width / 2)}
                    y={-(height / 2)}
                    width={width}
                    height={height}
                    rx="10"
                    className={`fill-white dark:fill-slate-900 transition-colors duration-150 ${
                      isSelected
                        ? 'stroke-primary stroke-2'
                        : 'stroke-slate-200 dark:stroke-slate-800 stroke-1 group-hover:stroke-primary/70'
                    }`}
                    filter="drop-shadow(0 2px 4px rgba(0,0,0,0.05))"
                  />

                  {/* Icon badge */}
                  <g transform={`translate(${-(width / 2) + 12}, 0)`}>
                    <circle r="12" className={cfg.bgColor} />
                    <foreignObject x="-8" y="-8" width="16" height="16">
                      <div className={`flex items-center justify-center h-full w-full ${cfg.textColor}`}>
                        <IconComp size={14} />
                      </div>
                    </foreignObject>
                  </g>

                  {/* Text labels */}
                  <g transform={`translate(${-(width / 2) + 30}, ${-(height / 2) + 14})`}>
                    <text
                      className="text-[11px] font-bold fill-slate-800 dark:fill-slate-100 select-none"
                      dominantBaseline="hanging"
                    >
                      {node.label.length > 18 ? `${node.label.substring(0, 16)}…` : node.label}
                    </text>
                    <text
                      y="16"
                      className="text-[9px] font-medium fill-slate-400 dark:fill-slate-500 select-none"
                      dominantBaseline="hanging"
                    >
                      {node.sublabel ? (node.sublabel.length > 20 ? `${node.sublabel.substring(0, 18)}…` : node.sublabel) : node.category}
                    </text>
                  </g>
                </g>
              )
            })}
          </g>
        </svg>

        {/* Node Inspection Detail Panel */}
        {selectedNode && (
          <aside className="absolute right-4 top-4 bottom-4 w-80 rounded-xl border bg-surface/95 backdrop-blur-md p-5 shadow-lg overflow-y-auto z-20 flex flex-col">
            <div className="flex items-center justify-between border-b pb-3">
              <div className="flex items-center gap-2">
                <span className={`p-1.5 rounded-lg ${nodeTypeConfig[selectedNode.type]?.bgColor} ${nodeTypeConfig[selectedNode.type]?.textColor}`}>
                  {(() => {
                    const IconC = nodeTypeConfig[selectedNode.type]?.icon || Shield
                    return <IconC size={16} />
                  })()}
                </span>
                <div>
                  <h4 className="font-bold text-sm">Node Details</h4>
                  <span className="text-[10px] text-muted uppercase tracking-wider font-bold">
                    {selectedNode.type}
                  </span>
                </div>
              </div>
              <button
                onClick={() => setSelectedNodeId(null)}
                className="text-muted hover:text-text p-1"
                title="Close"
              >
                <X size={16} />
              </button>
            </div>

            <div className="mt-4 space-y-3.5 text-xs flex-1">
              <div>
                <span className="text-muted block text-[10px] uppercase font-bold">Identifier / Label</span>
                <span className="font-bold font-mono text-sm break-all mt-0.5 block">{selectedNode.label}</span>
              </div>

              {selectedNode.sublabel && (
                <div>
                  <span className="text-muted block text-[10px] uppercase font-bold">Description</span>
                  <span className="text-text mt-0.5 block">{selectedNode.sublabel}</span>
                </div>
              )}

              <div className="rounded-lg bg-surfaceAlt p-2.5 border">
                <span className="text-muted block text-[10px] uppercase font-bold">Source Attribution</span>
                <span className="font-bold text-primary flex items-center gap-1.5 mt-1">
                  <Database size={13} /> {selectedNode.source}
                </span>
              </div>

              {/* Raw Details / Fields */}
              {selectedNode.details && Object.keys(selectedNode.details).length > 0 && (
                <div>
                  <span className="text-muted block text-[10px] uppercase font-bold mb-2">Verified Attributes</span>
                  <dl className="space-y-2 bg-surfaceAlt/60 rounded-lg p-3 border">
                    {Object.entries(selectedNode.details).map(([k, v]) => {
                      if (v === null || v === undefined || (Array.isArray(v) && v.length === 0)) return null
                      const valStr = typeof v === 'object' ? JSON.stringify(v) : String(v)
                      return (
                        <div key={k} className="border-b last:border-0 pb-1.5 last:pb-0">
                          <dt className="text-muted font-medium text-[10px] capitalize">{k.replace(/_/g, ' ')}</dt>
                          <dd className="font-mono text-text font-semibold break-all text-[11px] mt-0.5">{valStr}</dd>
                        </div>
                      )
                    })}
                  </dl>
                </div>
              )}
            </div>

            <div className="mt-4 pt-3 border-t text-[10px] text-muted flex items-center justify-between">
              <span>Scanned: {graph.scanned_at ? new Date(graph.scanned_at).toLocaleTimeString() : 'Current'}</span>
              <span className="text-success font-bold flex items-center gap-1">
                <CheckCircle2 size={11} /> Real Evidence
              </span>
            </div>
          </aside>
        )}
      </div>

      {/* Footer Legend Bar */}
      <div className="border-t bg-surface px-5 py-2.5 text-xs text-muted flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-4 text-[11px]">
          <span className="font-bold text-text">Evidence Sources:</span>
          {graph.summary.sources.map(src => (
            <span key={src} className="flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-primary" />
              {src}
            </span>
          ))}
        </div>
        <div className="text-[11px]">
          Click any node to inspect authoritative attributes · Zoom with scroll or controls
        </div>
      </div>
    </div>
  )
}
