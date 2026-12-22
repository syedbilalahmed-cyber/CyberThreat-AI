import {
  AlertCircle,
  ArrowRight,
  Bot,
  BrainCircuit,
  FileCode,
  FileText,
  Loader2,
  Paperclip,
  RotateCcw,
  Send,
  Shield,
  Sparkles,
  Upload,
  User,
  X,
} from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { chatService, type ChatMessage, type FileUploadAnalysisResponse } from '../../services/chatService'
import type { ScanResult } from '../../types'

interface AIChatbotProps {
  scanResult?: ScanResult | null
}

const defaultPromptChips = [
  'Explain this scan.',
  'What are the strongest indicators?',
  'Explain the DNS records.',
  'Explain the TLS certificate.',
  'What does the VirusTotal result mean?',
  'What should I investigate next?',
]

function renderInlineClean(text: string) {
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g)
  return parts.map((part, i) => {
    if (part.startsWith('**') && part.endsWith('**')) {
      return <strong key={i} className="font-semibold text-text">{part.slice(2, -2)}</strong>
    }
    if (part.startsWith('`') && part.endsWith('`')) {
      return <span key={i} className="font-mono text-[13px] font-medium text-text">{part.slice(1, -1)}</span>
    }
    // Strip any stray markdown stars or backticks
    return <span key={i}>{part.replace(/\*{1,3}/g, '').replace(/`/g, '')}</span>
  })
}

function FormattedMessage({ content }: { content: string }) {
  const lines = content.replace(/\r\n/g, '\n').split('\n')
  const blocks: ReactNode[] = []
  let listItems: string[] = []

  const flushList = (key: string) => {
    if (listItems.length === 0) return
    blocks.push(
      <ul key={key} className="my-1.5 ml-4 list-disc space-y-1 marker:text-primary">
        {listItems.map((item, idx) => (
          <li key={idx} className="leading-relaxed">
            {renderInlineClean(item)}
          </li>
        ))}
      </ul>,
    )
    listItems = []
  }

  lines.forEach((rawLine, index) => {
    const line = rawLine.trim()
    if (!line) {
      flushList(`list-${index}`)
      return
    }
    // Skip markdown divider lines like --- or ***
    if (/^[-*_]{3,}$/.test(line)) {
      flushList(`list-${index}`)
      blocks.push(<hr key={`hr-${index}`} className="my-2.5 border-border/70" />)
      return
    }
    // Bullet lines (*, -, •)
    const bulletMatch = line.match(/^(?:[*-]|•)\s+(.*)$/)
    if (bulletMatch) {
      listItems.push(bulletMatch[1])
      return
    }
    flushList(`list-${index}`)

    // Heading lines (#, ##, ###)
    const headingMatch = line.match(/^#{1,6}\s+(.*)$/)
    if (headingMatch) {
      blocks.push(
        <p key={`h-${index}`} className="mt-2.5 font-bold text-text first:mt-0">
          {renderInlineClean(headingMatch[1])}
        </p>,
      )
      return
    }

    // Regular paragraph line
    blocks.push(
      <p key={`p-${index}`} className="mt-1.5 leading-relaxed first:mt-0">
        {renderInlineClean(line)}
      </p>,
    )
  })

  flushList('list-end')
  return <div className="space-y-0.5">{blocks}</div>
}

export function AIChatbot({ scanResult }: AIChatbotProps) {
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      role: 'assistant',
      content: scanResult?.target
        ? `Hello! I am your AI Threat Intelligence Assistant. I am ready to explain the evidence, indicators, and detections for ${scanResult.target} (${scanResult.type}). How can I assist your investigation?`
        : `Hello! I am your AI Threat Intelligence Assistant. You can ask me questions about threat scans or upload a file for safe static hash analysis and threat intelligence lookup.`,
    },
  ])
  const [input, setInput] = useState('')
  const [loading, setLoading] = useState(false)
  const [uploading, setUploading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [attachedFile, setAttachedFile] = useState<File | null>(null)
  const [aiStatus, setAiStatus] = useState<{ available: boolean; model?: string } | null>(null)
  const [clearedNotice, setClearedNotice] = useState(false)

  const messagesContainerRef = useRef<HTMLDivElement>(null)
  const fileInputRef = useRef<HTMLInputElement>(null)
  const requestVersionRef = useRef(0)

  // Scroll only the inner conversation container (never jump the outer page)
  useEffect(() => {
    const el = messagesContainerRef.current
    if (!el) return
    el.scrollTo({ top: el.scrollHeight, behavior: 'smooth' })
  }, [messages, loading, uploading])

  // Check Ollama status on mount
  useEffect(() => {
    chatService
      .getStatus()
      .then(res => {
        setAiStatus({
          available: res.available,
          model: res.selected_model || res.models?.[0] || 'AI Assistant',
        })
      })
      .catch(() => {
        setAiStatus({ available: false })
      })
  }, [])

  const handleSend = async (customText?: string) => {
    const textToSend = (customText !== undefined ? customText : input).trim()
    if (!textToSend && !attachedFile) return
    if (loading || uploading) return

    setError(null)

    // If a file is attached, process upload
    if (attachedFile) {
      const fileToUpload = attachedFile
      setAttachedFile(null)
      setUploading(true)

      const userMsg: ChatMessage = {
        role: 'user',
        content: textToSend
          ? `[Attached File: ${fileToUpload.name}] ${textToSend}`
          : `Please analyze the uploaded file '${fileToUpload.name}'.`,
      }
      setMessages(prev => [...prev, userMsg])
      setInput('')

      const currentRequest = requestVersionRef.current
      try {
        const uploadRes: FileUploadAnalysisResponse = await chatService.uploadFile(
          fileToUpload,
          textToSend || undefined
        )
        if (requestVersionRef.current !== currentRequest) return

        const analysis = uploadRes.target_analysis as Record<string, unknown>
        const vtInfo = analysis.virustotal as Record<string, unknown> | undefined

        let formattedReply = uploadRes.ai_explanation || ''
        if (!formattedReply) {
          formattedReply = `File Analysis Report: ${uploadRes.filename}\n\n` +
            `• Size: ${(uploadRes.size_bytes / 1024).toFixed(2)} KB (${uploadRes.size_bytes} bytes)\n` +
            `• MIME Type: ${uploadRes.mime_type}\n` +
            `• SHA-256: ${uploadRes.sha256}\n` +
            `• SHA-1: ${uploadRes.sha1}\n` +
            `• MD5: ${uploadRes.md5}\n` +
            `• Provider Used: ${analysis.provider_used || 'Local Metadata & Hashes'}\n` +
            `• Verdict: ${analysis.verdict || 'Unknown'}\n`

          if (vtInfo && vtInfo.available) {
            formattedReply += `• VirusTotal Malicious Detections: ${vtInfo.malicious_votes ?? 0}\n`
          } else if (analysis.fallback_reason) {
            formattedReply += `• Fallback Note: ${analysis.fallback_reason}\n`
          }
        }

        const aiMsg: ChatMessage = {
          role: 'assistant',
          content: formattedReply,
        }
        setMessages(prev => [...prev, aiMsg])
      } catch (err: unknown) {
        if (requestVersionRef.current !== currentRequest) return
        const errorMsg = err instanceof Error ? err.message : 'File upload or analysis failed.'
        setError(errorMsg)
        setMessages(prev => [
          ...prev,
          {
            role: 'assistant',
            content: `**File Upload Error:** ${errorMsg}`,
          },
        ])
      } finally {
        setUploading(false)
      }
      return
    }

    // Normal text query
    const userMessage: ChatMessage = { role: 'user', content: textToSend }
    const updatedMessages = [...messages, userMessage]
    setMessages(updatedMessages)
    setInput('')
    setLoading(true)

    const currentRequest = requestVersionRef.current
    try {
      const response = await chatService.sendMessage(updatedMessages, scanResult)
      if (requestVersionRef.current !== currentRequest) return
      if (response.status === 'unavailable') {
        setMessages(prev => [
          ...prev,
          {
            role: 'assistant',
            content: `AI Assistant unavailable. ${response.error || 'Please ensure AI assistant is running or configured.'}`,
          },
        ])
      } else {
        setMessages(prev => [
          ...prev,
          { role: 'assistant', content: response.reply },
        ])
      }
    } catch (err: unknown) {
      if (requestVersionRef.current !== currentRequest) return
      const errorMsg = err instanceof Error ? err.message : 'Failed to generate AI response.'
      setError(errorMsg)
      setMessages(prev => [
        ...prev,
        {
          role: 'assistant',
          content: `AI Assistant unavailable. ${errorMsg}`,
        },
      ])
    } finally {
      setLoading(false)
    }
  }

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      const file = e.target.files[0]
      if (file.size > 10 * 1024 * 1024) {
        setError('File exceeds maximum limit of 10 MB.')
        return
      }
      setAttachedFile(file)
      setError(null)
    }
  }

  const clearChat = () => {
    requestVersionRef.current += 1
    setMessages([
      {
        role: 'assistant',
        content: scanResult?.target
          ? `Conversation cleared. I am grounded in the scan context for ${scanResult.target} (${scanResult.type}). What would you like to investigate?`
          : `Conversation cleared. How can I help with your security investigation?`,
      },
    ])
    setInput('')
    setLoading(false)
    setUploading(false)
    setError(null)
    setAttachedFile(null)
    if (fileInputRef.current) {
      fileInputRef.current.value = ''
    }
    if (messagesContainerRef.current) {
      messagesContainerRef.current.scrollTop = 0
    }
    setClearedNotice(true)
    window.setTimeout(() => setClearedNotice(false), 1800)
  }

  return (
    <div className="flex h-[calc(100vh-14rem)] min-h-[500px] max-h-[760px] flex-col overflow-hidden rounded-xl border bg-surface shadow-sm">
      {/* Header bar */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-b bg-surfaceAlt px-5 py-4">
        <div className="flex items-center gap-3">
          <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-primary text-white">
            <BrainCircuit size={20} />
          </span>
          <div>
            <div className="flex items-center gap-2">
              <h3 className="font-bold text-sm sm:text-base">AI Security Analyst</h3>
              <span
                className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-bold ${
                  aiStatus?.available
                    ? 'bg-success/10 text-success'
                    : 'bg-muted/20 text-muted'
                }`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    aiStatus?.available ? 'bg-success animate-pulse' : 'bg-muted'
                  }`}
                />
                {aiStatus?.available
                  ? `AI Model: ${aiStatus.model || 'Connected'}`
                  : 'AI Assistant Offline'}
              </span>
            </div>
            <p className="text-xs text-muted">
              Grounded exclusively in current scan evidence · Zero hallucinated indicators
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={clearChat}
          className="btn-secondary flex items-center gap-1.5 text-xs py-1.5 px-3"
          title="Start fresh conversation"
        >
          <RotateCcw size={13} />
          {clearedNotice ? 'Cleared!' : 'Clear conversation'}
        </button>
      </div>

      {/* Current Scan Context Badge */}
      {scanResult?.target && (
        <div className="shrink-0 border-b bg-primarySoft/40 px-5 py-2.5 text-xs text-text flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Shield size={14} className="text-primary" />
            <span className="text-muted">Target Context:</span>
            <span className="font-bold font-mono break-all">{scanResult.target}</span>
            <span className="rounded bg-surface px-1.5 py-0.5 font-bold uppercase text-[10px] text-muted border">
              {scanResult.type}
            </span>
          </div>
          <div className="flex items-center gap-3">
            <span className="text-muted">Verdict:</span>
            <span
              className={`font-bold ${
                scanResult.verdict === 'Malicious'
                  ? 'text-danger'
                  : scanResult.verdict === 'Clean'
                  ? 'text-success'
                  : 'text-warning'
              }`}
            >
              {scanResult.verdict}
            </span>
          </div>
        </div>
      )}

      {/* Message History (Only this inner conversation scrolls) */}
      <div
        ref={messagesContainerRef}
        className="flex-1 min-h-0 space-y-4 overflow-y-auto overscroll-contain p-5 scroll-smooth"
      >
        {messages.map((m, idx) => (
          <div
            key={idx}
            className={`flex gap-3 ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}
          >
            {m.role === 'assistant' && (
              <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-primarySoft text-primary mt-1">
                <Bot size={18} />
              </span>
            )}
            <div
              className={`max-w-[85%] rounded-2xl px-4 py-3 text-sm leading-relaxed ${
                m.role === 'user'
                  ? 'bg-primary text-white rounded-tr-none whitespace-pre-wrap'
                  : 'bg-surfaceAlt border text-text rounded-tl-none'
              }`}
            >
              {m.role === 'assistant' ? <FormattedMessage content={m.content} /> : m.content}
            </div>
            {m.role === 'user' && (
              <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-surfaceAlt border text-muted mt-1">
                <User size={18} />
              </span>
            )}
          </div>
        ))}

        {(loading || uploading) && (
          <div className="flex gap-3 justify-start items-center text-sm text-muted">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-primarySoft text-primary">
              <Loader2 size={18} className="animate-spin" />
            </span>
            <span className="animate-pulse">
              {uploading
                ? 'Processing file metadata and querying threat intelligence...'
                : 'AI Security Analyst is analyzing evidence...'}
            </span>
          </div>
        )}
      </div>

      {/* Quick Question Chips */}
      <div className="shrink-0 border-t bg-surfaceAlt/50 px-4 py-2.5 overflow-x-auto flex gap-2">
        {defaultPromptChips.map(chip => (
          <button
            key={chip}
            onClick={() => handleSend(chip)}
            disabled={loading || uploading}
            className="shrink-0 rounded-full border bg-surface px-3 py-1 text-xs text-muted hover:border-primary hover:text-primary transition-colors disabled:opacity-50"
          >
            {chip}
          </button>
        ))}
      </div>

      {/* Attachment Preview if selected */}
      {attachedFile && (
        <div className="mx-4 mt-2 shrink-0 flex items-center justify-between rounded-lg border bg-surfaceAlt px-3 py-2 text-xs">
          <div className="flex items-center gap-2 truncate">
            <FileCode size={16} className="text-primary shrink-0" />
            <span className="font-semibold truncate">{attachedFile.name}</span>
            <span className="text-muted">({(attachedFile.size / 1024).toFixed(1)} KB)</span>
          </div>
          <button
            onClick={() => setAttachedFile(null)}
            className="text-muted hover:text-danger p-1"
            title="Remove attachment"
          >
            <X size={14} />
          </button>
        </div>
      )}

      {/* Error notification banner */}
      {error && (
        <div className="mx-4 mt-2 shrink-0 flex items-center gap-2 rounded-lg border border-danger/30 bg-danger/10 px-3 py-2 text-xs text-danger">
          <AlertCircle size={14} className="shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Input Bar */}
      <div className="shrink-0 border-t p-3 sm:p-4 bg-surface">
        <form
          onSubmit={e => {
            e.preventDefault()
            handleSend()
          }}
          className="flex items-center gap-2"
        >
          <input
            type="file"
            ref={fileInputRef}
            onChange={handleFileSelect}
            className="hidden"
            id="chat-file-input"
          />

          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            disabled={loading || uploading}
            className={`btn-secondary p-2.5 shrink-0 ${attachedFile ? 'text-primary border-primary' : 'text-muted'}`}
            title="Upload file for static metadata and hash analysis"
          >
            <Paperclip size={18} />
          </button>

          <input
            value={input}
            onChange={e => setInput(e.target.value)}
            placeholder={
              attachedFile
                ? `Ask about '${attachedFile.name}' or press Enter to analyze...`
                : 'Ask AI Analyst about this scan, indicators, DNS, TLS, or VirusTotal...'
            }
            disabled={loading || uploading}
            className="input flex-1 text-sm py-2.5"
          />

          <button
            type="submit"
            disabled={(!input.trim() && !attachedFile) || loading || uploading}
            className="btn-primary p-2.5 px-4 shrink-0"
          >
            {loading || uploading ? (
              <Loader2 size={18} className="animate-spin" />
            ) : (
              <Send size={18} />
            )}
          </button>
        </form>
      </div>
    </div>
  )
}
