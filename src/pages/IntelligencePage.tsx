import { BrainCircuit, Database, Globe2, Lock, Network, Radio, Server, ShieldCheck, Wifi } from 'lucide-react'
import { Link } from 'react-router-dom'
import { PageHeader } from '../components/common/UI'

const sources = [
  {
    title: 'URL Phishing ML Classifier',
    icon: BrainCircuit,
    type: 'Machine Learning',
    status: 'Active (Trained Model)',
    description: 'Evaluates 30 UCI structural and domain features using a trained GradientBoostingClassifier model for URL phishing detection.',
  },
  {
    title: 'VirusTotal v3 REST API',
    icon: ShieldCheck,
    type: 'External Intelligence',
    status: 'Priority 1 Provider',
    description: 'Primary reputation and multi-vendor detection provider for Domain, IPv4, IPv6, File, and Hash targets.',
  },
  {
    title: 'Authoritative RDAP Registry',
    icon: Globe2,
    type: 'Domain Intelligence',
    status: 'Live Fallback & Correlation',
    description: 'Direct ICANN/IANA RDAP queries for registrar details, creation dates, domain expiration, and DNSSEC validation.',
  },
  {
    title: 'Public DNS Record Resolver',
    icon: Server,
    type: 'DNS Infrastructure',
    status: 'Live Resolution',
    description: 'Resolves live authoritative A, AAAA, MX, NS, CNAME, TXT, SOA, and CAA records via public DNS resolvers.',
  },
  {
    title: 'IP / BGP / ASN Intelligence',
    icon: Network,
    type: 'Network Intelligence',
    status: 'Live BGP Lookups',
    description: 'Authoritative BGP ASN lookup, CIDR routing prefix, operating organization, geographic location, and reverse DNS (PTR).',
  },
  {
    title: 'TLS Handshake & Certificate Prober',
    icon: Lock,
    type: 'Cryptographic Evidence',
    status: 'Live Connection',
    description: 'Establishes live TLS socket connections to extract peer X.509 certificates, SANs, cipher suites, and RFC 6125 hostname matching.',
  },
  {
    title: 'HTTP Response & Security Headers',
    icon: Radio,
    type: 'Web Application Prober',
    status: 'Live Request',
    description: 'Performs live HTTP requests to observe status codes, server banners, redirect chains, and security headers (HSTS, CSP, XFO).',
  },
]

export function IntelligencePage() {
  return (
    <div>
      <PageHeader
        eyebrow="Intelligence Sources"
        title="Threat Intelligence Engines"
        description="Comprehensive overview of live detection engines, external intelligence providers, and authoritative network probers."
        action={
          <Link to="/scanner" className="btn-primary">
            Start Live Scan
          </Link>
        }
      />

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {sources.map(({ title, icon: Icon, type, status, description }) => (
          <article className="card p-5 flex flex-col justify-between" key={title}>
            <div>
              <div className="flex items-start justify-between">
                <span className="rounded-lg bg-primarySoft p-2.5 text-primary">
                  <Icon size={20} />
                </span>
                <span className="rounded-full bg-surfaceAlt px-2.5 py-1 text-[10px] font-bold text-muted border">
                  {status}
                </span>
              </div>
              <h2 className="mt-4 font-bold text-base">{title}</h2>
              <span className="text-[11px] font-semibold text-primary block mt-0.5">{type}</span>
              <p className="mt-3 text-xs leading-5 text-muted">{description}</p>
            </div>
            <div className="mt-5 border-t pt-3 flex items-center justify-between text-[11px]">
              <span className="text-muted">Data Source</span>
              <span className="font-bold text-success">Real Live Evidence</span>
            </div>
          </article>
        ))}
      </div>
    </div>
  )
}
