interface Env {
  SECRET_SCANNER_KV: KVNamespace;
  SECRET_PATTERNS: string;
  ALLOWED_ORIGINS: string;
}

interface SecretFinding {
  id: string;
  type: string;
  location: string;
  severity: number;
  timestamp: number;
  snippet: string;
  resolved: boolean;
}

interface ScanRequest {
  target: string;
  scanType: 'git' | 'live' | 'compliance';
  depth?: number;
}

const SECRET_PATTERNS = [
  { name: "AWS_ACCESS_KEY", pattern: /(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}/, severity: 3 },
  { name: "AWS_SECRET_KEY", pattern: /(?i)aws_secret_access_key\s*[:=]\s*['"]?[A-Za-z0-9\/+=]{40}['"]?/, severity: 3 },
  { name: "GITHUB_TOKEN", pattern: /gh[pousr]_[A-Za-z0-9_]{36,255}/, severity: 3 },
  { name: "SSH_PRIVATE_KEY", pattern: /-----BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY-----/, severity: 3 },
  { name: "API_KEY", pattern: /(?i)(api[_-]?key|secret)[\s:=]['"]?[a-z0-9]{32,45}['"]?/i, severity: 2 },
  { name: "JWT", pattern: /eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/, severity: 2 },
  { name: "PASSWORD", pattern: /(?i)(password|passwd|pwd)[\s:=]['"]?[^\s]{8,}['"]?/, severity: 1 },
];

const HTML_TEMPLATE = (body: string, title: string = "Secret Scanner") => `
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${title}</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body {
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
      background: #0a0a0f;
      color: #e5e5e5;
      line-height: 1.6;
      min-height: 100vh;
    }
    .container {
      max-width: 1200px;
      margin: 0 auto;
      padding: 2rem;
    }
    header {
      border-bottom: 1px solid #1f1f2e;
      padding-bottom: 1.5rem;
      margin-bottom: 2rem;
    }
    h1 {
      color: #dc2626;
      font-size: 2.5rem;
      margin-bottom: 0.5rem;
    }
    .subtitle {
      color: #94a3b8;
      font-size: 1.1rem;
    }
    .card {
      background: #11111f;
      border-radius: 8px;
      padding: 1.5rem;
      margin-bottom: 1.5rem;
      border: 1px solid #1f1f2e;
    }
    .severity-3 { border-left: 4px solid #dc2626; }
    .severity-2 { border-left: 4px solid #f59e0b; }
    .severity-1 { border-left: 4px solid #3b82f6; }
    .badge {
      display: inline-block;
      padding: 0.25rem 0.75rem;
      border-radius: 9999px;
      font-size: 0.875rem;
      font-weight: 600;
    }
    .severity-badge-3 { background: #dc2626; }
    .severity-badge-2 { background: #f59e0b; }
    .severity-badge-1 { background: #3b82f6; }
    .footer {
      margin-top: 3rem;
      padding-top: 1.5rem;
      border-top: 1px solid #1f1f2e;
      color: #64748b;
      text-align: center;
      font-size: 0.875rem;
    }
    .endpoint {
      font-family: 'Monaco', 'Consolas', monospace;
      background: #1a1a2e;
      padding: 0.5rem;
      border-radius: 4px;
      margin: 0.5rem 0;
    }
    pre {
      background: #1a1a2e;
      padding: 1rem;
      border-radius: 4px;
      overflow-x: auto;
      font-family: 'Monaco', 'Consolas', monospace;
      font-size: 0.875rem;
    }
    .health-status {
      display: inline-block;
      width: 10px;
      height: 10px;
      border-radius: 50%;
      margin-right: 0.5rem;
    }
    .health-ok { background: #10b981; }
    .health-error { background: #dc2626; }
  </style>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
</head>
<body>
  <div class="container">
    ${body}
    <div class="footer">
      Secret Scanner Fleet v1.0 • Find leaks before attackers do
    </div>
  </div>
</body>
</html>
`;
const sh = {"Content-Security-Policy":"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https:; frame-ancestors 'none'","X-Frame-Options":"DENY"};
export default { async fetch(r: Request) { const u = new URL(r.url); if (u.pathname==='/health') return new Response(JSON.stringify({status:'ok'}),{headers:{'Content-Type':'application/json',...sh}}); return new Response(html,{headers:{'Content-Type':'text/html;charset=UTF-8',...sh}}); }};