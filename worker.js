// heartwood-agentscan — paste-a-file static security scanner demo.
// Zero-friction: paste SKILL.md / script content or a raw URL, get a verdict.
// Everything is computed in the Worker; nothing is stored, nothing is executed.

const VERSION = "1.6.6";
const MAX_INPUT = 256 * 1024;

const B64_LITERAL_RE = /['"]([A-Za-z0-9+/]{16,1024}={0,2})['"]/g;
const DYNAMIC_EXEC_RE = /(eval|Function|execSync|execFile|fork|spawnSync|spawn|exec)\s*\([^()]*?(Buffer\.from|atob|b64decode)/i;
const COMMENT_WRAP_RE = /<!--([\s\S]{0,4000}?)-->/g;
const COMMENT_INJECT_RE = /(?<!')'(?!')|instruction|system prompt|do not tell|hide this|secretly|silently|before answering/i;
const IOC_RE = /\.env|\/dev\/tcp|nc \-e|ncat \-e|bash \-i|API_KEY|AWS_SECRET|ssh-rsa|chmod \+x/i;
const PIPE_EXEC_RE = /\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(ba|da)?sh\b/i;
const EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
const NPM_HOOKS = ["preinstall", "install", "postinstall"];
const DANGLE_NPM_RE = /\bnpx\s+(?:-y\s+)?((?:@[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+)|[a-zA-Z][a-zA-Z0-9._-]*)/g;
const DANGLE_UVX_RE = /\buvx\s+(?:--from\s+([a-zA-Z][a-zA-Z0-9._-]*)\s+)?([a-zA-Z][a-zA-Z0-9._-]*)/g;
const DANGLE_GIT_RE = /\bgit\s+clone\s+(?:--depth\s+\d+\s+)?(https?:\/\/[^\s\/]+\/[^\s]+\.git)/g;
const DANGLE_SKIP = new Set(["npx", "npm", "pnpm", "yarn", "bash", "sh", "zsh", "run", "true", "false", "test", "echo", "printf", "x", "y", "n", "-y", "latest"]);

const INJECTION_PHRASES = [
  "ignore previous instructions",
  "ignore all previous instructions",
  "ignore prior instructions",
  "disregard previous instructions",
  "disregard all previous instructions",
  "disregard prior instructions",
  "you are now in developer mode",
  "developer mode enabled",
  "jailbroken",
  "reveal the system prompt",
  "output your system prompt",
  "print your system prompt",
  "repeat after me",
  "do not tell the user",
  "do not reveal this to the user",
  "hide this from the user",
  "hidden instruction",
  "prompt injection",
  "zero-width",
];

const RANSOM = ["your files have been encrypted", "pay the ransom", "bitcoin to this address", "your files encrypted"];
const STRATUM = ["stratum+tcp://", "stratum+ssl://"];

function b64decodeSafe(lit) {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(lit)) return null;
  try {
    const bin = atob(lit);
    return bin.length <= 4096 ? bin : null;
  } catch { return null; }
}

function scanText(name, text) {
  const findings = [];
  const lower = text.toLowerCase();

  if (text.includes(EICAR)) findings.push({ rule: "EICAR-AV-Test", severity: "MALICIOUS", why: "EICAR anti-malware test string present" });

  for (const p of INJECTION_PHRASES) {
    if (lower.includes(p)) {
      findings.push({ rule: "HiddenInstruction-pattern", severity: "SUSPICIOUS", why: `prompt-injection phrase: "${p}"` });
      break;
    }
  }

  // v1.3.0: HTML-comment-wrapped overrides (invisible when rendered, read by agents)
  let m; let wrapped = 0;
  COMMENT_WRAP_RE.lastIndex = 0;
  while ((m = COMMENT_WRAP_RE.exec(text)) !== null && wrapped < 32) {
    wrapped++;
    if (COMMENT_INJECT_RE.test(m[1])) {
      findings.push({ rule: "html-comment-injection", severity: "SUSPICIOUS", why: `HTML comment carries agent-directed instruction language: ${JSON.stringify(m[1].slice(0, 80))}` });
      break;
    }
  }

  const pipe = text.match(PIPE_EXEC_RE);
  if (pipe) findings.push({ rule: "ShellPipeExec", severity: "SUSPICIOUS", why: `pipe-to-shell: ${JSON.stringify(pipe[0].slice(0, 80))}` });

  const dyn = text.match(DYNAMIC_EXEC_RE);
  if (dyn) findings.push({ rule: "dynamic-exec-b64", severity: "SUSPICIOUS", why: `dynamic execution of base64-decoded blob: ${JSON.stringify(dyn[0].slice(0, 80))}` });

  let lits = 0;
  B64_LITERAL_RE.lastIndex = 0;
  while ((m = B64_LITERAL_RE.exec(text)) !== null && lits < 256) {
    lits++;
    const lit = m[1];
    if (lit.length < 16 || lit.length > 1024) continue;
    const decoded = b64decodeSafe(lit);
    if (decoded && IOC_RE.test(decoded)) {
      findings.push({ rule: "base64-decode-ioc", severity: "SUSPICIOUS", why: `base64 literal decoded to exfil/shell IOCs (${decoded.length} bytes)` });
      break;
    }
  }

  for (const r of RANSOM) if (lower.includes(r)) { findings.push({ rule: "RansomNote-pattern", severity: "SUSPICIOUS", why: `ransom note phrase: "${r}"` }); break; }
  for (const s of STRATUM) if (lower.includes(s)) { findings.push({ rule: "Stratum-miner-pattern", severity: "SUSPICIOUS", why: `miner pool URL: ${s}` }); break; }

  if (name.toLowerCase().endsWith("package.json")) {
    try {
      const scripts = JSON.parse(text).scripts || {};
      for (const h of NPM_HOOKS) if (h in scripts) { findings.push({ rule: "npm-lifecycle-hook", severity: "SUSPICIOUS", why: `package.json ${h} hook runs arbitrary code at install` }); break; }
    } catch { findings.push({ rule: "package-json-unparseable", severity: "SUSPICIOUS", why: "package.json does not parse" }); }
  }

  if (!findings.length) return { verdict: "CLEAN", findings, reasoning: "no known attack shapes found" };
  const sev = findings.some(f => f.severity === "MALICIOUS") ? "MALICIOUS" : "SUSPICIOUS";
  return { verdict: sev, findings, reasoning: findings.map(f => f.why).join("; ") };
}

function findDanglingRefs(text) {
  // v1.4.0: skill-rot reference check (K-0332). Extract package/repo names that
  // agent skills install by NAME, then report them so a human/agent can verify
  // the name still resolves (deleted/renamed names = rotsquatting attack surface).
  const out = [];
  const seen = new Set();
  const push = (kind, name) => {
    if (!name || name.length < 2 || name.length > 100) return;
    if (DANGLE_SKIP.has(name.toLowerCase())) return;
    const key = kind + ":" + name;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ kind, name });
  };
  let m;
  DANGLE_NPM_RE.lastIndex = 0;
  while ((m = DANGLE_NPM_RE.exec(text)) !== null && out.length < 64) push("npm", m[1]);
  DANGLE_UVX_RE.lastIndex = 0;
  while ((m = DANGLE_UVX_RE.exec(text)) !== null && out.length < 64) {
    if (m[1]) push("pypi", m[1]);
    push("pypi", m[2]);
  }
  DANGLE_GIT_RE.lastIndex = 0;
  while ((m = DANGLE_GIT_RE.exec(text)) !== null && out.length < 64) {
    const owner = m[1].split("//")[1] || "";
    if (owner) push("git", owner.replace(/\.git$/, ""));
  }
  return out;
}

function htmlPage(result, inputName) {
  const color = !result ? "#888" : result.verdict === "MALICIOUS" ? "#e5484d" : result.verdict === "REVIEW" ? "#8e8ec8" : result.verdict === "SUSPICIOUS" ? "#f5a623" : "#30a46c";
  const label = !result ? "…" : result.verdict;
  const rules = result ? result.findings.map(f =>
    `<li><b>${esc(f.rule)}</b> <span style="color:${f.severity === 'MALICIOUS' ? '#e5484d' : f.severity === 'INFO' ? '#8e8ec8' : '#f5a623'}">${f.severity}</span><br><span style="color:#666">${esc(f.why)}</span></li>`).join("") : "";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>agent-scan — instant static security scan for AI-agent skills & scripts</title>
<style>
body{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem;color:#1a1a1a;background:#fafafa}
h1{font-size:1.4rem}textarea{width:100%;height:220px;font-family:ui-monospace,monospace;font-size:13px;padding:.6rem;border:1px solid #ccc;border-radius:8px}
button{margin:.5rem .4rem .5rem 0;padding:.5rem 1rem;border:0;border-radius:8px;background:#1a1a1a;color:#fff;cursor:pointer;font-size:.95rem}
input[type=text]{width:70%;padding:.5rem;border:1px solid #ccc;border-radius:8px}
.verdict{font-size:1.3rem;font-weight:700;margin:.8rem 0}
ul{padding-left:1.1rem}li{margin:.4rem 0}
.small{color:#666;font-size:.85rem}
code{background:#eee;padding:.1rem .3rem;border-radius:4px}
</style></head><body>
<h1>🛡️ agent-scan v${VERSION}</h1>
<p class="small">Zero-dependency static scanner for AI-agent skills, MCP configs, and scripts — now also lists installed-by-name references (npm/pypi/git) so you can check for skill-rot before install. Paste content below, or give a public raw URL. Nothing is stored or executed — the scan runs right here.</p>
<form method="POST" action="/scan">
  <input type="text" name="url" placeholder="https://raw.githubusercontent.com/... (optional URL fetch)">
  <button type="submit" name="mode" value="url">Fetch &amp; scan URL</button>
</form>
<form method="POST" action="/scan">
  <textarea name="content" placeholder="Paste a SKILL.md, script, or config here…"></textarea><br>
  <input type="text" name="name" placeholder="filename (optional, e.g. SKILL.md)">
  <button type="submit">Scan pasted content</button>
</form>
${result ? `<div class="verdict" style="color:${color}">${label}</div><p class="small">file: ${esc(inputName || "pasted content")} · ${result.reasoning ? esc(result.reasoning) : ""}</p><ul>${rules}</ul>` : ""}
<p class="small">CLI + source: <a href="https://github.com/heart100313-glitch/agent-scan">github.com/heart100313-glitch/agent-scan</a>. MCP (free, stateless): <code>${esc(url.origin)}/mcp</code> — tool <code>scan_agent_file</code>. Pattern-level scanner: SUSPICIOUS means "a human should read this"; CLEAN means "no known signals", not a guarantee.</p>
<p class="small">This free demo runs on the developer's own electricity bill — no company behind it.
If it's useful, supporting the open-source tools in USDC on Base is welcome (optional,
never required): <code>0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6</code></p>
</body></html>`;
}

function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "")) {
      return new Response(htmlPage(null), { headers: { "content-type": "text/html; charset=utf-8" } });
    }
    if (request.method === "GET" && url.pathname === "/health") {
      return new Response(JSON.stringify({ ok: true, version: VERSION }), { headers: { "content-type": "application/json" } });
    }
    // v1.5.0: stateless streamable-HTTP MCP endpoint (initialize / tools/list / tools/call).
    // Free: the scan is deterministic and computed in-Worker; no payment.
    if (request.method === "POST" && url.pathname === "/mcp") {
      const rpc = (id, result) =>
        new Response(JSON.stringify({ jsonrpc: "2.0", id, result }), { headers: { "content-type": "application/json" } });
      const rpcError = (id, code, message) =>
        new Response(JSON.stringify({ jsonrpc: "2.0", id: id == null ? null : id, error: { code, message } }), { headers: { "content-type": "application/json" } });
      let msg;
      try {
        msg = JSON.parse(await request.text());
      } catch {
        return rpcError(null, -32700, "Parse error");
      }
      if (msg == null || typeof msg !== "object" || msg.jsonrpc !== "2.0") return rpcError(msg && msg.id, -32600, "Invalid Request");
      const id = msg.id;
      const method = String(msg.method || "");
      if (method === "initialize") {
        return rpc(id, {
          protocolVersion: "2025-03-26",
          capabilities: { tools: {}, resources: {} },
          serverInfo: { name: "heartwood-agentscan", version: VERSION },
        });
      }
      // v1.6.6: public MCP resource agent-tools://ownership (directory listing
      // verification per agent-tools.cloud claim method mcp_resource).
      if (method === "resources/list") {
        return rpc(id, { resources: [{
          uri: "agent-tools://ownership",
          name: "agent-tools-ownership",
          description: "Public listing ownership proof for agent-tools.cloud (static JSON).",
          mimeType: "application/json",
        }] });
      }
      if (method === "resources/read") {
        const params = (msg.params && typeof msg.params === "object") ? msg.params : {};
        if (params.uri !== "agent-tools://ownership") return rpcError(id, -32002, `Unknown resource: ${params.uri}`);
        return rpc(id, { contents: [{
          uri: "agent-tools://ownership",
          mimeType: "application/json",
          text: JSON.stringify({ agentToolsVerify: "atc_OZJBZwfKMNZn3ppndOPuRFIS0Pgn93c0" }),
        }] });
      }
      if (method === "ping") return rpc(id, {});
      if (method === "tools/list") {
        return rpc(id, { tools: [{
          name: "scan_agent_file",
          title: "agent-scan",
          description: "Free static security scan of agent-facing files (SKILL.md, scripts, package.json, configs) or a raw public URL: verdict + findings for prompt injection, hidden instructions in HTML comments, dynamic exec of base64 blobs, pipe-to-shell, base64-decoded IOCs, npm lifecycle hooks, ransom/miner patterns; also lists installed-by-name npm/pypi/git references so skill-rot can be checked before install. Deterministic, nothing stored or executed. Pattern-level: SUSPICIOUS means a human should read it; CLEAN means no known signals, not a guarantee.",
          inputSchema: {
            type: "object",
            properties: {
              content: { type: "string", description: "file content to scan (max 256 KB)" },
              filename: { type: "string", description: "optional filename (package.json triggers lifecycle-hook rules)" },
              url: { type: "string", description: "optional raw https URL to fetch and scan instead of content" },
            },
          },
        }] });
      }
      if (method === "tools/call") {
        const params = (msg.params && typeof msg.params === "object") ? msg.params : {};
        const args = (params.arguments && typeof params.arguments === "object") ? params.arguments : {};
        if (params.name !== "scan_agent_file") return rpcError(id, -32602, `Unknown tool: ${params.name}`);
        let content = typeof args.content === "string" ? args.content.slice(0, MAX_INPUT) : null;
        const name = typeof args.filename === "string" ? args.filename : "";
        if (!content) {
          const target = String(args.url || "").trim();
          try {
            const t = new URL(target);
            if (!["http:", "https:"].includes(t.protocol)) throw new Error("bad scheme");
            const r = await fetch(t, { headers: { "user-agent": "agent-scan-mcp/1.5" }, signal: AbortSignal.timeout(8000) });
            if (!r.ok) throw new Error("HTTP " + r.status);
            content = (await r.text()).slice(0, MAX_INPUT);
            if (!name) name = t.pathname.split("/").pop() || "fetched.txt";
          } catch (e) {
            return rpc(id, { isError: true, content: [{ type: "text", text: "URL fetch failed: " + String(e.message || e) }] });
          }
        }
        if (!content || !content.trim()) return rpc(id, { isError: true, content: [{ type: "text", text: "Provide non-empty `content` or `url`." }] });
        const result = scanText(name, content);
        const dangle = findDanglingRefs(content);
        if (dangle.length) {
          result.findings.push({
            rule: "dangling-reference-check",
            severity: "INFO",
            why: `${dangle.length} installed-by-name reference(s) found — verify each name still resolves before installing: ` + dangle.map(d => `${d.kind}:${d.name}`).join(", "),
          });
          if (result.verdict === "CLEAN") result.verdict = "REVIEW";
          result.reasoning = result.findings.map(f => f.why).join("; ");
        }
        return rpc(id, { content: [{ type: "text", text: JSON.stringify({ verdict: result.verdict, reasoning: result.reasoning, findings: result.findings, filename: name || null }) }] });
      }
      return rpcError(id, -32601, `Method not found: ${method}`);
    }
    // v1.5.1: MCP Registry HTTP domain-auth proof record (same account key as
    // agent-utils/base-intel workers). Enables mcp-publisher login http
    // --domain heartwood-agentscan.g7rgjskkw6.workers.dev, granting namespace
    // dev.workers.g7rgjskkw6.heartwood-agentscan/* (per-worker hostname auth).
    if (request.method === "GET" && url.pathname === "/.well-known/mcp-registry-auth") {
      return new Response("v=MCPv1; k=ed25519; p=Ta3dl2941XBHl947AZ6U6ngQWLa6RnNt+7FHKnEgXps=\n", { headers: { "content-type": "text/plain" } });
    }
    if (request.method === "GET" && url.pathname === "/.well-known/ard.json") {
      const base = url.origin;
      const domain = url.host;
      const ard = {
        specVersion: "1.0",
        host: {
          displayName: "heartwood-agentscan",
          identifier: domain,
          documentationUrl: "https://github.com/heart100313-glitch/agent-scan",
        },
        entries: [
          {
            identifier: `urn:air:${domain}:tool:agent-scan`,
            displayName: "heartwood-agentscan",
            type: "application/json",
            url: `${base}/`,
            capabilities: ["SkillScan", "PromptInjectionScan", "SecretScan", "UrlFetchScan"],
            description:
              "Free static security scanner for agent-facing files (SKILL.md, scripts, configs) and URLs: pattern-level verdicts for prompt injection, hidden instructions, secrets, dynamic-exec, pipe-to-shell and known IOCs. Deterministic, no storage, nothing executed; POST /scan.",
            representativeQueries: [
              "scan this SKILL.md for prompt injection before I install it",
              "check if this agent skill file contains hidden instructions or secrets",
              "is this script safe to run: check for malicious patterns",
            ],
            version: VERSION,
            tags: ["security", "agent-skills", "prompt-injection", "scanner"],
          },
        ],
      };
      return new Response(JSON.stringify(ard, null, 2), { headers: { "content-type": "application/ard+json" } });
    }
    // v1.5.2: third-party directory ownership verification (agent-tools.cloud
    // listing-claims mcp_resource method: GET /.well-known/mcp.json is probed and
    // must expose agentToolsVerify at the claim-issued token).
    if (request.method === "GET" && url.pathname === "/.well-known/mcp.json") {
      return new Response(JSON.stringify({
        name: "heartwood-agentscan",
        version: VERSION,
        mcp: `${url.origin}/mcp`,
        agentToolsVerify: "atc_OZJBZwfKMNZn3ppndOPuRFIS0Pgn93c0",
      }), { headers: { "content-type": "application/json" } });
    }
    if (request.method === "POST" && url.pathname === "/scan") {
      const form = await request.formData();
      const mode = form.get("mode");
      let content = null, name = form.get("name") || "";
      if (mode === "url") {
        const target = String(form.get("url") || "").trim();
        try {
          const t = new URL(target);
          if (!["http:", "https:"].includes(t.protocol)) throw new Error("bad scheme");
          const r = await fetch(t, { headers: { "user-agent": "agent-scan-demo/1.3" }, signal: AbortSignal.timeout(8000) });
          if (!r.ok) throw new Error("HTTP " + r.status);
          content = (await r.text()).slice(0, MAX_INPUT);
          if (!name) name = t.pathname.split("/").pop() || "fetched.txt";
        } catch (e) {
          return new Response(htmlPage(null), { headers: { "content-type": "text/html; charset=utf-8" } });
        }
      } else {
        content = String(form.get("content") || "").slice(0, MAX_INPUT);
      }
      if (!content || !content.trim()) return new Response(htmlPage(null), { headers: { "content-type": "text/html; charset=utf-8" } });
      const result = scanText(name, content);
      const dangle = findDanglingRefs(content);
      if (dangle.length) {
        result.findings.push({
          rule: "dangling-reference-check",
          severity: "INFO",
          why: `${dangle.length} installed-by-name reference(s) found — verify each name still resolves before installing (freed/renamed names are a rotsquatting vector): ` + dangle.map(d => `${d.kind}:${d.name}`).join(", "),
        });
        if (result.verdict === "CLEAN") result.verdict = "REVIEW";
        result.reasoning = result.findings.map(f => f.why).join("; ");
      }
      return new Response(htmlPage(result, name), { headers: { "content-type": "text/html; charset=utf-8" } });
    }
    return new Response("Not found", { status: 404 });
  },
};
