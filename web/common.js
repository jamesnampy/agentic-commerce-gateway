// Shared helpers for demo + trace pages.
const PARTY_SHORT = { agent: "Agent", cp: "Credential Provider", merchant: "Merchant", gateway: "Acquirer Gateway", issuer: "Issuer" };

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  if (!res.ok && res.status !== 402 && res.status !== 422) throw new Error(`${res.status} ${await res.text()}`);
  return res.json();
}

function b64urlJson(part) {
  try {
    const s = part.replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(s + "===".slice((s.length + 3) % 4));
    const bytes = Uint8Array.from(bin, c => c.charCodeAt(0));
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch { return undefined; }
}

const JWS_RE = /^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{20,}$/;

// Decode a JWS (compact or detached) or SD-JWT presentation. Returns null if not a token.
function decodeToken(str) {
  if (typeof str !== "string" || str.length < 40) return null;
  if (str.includes("~")) {
    const parts = str.split("~");
    const jwt = parts[0];
    if (!JWS_RE.test(jwt)) return null;
    const [h, p] = jwt.split(".");
    return {
      kind: "SD-JWT",
      header: b64urlJson(h),
      payload: b64urlJson(p),
      disclosures: parts.slice(1).filter(Boolean).map(d => b64urlJson(d)),
    };
  }
  if (!JWS_RE.test(str)) return null;
  const [h, p] = str.split(".");
  if (!p) return { kind: "Detached JWS", header: b64urlJson(h), payload: "(payload detached: the checkout body itself)" };
  return { kind: "JWS", header: b64urlJson(h), payload: b64urlJson(p) };
}

// Walk a payload and collect every token found, with its JSON path.
function findTokens(value, path = "$", out = []) {
  if (typeof value === "string") {
    const d = decodeToken(value);
    if (d) {
      out.push({ path, ...d });
      if (d.payload && typeof d.payload === "object") findTokens(d.payload, path + " ⟶ payload", out);
      (d.disclosures || []).forEach((disc, i) => findTokens(disc, `${path} ⟶ disclosure[${i}]`, out));
    }
  } else if (Array.isArray(value)) {
    value.forEach((v, i) => findTokens(v, `${path}[${i}]`, out));
  } else if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) findTokens(v, `${path}.${k}`, out);
  }
  return out;
}

function truncateTokens(value) {
  if (typeof value === "string" && value.length > 90 && (JWS_RE.test(value.split("~")[0]))) {
    return value.slice(0, 40) + "…" + value.slice(-20) + `  [${value.length} chars, decoded below]`;
  }
  if (Array.isArray(value)) return value.map(truncateTokens);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, truncateTokens(v)]));
  return value;
}

function outcomeBanner(outcome) {
  if (!outcome) return "";
  if (outcome.result === "approved") {
    return `<div class="banner ok"><strong>Approved — order ${esc(outcome.order_id)}</strong>
      <span class="muted">Payment ${esc(outcome.payment_id)}. Every party verified the mandate chain.</span></div>`;
  }
  const cls = outcome.result === "declined" ? "warn" : "bad";
  const who = PARTY_SHORT[outcome.stopped_by] || outcome.stopped_by;
  const first = outcome.first_attempt ? `<div class="muted">First attempt: ${esc(outcome.first_attempt.result)} (order ${esc(outcome.first_attempt.order_id)})</div>` : "";
  return `<div class="banner ${cls}"><strong>${outcome.result === "declined" ? "Declined" : "Blocked"} by ${esc(who)} · <span class="mono">${esc(outcome.code)}</span></strong>
    <span class="muted">${esc(outcome.message)}</span>${first}</div>`;
}
