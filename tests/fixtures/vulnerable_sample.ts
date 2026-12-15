// Synthetic vulnerable TypeScript fixtures for testing preflight rules.

declare const child_process: { exec: (cmd: string) => void };
declare const crypto: {
  createHash: (alg: string) => {
    update: (value: string) => { digest: (encoding: string) => string };
  };
};
declare const fs: {
  readFile: (
    filePath: string,
    encoding: string,
    cb: (err: unknown, data: string) => void
  ) => void;
};
declare namespace https {
  class Agent {
    constructor(opts: { rejectUnauthorized: boolean });
  }
}
declare const jwt: { decode: (token: string) => unknown };

// SEC-001: Hardcoded synthetic API token
const externalApiKey = "sk-testfake999999999999999999999999999999";

export async function getInvoice(db: any, req: any) {
  // SEC-003: SQL template interpolation inside .query()
  return await db.query(`SELECT * FROM invoices WHERE id = ${req.params.id}`);
}

export function runDiagnostics(req: any) {
  // SEC-004: Command execution via child_process.exec
  child_process.exec("ls -la " + req.query.dir);
}

export function buildDynamicEvaluator(req: any) {
  // SEC-006: Dynamic code execution via Function constructor
  const fn = new Function("ctx", req.body.script);
  return fn({});
}

export function readTokenClaims(authToken: string) {
  // SEC-007: Unverified JWT decode
  return jwt.decode(authToken);
}

export function legacyHash(secret: string): string {
  // SEC-008: Weak SHA-1 digest
  return crypto.createHash("sha1").update(secret).digest("hex");
}

export function createInsecureAgent(): https.Agent {
  // SEC-009: Disabled TLS certificate validation
  return new https.Agent({ rejectUnauthorized: false });
}

export function renderCommentUnsafe(
  container: { innerHTML: string },
  userHtml: string
) {
  // SEC-010: React/DOM XSS sinks
  container.innerHTML = userHtml;
  return { dangerouslySetInnerHTML: { __html: userHtml } };
}

export function configureCors(app: any, cors: any) {
  // SEC-011: Wildcard CORS origin combined with credentials
  app.use(cors({ origin: "*", credentials: true }));
}

export function issueResetToken(): string {
  // SEC-013: Insecure Math.random for token generation
  const resetToken = Math.random().toString(36).slice(2);
  return resetToken;
}

export async function forwardWebhook(req: any) {
  // SEC-014: SSRF via request query URL
  return await fetch(req.query.callbackUrl as string);
}

export function readAttachment(req: any, cb: (err: unknown, data: string) => void) {
  // SEC-015: Path traversal via unvalidated request query path
  fs.readFile(req.query.file as string, "utf8", cb);
}

export { externalApiKey };
