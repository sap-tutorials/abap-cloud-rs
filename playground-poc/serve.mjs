import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));
const port = Number(process.env.PORT || 3000);
const autoCloseMs = Number(process.env.AUTO_CLOSE_MS || 0);

const MIMES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".map": "application/json; charset=utf-8",
  ".wasm": "application/wasm",
};

const server = http.createServer((req, res) => {
  const rel = req.url === "/" ? "/index.html" : (req.url || "/").split("?")[0];
  const safePath = path.resolve(root, "." + rel);
  if (!safePath.startsWith(root) || !fs.existsSync(safePath) || fs.statSync(safePath).isDirectory()) {
    res.writeHead(404);
    res.end("Not found");
    return;
  }
  const mime = MIMES[path.extname(safePath)] || "application/octet-stream";
  res.writeHead(200, { "Content-Type": mime, "Cache-Control": "no-store" });
  fs.createReadStream(safePath).pipe(res);
});

server.listen(port, "127.0.0.1", () => {
  console.log(`ABAP Cloud Playground running at http://localhost:${port}`);
  if (autoCloseMs > 0) {
    setTimeout(() => server.close(), autoCloseMs);
  }
});
