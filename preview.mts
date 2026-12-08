import { realpathSync, statSync } from "node:fs";
import { readFile, realpath } from "node:fs/promises";
import { createServer, type Server } from "node:http";
import { extname, isAbsolute, join, relative, sep } from "node:path";
import { parseArgs } from "node:util";

const HOST = "127.0.0.1";
const CONTENT_TYPES = new Map([
    [".html", "text/html; charset=utf-8"],
    [".json", "application/json; charset=utf-8"],
    [".xml", "application/rss+xml; charset=utf-8"],
]);

export function servePreview(directory: string, port: number): Server {
    const root = realpathSync(directory);
    if (!statSync(root).isDirectory()) throw new Error("Preview requires a generated site directory.");
    return createServer(async (request, response) => {
        if (request.method !== "GET" && request.method !== "HEAD") {
            response.writeHead(405, { Allow: "GET, HEAD" }).end();
            return;
        }
        const url = URL.parse(request.url ?? "", `http://${HOST}`);
        const pathname = url?.pathname;
        const file = pathname === "/" ? "/index.html" : pathname?.endsWith("/") ? pathname + "index.html" : pathname;
        if (!file || !/^\/(?:[A-Za-z0-9][A-Za-z0-9-]{0,127}\/index\.html|index\.html|advisories\.json|rss\.xml)$/u.test(file)) {
            response.writeHead(404).end();
            return;
        }
        try {
            const target = await realpath(join(root, file));
            const location = relative(root, target);
            if (!location || isAbsolute(location) || location === ".." || location.startsWith(`..${sep}`)) {
                response.writeHead(404).end();
                return;
            }
            const body = await readFile(target);
            response.writeHead(200, {
                "Content-Type": CONTENT_TYPES.get(extname(file))!,
                "Content-Length": body.length,
                "X-Content-Type-Options": "nosniff",
            }).end(request.method === "HEAD" ? undefined : body);
        } catch {
            response.writeHead(404).end();
        }
    }).listen(port, HOST);
}

if (import.meta.main) {
    try {
        const { values } = parseArgs({
            options: {
                directory: { type: "string", default: "preview" },
                port: { type: "string", default: "8000" },
            },
        });
        const port = Number(values.port);
        if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Port must be between 1 and 65535.");
        servePreview(values.directory, port)
            .once("listening", () => console.log(`Serving ${values.directory} at http://${HOST}:${port}/`))
            .once("error", (error) => {
                console.error(`Preview failed: ${error.message}`);
                process.exitCode = 1;
            });
    } catch (error) {
        console.error(`Preview failed: ${(error as Error).message}`);
        process.exitCode = 1;
    }
}
