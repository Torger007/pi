import { randomBytes, timingSafeEqual } from "node:crypto";
import { mkdir, readFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { AuthorizedUrls } from "./authorized-urls.ts";
import { BatchRuns, previewBatch } from "./batch-runs.ts";
import { HttpError, UUID_PATTERN } from "./contract.ts";
import { BATCH_WORKBOOK_NAME, WORKBOOK_NAME, WORKBOOK_TYPE } from "./entry-contract.ts";
import { reportWorkbook } from "./entry-workbook.ts";
import { ModelConfig } from "./model-config.ts";
import { approvedDocuments } from "./public-document.ts";
import { ReportRuns } from "./run.ts";

const HOST = "127.0.0.1";
const MAX_INPUT_BYTES = 24 * 1024;
const MAX_BATCH_INPUT_BYTES = 1024 * 1024;
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const RUN_ROUTE = new RegExp(`^/api/runs/(${UUID_PATTERN})(/ai-entry-report\\.xlsx)?$`, "u");
const BATCH_ROUTE = new RegExp(`^/api/batches/(${UUID_PATTERN})(/ai-entry-batch-report\\.xlsx)?$`, "u");
const LOGIN_ROUTE = /^\/api\/login\/([a-zA-Z0-9-]+)(?:\/(answer))?$/u;
const STATIC = [
	["/", "index.html", "text/html"],
	["/app.js", "app.js", "text/javascript"],
	["/style.css", "style.css", "text/css"],
] as const;

type Options = { stateDir: string; accessToken: string; approved: ReadonlySet<string> };

export async function createReportServer(options: Options) {
	const agentDir = join(options.stateDir, "agent");
	const runDir = join(options.stateDir, "entry-runs");
	const batchDir = join(options.stateDir, "entry-batches");
	for (const directory of [agentDir, runDir, batchDir]) await mkdir(directory, { recursive: true, mode: 0o700 });
	const urls = await AuthorizedUrls.open(join(options.stateDir, "authorized-urls.json"), options.approved);
	const models = await ModelConfig.open(agentDir);
	const runs = new ReportRuns(runDir, agentDir, models, urls.effective);
	const batches = new BatchRuns(batchDir, runs);
	const authorization = Buffer.from(`Bearer ${options.accessToken}`);
	const pages = await Promise.all(STATIC.map(async ([route, name, contentType]) => ({
		route, contentType, content: await readFile(new URL(`../public/${name}`, import.meta.url), "utf8"),
	})));

	const server = createServer((req, res) => {
		res.setHeader("Cache-Control", "no-store");
		res.setHeader("Content-Security-Policy", CSP);
		res.setHeader("Referrer-Policy", "no-referrer");
		res.setHeader("X-Content-Type-Options", "nosniff");
		void handle(req, res).catch((error: unknown) => {
			if (error instanceof HttpError) json(res, error.status, { error: error.message });
			else {
				console.error("处理报告服务请求时发生错误。");
				json(res, 500, { error: "服务端处理失败。" });
			}
		});
	});
	server.once("close", () => runs.stop());

	async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
		const host = `${HOST}:${req.socket.localPort}`;
		if (req.headers.host !== host) throw new HttpError(403, "请使用启动时输出的本地地址。");
		if (req.headers.origin !== undefined && req.headers.origin !== `http://${host}`) {
			throw new HttpError(403, "不允许从其他站点访问报告服务。");
		}
		if (!req.url?.startsWith("/")) throw new HttpError(400, "请求地址无效。");
		const route = new URL(req.url, `http://${host}`).pathname;
		const method = req.method;
		const page = pages.find((entry) => entry.route === route);
		if (method === "GET" && page) {
			res.writeHead(200, { "Content-Type": `${page.contentType}; charset=utf-8` }).end(page.content);
			return;
		}
		if (!route.startsWith("/api/")) throw new HttpError(404, "页面不存在。");
		const provided = Buffer.from(req.headers.authorization ?? "");
		if (provided.length !== authorization.length || !timingSafeEqual(provided, authorization)) {
			throw new HttpError(401, "请从终端输出的访问链接打开页面。");
		}
		if (route === "/api/config" && method === "GET") {
			json(res, 200, await models.view());
			return;
		}
		if (route === "/api/config/authorized-urls") {
			if (method === "GET") {
				json(res, 200, urls.view());
				return;
			}
			if (method === "POST" || method === "DELETE") {
				json(res, 200, await urls.change(method === "POST" ? "add" : "remove", await body(req)));
				return;
			}
		}
		if (route === "/api/config/select" && method === "POST") {
			const input = await body(req);
			if (runs.busy) throw new HttpError(409, "分析运行期间不能更改模型配置。");
			json(res, 200, await models.select(input));
			return;
		}
		if (route === "/api/config/custom" && method === "POST") {
			const input = await body(req);
			if (runs.busy) throw new HttpError(409, "分析运行期间不能更改模型配置。");
			json(res, 200, await models.saveCustom(input));
			return;
		}
		if (route === "/api/login" && method === "POST") {
			const input = await body(req);
			if (runs.busy) throw new HttpError(409, "分析运行期间不能更改模型认证。");
			json(res, 202, models.startLogin(input));
			return;
		}
		const login = LOGIN_ROUTE.exec(route);
		if (login) {
			const [, id, answer] = login;
			if (method === "GET" && !answer) {
				json(res, 200, models.getLogin(id));
				return;
			}
			if (method === "POST" && answer) {
				json(res, 200, models.answerLogin(id, await body(req)));
				return;
			}
			if (method === "DELETE" && !answer) {
				json(res, 200, models.cancelLogin(id));
				return;
			}
		}
		if (route === "/api/runs" && method === "POST") {
			json(res, 202, await runs.start(await body(req)));
			return;
		}
		const run = RUN_ROUTE.exec(route);
		if (run && method === "GET") {
			const [, id, download] = run;
			const view = await runs.view(id);
			if (!download) {
				json(res, 200, view);
				return;
			}
			if (view.status === "running") throw new HttpError(409, "任务仍在运行。");
			if (view.status !== "completed") throw new HttpError(404, "没有可导出的识别结果。");
			workbook(res, WORKBOOK_NAME, await reportWorkbook([await runs.report(view)]));
			return;
		}
		if (route === "/api/batches/preview" && method === "POST") {
			json(res, 200, previewBatch(await body(req, MAX_BATCH_INPUT_BYTES)));
			return;
		}
		if (route === "/api/batches" && method === "POST") {
			json(res, 202, await batches.start(await body(req, MAX_BATCH_INPUT_BYTES)));
			return;
		}
		const batch = BATCH_ROUTE.exec(route);
		if (batch && method === "GET") {
			const [, id, download] = batch;
			if (!download) {
				json(res, 200, await batches.view(id));
				return;
			}
			const { entries, issues } = await batches.report(id);
			workbook(res, BATCH_WORKBOOK_NAME, await reportWorkbook(entries, issues));
			return;
		}
		throw new HttpError(404, "接口不存在。");
	}
	return server;
}

function json(res: ServerResponse, status: number, value: unknown): void {
	res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" }).end(JSON.stringify(value));
}

function workbook(res: ServerResponse, name: string, content: Buffer): void {
	res.writeHead(200, {
		"Content-Type": WORKBOOK_TYPE,
		"Content-Length": content.byteLength,
		"Content-Disposition": `attachment; filename="${name}"`,
	}).end(content);
}

async function body(req: IncomingMessage, maxBytes = MAX_INPUT_BYTES): Promise<unknown> {
	if (req.headers["content-type"]?.split(";", 1)[0].trim() !== "application/json") {
		throw new HttpError(415, "请求必须是 JSON。");
	}
	const chunks: Buffer[] = [];
	let size = 0;
	for await (const chunk of req.iterator({ destroyOnReturn: false })) {
		if (!Buffer.isBuffer(chunk)) throw new HttpError(400, "请求编码无效。");
		size += chunk.length;
		if (size > maxBytes) {
			req.resume();
			throw new HttpError(413, "请求内容过大。");
		}
		chunks.push(chunk);
	}
	try {
		return JSON.parse(Buffer.concat(chunks, size).toString("utf8"));
	} catch {
		throw new HttpError(400, "请求内容不是有效的 JSON。");
	}
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
	if (process.argv.includes("--help")) {
		console.log(`单页 AI／智能体入口识别\n\n启动：npm run start --workspace=@earendil-works/pi-asset-report\n可在「配置 → 授权网址」添加已授权的公网 IPv4 或 HTTPS 域名页面，无需重启。\nPI_ASSET_ALLOWED_URLS：可选的启动授权，逗号或空白分隔（界面只读、仅精确匹配任务起始地址；主页面的 301、302、307、308 自动跟随符合规则的公网目标）\nCHROMIUM_BIN：可选的 Chromium/Chrome 可执行文件路径，用于隔离渲染页面\nPI_ASSET_DOH_URL：可选的可信 HTTPS DNS JSON 接口，本机 DNS 不可用或返回 Fake-IP 等非公网地址时使用\nPI_ASSET_STATE：本机配置与识别结果目录，默认 ~/.pi/asset-report\nPI_ASSET_PORT：本地端口，默认 4213\n启动后打开终端给出的本地访问链接。仅供本机管理员使用，不要将端口公开。`);
	} else {
		try {
			const port = Number(process.env.PI_ASSET_PORT ?? 4213);
			if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("PI_ASSET_PORT 无效。");
			const accessToken = randomBytes(24).toString("base64url");
			const approved = approvedDocuments(process.env.PI_ASSET_ALLOWED_URLS ?? "");
			const application = await createReportServer({
				stateDir: resolve(process.env.PI_ASSET_STATE ?? join(homedir(), ".pi", "asset-report")),
				accessToken,
				approved,
			});
			application.once("error", (error) => {
				console.error(`无法监听 ${HOST}:${port}：${error.message}`);
				process.exitCode = 1;
			});
			application.listen(port, HOST, () => {
				console.log(`本地访问：http://${HOST}:${port}/#access=${accessToken}`);
				if (approved.size === 0) console.log("可在「配置 → 授权网址」添加需要分析的页面。");
			});
			process.once("SIGINT", () => application.close());
			process.once("SIGTERM", () => application.close());
		} catch (error) {
			console.error(error instanceof HttpError ? error.message : "无法启动报告服务。请检查端口、配置目录和依赖。");
			process.exitCode = 1;
		}
	}
}
