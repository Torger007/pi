import { once } from "node:events";
import { existsSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { type AddressInfo, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { type Browser, chromium, errors, type Request } from "playwright-core";
import { DestinationPolicyError, DocumentReadError } from "./contract.ts";
import { collectPageEvidence, type PageEvidence, visiblePageEvidence } from "./page-evidence.ts";
import { MAX_STATIC_ASSET_REQUESTS, type StaticAssetKind, staticAssetUrl } from "./static-assets.ts";

interface StaticAsset {
	body: Buffer;
	contentType: string;
	accessControlAllowOrigin?: string;
}

interface RenderInput {
	url: URL;
	html: string;
	contentSecurityPolicy: string | undefined;
	maxChars: number;
	loadAsset: (url: URL, kind: StaticAssetKind) => Promise<StaticAsset>;
}

type RenderedEvidence = PageEvidence & { limitations?: string[] };

const BROWSER_PATHS = ["/usr/bin/chromium", "/usr/bin/google-chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"];
// HTTPS is eligible for interception; the deny proxy prevents browser-side network access.
const STATIC_SOURCES = "'self' https:";
const RENDER_POLICY = `sandbox allow-scripts allow-same-origin; default-src 'none'; connect-src 'none'; worker-src 'none'; base-uri 'none'; form-action 'none'; script-src ${STATIC_SOURCES} 'unsafe-inline'; style-src ${STATIC_SOURCES} 'unsafe-inline'; font-src ${STATIC_SOURCES}; img-src ${STATIC_SOURCES} data:`;

export function chromiumExecutable(): string | undefined {
	return process.env.CHROMIUM_BIN ?? BROWSER_PATHS.find(existsSync);
}

/** Render the authorized HTML with no browser egress; the caller supplies approved static bytes. */
export async function renderPublicHtml(input: RenderInput, signal: AbortSignal): Promise<RenderedEvidence> {
	const executablePath = chromiumExecutable();
	if (!executablePath) throw new DocumentReadError("授权页面依赖 JavaScript；请安装 Chromium 或设置 CHROMIUM_BIN。");
	const home = await mkdtemp(join(tmpdir(), "pi-asset-browser-"));
	// Requests that bypass interception must still have nowhere to go, including loopback.
	const rejectProxy = createServer((socket) => { socket.destroy(); });
	try {
		rejectProxy.listen(0, "127.0.0.1");
		await once(rejectProxy, "listening");
		// This listener was opened with an IPv4 address, not a Unix socket.
		const { port } = rejectProxy.address() as AddressInfo;
		if (signal.aborted) throw new DocumentReadError("页面读取已取消或超时。");
		const browser = await chromium.launch({
			executablePath,
			chromiumSandbox: true,
			// A cold sandbox startup can take more than five seconds.
			timeout: 10_000,
			env: { PATH: process.env.PATH, LANG: process.env.LANG, HOME: home, USERPROFILE: home },
			args: [
				`--proxy-server=http://127.0.0.1:${port}`,
				"--proxy-bypass-list=<-loopback>",
				"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
				"--disable-quic",
				"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
			],
		}).catch((error: unknown) => {
			if (error instanceof Error && error.message.startsWith("browserType.launch:")) {
				throw new DocumentReadError("无法启动启用沙箱的 Chromium，请检查 CHROMIUM_BIN。");
			}
			throw error;
		});
		let closing: Promise<void> | undefined;
		const close = () => (closing ??= browser.close().catch(() => {}));
		signal.addEventListener("abort", close, { once: true });
		try {
			if (signal.aborted) throw new DocumentReadError("页面读取已取消或超时。");
			return await renderedEvidence(browser, input, signal);
		} finally {
			signal.removeEventListener("abort", close);
			await close();
		}
	} finally {
		rejectProxy.close();
		// Chromium's font cache helper can finish writing just after the browser closes.
		await rm(home, { recursive: true, force: true, maxRetries: 3 });
	}
}

const BLOCKED_API_NOTE = "检测到接口请求被拦截，未确认是否影响渲染";
const INCOMPLETE_STARTUP_NOTE = "脚本或样式未加载完成";

async function renderedEvidence(browser: Browser, input: RenderInput, signal: AbortSignal): Promise<RenderedEvidence> {
	const context = await browser.newContext({ serviceWorkers: "block", acceptDownloads: false });
	const policy = input.contentSecurityPolicy ? `${input.contentSecurityPolicy}, ${RENDER_POLICY}` : RENDER_POLICY;
	const documentOrigin = input.url.origin;
	const cached = new Map<string, Promise<StaticAsset | undefined>>();
	let served = false;
	let assetError: DocumentReadError | undefined;
	let unexpectedFailure: { error: unknown } | undefined;
	let assetLimit = false;
	let refusedNavigation = false;
	let refusedStatic = false;
	let refusedApi = false;
	let startupFailed = false;
	const startupRequests = new Set<Request>();
	let lastStartupActivity: number | undefined;
	context.on("request", (request) => {
		const kind = request.resourceType();
		if (kind === "script" || kind === "stylesheet") {
			startupRequests.add(request);
			lastStartupActivity = Date.now();
		}
	});
	const finishRequest = (request: Request) => {
		if (startupRequests.delete(request)) lastStartupActivity = Date.now();
	};
	context.on("requestfinished", finishRequest);
	context.on("requestfailed", (request) => {
		finishRequest(request);
		const kind = request.resourceType();
		if (kind === "script" || kind === "stylesheet") startupFailed = true;
		if (kind === "xhr" || kind === "fetch" || kind === "eventsource") refusedApi = true;
	});
	await context.route("**/*", async (route, request) => {
		if (signal.aborted || request.method() !== "GET") return route.abort();
		const href = request.url();
		const kind = request.resourceType();
		if (kind === "document") {
			if (href !== input.url.href || served) {
				refusedNavigation = true;
				return route.abort();
			}
			served = true;
			return route.fulfill({
				contentType: "text/html; charset=utf-8",
				headers: { "content-security-policy": policy },
				body: input.html,
			});
		}
		if (kind !== "script" && kind !== "stylesheet" && kind !== "font" && kind !== "image") return route.abort();
		const asset = staticAssetUrl(href, kind, documentOrigin);
		if (!asset) {
			refusedStatic = true;
			return route.abort();
		}
		let load = cached.get(href);
		if (!load) {
			if (cached.size >= MAX_STATIC_ASSET_REQUESTS) {
				assetLimit = true;
				return route.abort();
			}
			load = Promise.resolve().then(() => input.loadAsset(asset, kind)).catch((error: unknown) => {
				if (error instanceof DocumentReadError && !(error instanceof DestinationPolicyError)) assetError ??= error;
				else unexpectedFailure ??= { error };
				return undefined;
			});
			cached.set(href, load);
		}
		const data = await load;
		if (!data) return route.abort();
		if (data.accessControlAllowOrigin) {
			// Chromium still enforces the CDN's actual CORS response. Do not synthesize permission or forward cookies.
			return route.fulfill({ body: data.body, contentType: data.contentType, headers: {
				"access-control-allow-origin": data.accessControlAllowOrigin,
			} });
		}
		return route.fulfill(data);
	});
	function finish(snapshot: RenderedEvidence, stopNote?: string): RenderedEvidence {
		if (startupFailed || startupRequests.size > 0) (snapshot.limitations ??= []).push(INCOMPLETE_STARTUP_NOTE);
		if (refusedApi) (snapshot.limitations ??= []).push(BLOCKED_API_NOTE);
		if (stopNote) (snapshot.limitations ??= []).push(stopNote);
		if (snapshot.limitations || assetError || assetLimit || refusedNavigation || refusedStatic) snapshot.pending = true;
		return snapshot;
	}
	const page = await context.newPage();
	let partial: RenderedEvidence | undefined;
	try {
		const session = await context.newCDPSession(page);
		// CSP can reject fetch before there is a network request to observe.
		session.on("Audits.issueAdded", ({ issue }) => {
			const violation = issue.details.contentSecurityPolicyIssueDetails;
			if (violation && !violation.isReportOnly &&
				(violation.violatedDirective === "connect-src" || violation.violatedDirective.startsWith("connect-src "))) {
				refusedApi = true;
			}
		});
		await session.send("Audits.enable");
		// A client-rendered shell may show navigation before its declared content chunks arrive.
		// Observe from commit so a mounted entry is not postponed until the task deadline by slow resources.
		const navigationStarted = Date.now();
		await page.goto(input.url.href, { waitUntil: "commit", timeout: 30_000 });
		const { frameTree } = await session.send("Page.getFrameTree");
		// The page cannot replace DOM APIs or the collector's URL/array helpers in this world.
		const { executionContextId } = await session.send("Page.createIsolatedWorld", { frameId: frameTree.frame.id });
		const sampler = await session.send("Runtime.evaluate", {
			contextId: executionContextId,
			expression: `((read, collect) => () => read(collect, ${JSON.stringify(input.url.href)}, ${input.maxChars}))((${visiblePageEvidence.toString()}), (${collectPageEvidence.toString()}))`,
			userGesture: false,
		});
		const objectId = sampler.result.objectId;
		if (sampler.exceptionDetails || !objectId) throw new Error("Could not initialize the isolated evidence collector.");
		// An empty scriptless document cannot hydrate once its network has gone idle.
		const mayHydrate = /<script(?=[\s/>])|\son[a-z]+\s*=/iu.test(input.html);
		for (;;) {
			signal.throwIfAborted();
			const { exceptionDetails, result } = await session.send("Runtime.callFunctionOn", {
				objectId,
				functionDeclaration: "function () { return this(); }",
				returnByValue: true,
				userGesture: false,
			});
			if (exceptionDetails) throw new Error("Isolated page evidence extraction failed.");
			const snapshot = result.value as RenderedEvidence | undefined;
			if (page.url() !== input.url.href) {
				throw new DocumentReadError("隔离浏览器未取得正文；未跟随页面跳转。");
			}
			if (!snapshot) {
				await delay(500, undefined, { signal });
				continue;
			}

			const hasMainInput = snapshot.evidence.some((entry) =>
				entry.region === "main" && entry.kind === "control" && entry.control === "text_input");
			const settled = startupRequests.size === 0 && ((!mayHydrate && lastStartupActivity === undefined) ||
				Date.now() - (lastStartupActivity ?? navigationStarted) >= 500);
			const ready = snapshot.loginOnly || snapshot.mainReadable && (hasMainInput || !snapshot.pending && settled);
			if (!ready && (mayHydrate || !settled) && !assetLimit && !refusedNavigation && !unexpectedFailure) {
				if (snapshot.evidence.length) partial = snapshot;
				// Network idle can fall between startup stages. The task signal bounds the entire wait.
				await delay(500, undefined, { signal });
				continue;
			}
			if (!snapshot.evidence.length) {
				if (assetError) throw assetError;
				if (assetLimit) throw new DocumentReadError(`隔离浏览器未取得正文；静态资源请求达到 ${MAX_STATIC_ASSET_REQUESTS} 个上限。`);
				if (refusedNavigation) throw new DocumentReadError("隔离浏览器未取得正文；未跟随页面跳转。");
				if (refusedStatic) throw new DocumentReadError("隔离浏览器未取得正文；部分资源请求不符合静态资源地址规则。");
				if (refusedApi) throw new DocumentReadError(`隔离浏览器未取得正文；${BLOCKED_API_NOTE}。`);
			}
			return finish(snapshot);
		}
	} catch (error) {
		if (signal.aborted) {
			if (!(signal.reason instanceof DOMException) || signal.reason.name !== "TimeoutError") {
				throw new DocumentReadError("页面读取已取消。");
			}
			if (partial && page.url() === input.url.href) return finish(partial, "隔离渲染达到取证时限");
			const reason = startupFailed || startupRequests.size > 0 ? `；${INCOMPLETE_STARTUP_NOTE}`
				: refusedApi ? `；${BLOCKED_API_NOTE}` : "";
			throw new DocumentReadError(`隔离浏览器在取证时限内未取得正文或入口${reason}。`);
		}
		if (error instanceof errors.TimeoutError) {
			throw assetError ?? new DocumentReadError("隔离浏览器等待页面加载超时，未取得正文。");
		}
		if (error instanceof Error &&
			/^(?:page\.goto: (?:net::ERR_|Navigation to )|cdpSession\.send: .*Cannot find context)/u.test(error.message)) {
			throw assetError ?? new DocumentReadError("隔离浏览器未取得正文；本次未跟随跳转或调用页面接口。");
		}
		throw error;
	} finally {
		if (unexpectedFailure) throw unexpectedFailure.error;
	}
}
