import { Resolver } from "node:dns/promises";
import { Agent as HttpAgent, type IncomingMessage, request as requestHttp } from "node:http";
import { Agent as HttpsAgent, request as requestHttps, type RequestOptions } from "node:https";
import { isIP } from "node:net";
import { Transform, Writable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { createBrotliDecompress, createGunzip, createInflate } from "node:zlib";
import { DestinationPolicyError, DocumentBodyReadError, DocumentReadError, HttpError, isRecord } from "./contract.ts";
import type { EvidenceEntry } from "./entry-contract.ts";
import { addResourceEvidence, MAX_EVIDENCE_CHARS, type PageEvidence, plainPageEvidence, staticPageEvidence } from "./page-evidence.ts";
import { renderPublicHtml } from "./render-document.ts";
import { MAX_STATIC_ASSET_BYTES, type StaticAssetKind } from "./static-assets.ts";
import type { PageTransaction } from "./surface-contract.ts";
import { evidencePath, measuredResponse } from "./surface-http.ts";

const MAX_DOCUMENT_WIRE_BYTES = 512 * 1024;
const MAX_DOCUMENT_BODY_BYTES = 1024 * 1024;
// Idle sockets count against the shared cap; expire them so another CDN can acquire a connection.
const STATIC_CONNECTIONS = { keepAlive: true, maxTotalSockets: 32, timeout: 3_000 };
const MAX_DOH_RESPONSE_BYTES = 16 * 1024;
const DOH_TIMEOUT_MS = 15_000;
const REQUEST_IDLE_TIMEOUT_MS = 15_000;
const MAX_DOCUMENT_REDIRECTS = 5;
const ACCEPT_ENCODING = "identity, gzip;q=0.8, br;q=0.8, deflate;q=0.8";
const ACCEPT_ENCODING_FALLBACK = "gzip, identity;q=0.8";
const DOCUMENT_TYPES = ["text/html", "application/xhtml+xml", "text/plain", "text/markdown"];
const ASSET_TYPES: Record<StaticAssetKind, readonly string[]> = {
	script: [
		"text/javascript", "application/javascript", "text/ecmascript", "application/ecmascript",
		"application/x-javascript", "text/x-javascript",
	],
	stylesheet: ["text/css"],
	font: ["font/woff", "font/woff2", "font/ttf", "font/otf", "application/font-woff", "application/vnd.ms-opentype"],
	image: ["image/png", "image/jpeg", "image/gif", "image/webp", "image/avif", "image/svg+xml", "image/x-icon", "image/vnd.microsoft.icon"],
};
const RESPONSE_LABELS = { document: "主页面", script: "脚本", stylesheet: "样式", font: "字体", image: "图片" };
const DOCUMENT_FAILURE_NOTES: Readonly<Partial<Record<number, string>>> = {
	304: "没有可用的缓存正文，未取证。",
	403: "目标服务器拒绝访问。",
	404: "未找到页面，请核对网址。",
	500: "目标服务器发生错误，请稍后重试。",
};
const DECODERS: Readonly<Record<string, () => Transform>> = {
	gzip: createGunzip,
	"x-gzip": createGunzip,
	br: createBrotliDecompress,
	deflate: createInflate,
};
const HTML_PREFIX = /^\s*(?:<!doctype\s+html|<(?:html|head|body))(?=[\s/>])/iu;

export interface PublicDocument {
	sourceUrl: string;
	observedAt: string;
	method: "static" | "rendered";
	coverage: "checked" | "partial";
	note: string;
	evidence: EvidenceEntry[];
}

/** A target is one approved public document, not a host, URL pattern or arbitrary request. */
export function publicDocumentUrl(input: string): URL {
	const value = input.trim();
	const rawIp = isIP(value) === 4;
	const absolute = rawIp ? `http://${value}/` : value;
	// Compare the written host with WHATWG's normalized host: otherwise octal, integer
	// and other alternate IPv4 forms would become authorized canonical addresses.
	const authority = /^https?:\/\/([^/:@[\]\\?#]+)(?::(\d+))?(?=\/|$)/iu.exec(absolute);
	const url = authority && !/[\u0000-\u0020\u007f\\?#]/u.test(absolute) ? URL.parse(absolute) : null;
	if (!url || !authority || url.href.length > 2048 || authority[2] !== undefined && Number(authority[2]) === 0) {
		throw new HttpError(400, "请输入公网 IPv4 或公开 HTTPS 页面地址，不带账号、查询参数或锚点。");
	}
	if (isIP(url.hostname) === 4) {
		if (authority[1] !== url.hostname || !isPublicIpv4(url.hostname)) {
			throw new HttpError(400, "请输入规范的公网 IPv4 地址。");
		}
	} else if (
		url.protocol !== "https:" || url.port || !url.hostname.includes(".") ||
		url.hostname.endsWith(".") || url.hostname.endsWith(".local")
	) {
		throw new HttpError(400, "域名页面须使用公开 HTTPS 地址和默认端口。");
	}
	return url;
}

export function approvedDocuments(input: string): ReadonlySet<string> {
	return new Set(
		input
			.split(/[\s,]+/u)
			.filter(Boolean)
			.map((url) => publicDocumentUrl(url).href),
	);
}

export function authorizeDocument(input: string, approved: ReadonlySet<string>): URL {
	const url = publicDocumentUrl(input);
	if (!approved.has(url.href)) throw new HttpError(403, "该页面尚未授权，请在「配置 → 授权网址」添加后再提交。");
	return url;
}

/** No loopback, private, reserved or metadata destinations, including after DNS resolution. */
export function isPublicIpv4(address: string): boolean {
	if (isIP(address) !== 4) return false;
	const [a, b, c] = address.split(".").map(Number);
	return !(
		a === 0 ||
		a === 10 ||
		a === 127 ||
		a >= 224 ||
		(a === 100 && b >= 64 && b <= 127) ||
		(a === 169 && b === 254) ||
		(a === 172 && b >= 16 && b <= 31) ||
		(a === 192 && ((b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99) || b === 168)) ||
		(a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
		(a === 203 && b === 0 && c === 113)
	);
}

/** Extract document-authored evidence without fetching or following links. */
export function htmlEvidence(html: string, url: URL): PageEvidence {
	return staticPageEvidence(html, url);
}

/** Read from the authorized start URL, checking each main-page redirect before extracting evidence. */
export async function readPublicDocument(target: URL, signal?: AbortSignal, transactions?: PageTransaction[]): Promise<PublicDocument> {
	const deadline = AbortSignal.timeout(150_000);
	const operation = signal ? AbortSignal.any([deadline, signal]) : deadline;
	const budget: DocumentBudget = {
		wireLeft: MAX_DOCUMENT_WIRE_BYTES,
		bodyLeft: MAX_DOCUMENT_BODY_BYTES,
		acceptEncoding: ACCEPT_ENCODING,
	};
	const endpoint = process.env.PI_ASSET_DOH_URL;
	const doh: DohResolver | undefined = endpoint ? { endpoint, agent: new HttpsAgent({ keepAlive: true, family: 4 }) } : undefined;
	let url = target;
	let visited: Set<string> | undefined;
	try {
		for (let hops = 0; ; hops++) {
			try {
				if (operation.aborted) throw new DocumentReadError("页面读取已取消或超时。");
				const host = url.hostname;
				const literal = isIP(host) === 4;
				if (literal && !isPublicIpv4(host)) throw new DestinationPolicyError("目标不是公网 IPv4 地址，已拒绝访问。");
				const addresses = literal ? [host] : await resolvePublicAddresses(host, operation, doh);
				const capture = transactions && { entries: transactions, hop: hops + 1 };
				const { page, address } = await readDocument(url, addresses, budget, operation, capture);
				if (page.kind === "content") return await observeDocument(url, address, page, hops, operation, doh, signal);

				if (hops >= MAX_DOCUMENT_REDIRECTS) {
					throw new DocumentReadError(`主页面的 HTTP ${page.status} 跳转超过 ${MAX_DOCUMENT_REDIRECTS} 次，已停止。`);
				}
				const next = redirectDestination(url, page);
				visited ??= new Set([url.href]);
				if (visited.has(next.href)) throw new DocumentReadError(`主页面出现 HTTP ${page.status} 跳转循环，已停止。`);
				visited.add(next.href);
				url = next;
			} catch (error) {
				if (!hops || !(error instanceof DocumentReadError)) throw error;
				const Failure = error instanceof DestinationPolicyError ? DestinationPolicyError : DocumentReadError;
				throw new Failure(`第 ${hops + 1} 跳（${url.href}）：${error.message}`, { cause: error });
			}
		}
	} finally {
		doh?.agent.destroy();
	}
}

async function observeDocument(
	url: URL, address: string, page: PageContent, hops: number, operation: AbortSignal,
	doh: DohResolver | undefined, signal?: AbortSignal,
): Promise<PublicDocument> {
	const body = page.body.toString("utf8");
	const html = page.contentType === "text/html";
	let observation = html ? htmlEvidence(body, url) : plainPageEvidence(body, url);
	let method: PublicDocument["method"] = "static";
	let renderError: DocumentReadError | undefined;
	let renderLimitations: string[] | undefined;
	if (html && !page.truncated && !observation.loginOnly && (!observation.mainReadable || observation.pending)) {
		const origin = url.origin;
		const budget = { wireLeft: MAX_STATIC_ASSET_BYTES, bodyLeft: MAX_STATIC_ASSET_BYTES };
		const renderLifetime = new AbortController();
		const renderSignal = AbortSignal.any([operation, renderLifetime.signal]);
		let cdnRoutes: Map<string, Promise<CdnRoute>> | undefined;
		let httpAgent: HttpAgent | undefined;
		let httpsAgent: HttpsAgent | undefined;
		try {
			const rendered = await renderPublicHtml({
				url,
				html: body,
				contentSecurityPolicy: page.contentSecurityPolicy,
				maxChars: MAX_EVIDENCE_CHARS,
				loadAsset: (asset, kind) => {
					// Pools are task-local, so a reused socket still has this render's public DNS pin.
					const agent = asset.protocol === "https:"
						? httpsAgent ??= new HttpsAgent(STATIC_CONNECTIONS)
						: httpAgent ??= new HttpAgent(STATIC_CONNECTIONS);
					if (asset.origin === origin) return readAsset(asset, [address], kind, budget, renderSignal, agent, origin);
					const routes = cdnRoutes ??= new Map<string, Promise<CdnRoute>>();
					let resolved = routes.get(asset.origin);
					if (!resolved) {
						resolved = resolvePublicAddresses(asset.hostname, renderSignal, doh)
							.then((addresses) => ({ addresses, preferred: undefined }));
						routes.set(asset.origin, resolved);
					}
					return resolved.then((route) => {
						const candidates = route.preferred
							? [route.preferred, ...route.addresses.filter((candidate) => candidate !== route.preferred)]
							: route.addresses;
						return readAsset(asset, candidates, kind, budget, renderSignal, agent, origin, (selected) => {
							route.preferred = selected;
						});
					});
				},
			}, renderSignal);
			addResourceEvidence(rendered, observation.evidence.filter((entry) => entry.kind === "resource").map((entry) => entry.text));
			observation = rendered;
			renderLimitations = rendered.limitations;
			method = "rendered";
		} catch (error) {
			if (!(error instanceof DocumentReadError) || error instanceof DestinationPolicyError) throw error;
			renderError = error;
		} finally {
			renderLifetime.abort();
			httpAgent?.destroy();
			httpsAgent?.destroy();
		}
	}
	if (signal?.aborted) throw new DocumentReadError("页面读取已取消或超时。");
	if (observation.loginOnly) throw new DocumentReadError("页面只显示登录界面；未登录或交互。");
	if (!observation.evidence.some((entry) => observation.mainReadable || entry.kind !== "text" || entry.region === "main")) {
		throw renderError ?? new DocumentReadError(page.truncated
			? "主页面正文受长度限制而截断，已读取部分没有可用的公开证据。"
			: "页面没有可用的公开证据。");
	}

	const restrictions: string[] = [];
	if (!observation.mainReadable) restrictions.push("未读到完整页面主体");
	if (page.truncated) restrictions.push("主页面正文受长度限制而截断");
	if (observation.truncated) restrictions.push("页面证据受长度限制而截断");
	if (renderLimitations) restrictions.push(...renderLimitations);
	else if (observation.pending) restrictions.push("部分内容未加载或不可见");
	if (observation.login) restrictions.push("页面显示登录区域，未登录");
	if (renderError) restrictions.push(renderError.message);
	const source = hops ? `经过 ${hops} 次 HTTP 跳转后的最终页面` : "指定页面";
	const scope = method === "rendered"
		? `仅查看${source}和隔离渲染出的内容，只加载准入的静态资源，未登录或交互`
		: `仅静态提取${source}的公开内容，未执行脚本或交互`;
	return {
		sourceUrl: url.href,
		observedAt: new Date().toISOString(),
		method,
		coverage: restrictions.length ? "partial" : "checked",
		note: [scope, ...restrictions].join("；"),
		evidence: observation.evidence,
	};
}

function redirectDestination(from: URL, { status, location }: DocumentRedirect): URL {
	const invalid = `主页面的 HTTP ${status} Location 不符合地址规则，未跟随。`;
	// Reject ambiguous characters before parsing a relative Location can normalize them away.
	if (/[\u0000-\u0020\u007f\\?#]/u.test(location)) throw new DocumentReadError(invalid);
	const absolute = location.startsWith("//") ? `${from.protocol}${location}`
		: /^[a-z][a-z0-9+.-]*:/iu.test(location) ? location : URL.parse(location, from)?.href;
	let next: URL;
	try {
		next = publicDocumentUrl(absolute ?? "");
	} catch (error) {
		if (!(error instanceof HttpError)) throw error;
		throw new DocumentReadError(invalid);
	}
	if (from.protocol === "https:" && next.protocol === "http:") {
		throw new DocumentReadError(`主页面的 HTTP ${status} 跳转从 HTTPS 降级到 HTTP，未跟随。`);
	}
	return next;
}

interface DohResolver {
	endpoint: string;
	agent: HttpsAgent;
}

type LocalDns =
	| { kind: "public"; addresses: string[] }
	| { kind: "non-public" }
	| { kind: "empty" }
	| { kind: "unresolved" };

async function resolvePublicAddresses(host: string, signal: AbortSignal, doh: DohResolver | undefined): Promise<string[]> {
	const local = await resolveLocalDns(host, signal);
	if (local.kind === "public") return local.addresses;
	if (!doh) {
		if (local.kind === "empty") throw new DocumentReadError("DNS 未返回目标站点的 IPv4 地址。");
		if (local.kind === "non-public") throw nonPublicDnsError();
		throw new DocumentReadError("无法解析目标站点的 DNS 地址。");
	}
	const addresses = await resolveOverHttps(host, doh, signal);
	if (!addresses.length) throw new DocumentReadError("DNS 未返回目标站点的 IPv4 地址。");
	if (!addresses.every(isPublicIpv4)) throw nonPublicDnsError();
	return addresses;
}

async function resolveLocalDns(host: string, signal: AbortSignal): Promise<LocalDns> {
	const resolver = new Resolver({ timeout: 2500, tries: 1 });
	const cancel = () => resolver.cancel();
	signal.addEventListener("abort", cancel, { once: true });
	try {
		const addresses = await resolver.resolve4(host);
		if (!addresses.length) return { kind: "empty" };
		return addresses.every(isPublicIpv4) ? { kind: "public", addresses } : { kind: "non-public" };
	} catch (error) {
		if (signal.aborted) throw new DocumentReadError("页面读取已取消或超时。");
		if (isRecord(error) && error.syscall === "queryA") return { kind: "unresolved" };
		throw error;
	} finally {
		signal.removeEventListener("abort", cancel);
	}
}

function nonPublicDnsError(): DestinationPolicyError {
	return new DestinationPolicyError("DNS 返回了非公网地址，已拒绝访问。代理使用 Fake-IP 时可配置 PI_ASSET_DOH_URL。");
}

async function resolveOverHttps(host: string, { endpoint, agent }: DohResolver, signal: AbortSignal): Promise<string[]> {
	// The report operator configures the resolver; neither the model nor the page can choose it.
	const url = URL.parse(endpoint);
	if (!url || url.protocol !== "https:" || url.username || url.password || url.href.includes("?") || url.href.includes("#")) {
		throw new DocumentReadError("PI_ASSET_DOH_URL 必须是可信 DNS 服务的 HTTPS JSON 接口，不带凭据或参数。");
	}
	url.searchParams.set("name", host);
	url.searchParams.set("type", "A");
	const lookupSignal = AbortSignal.any([signal, AbortSignal.timeout(DOH_TIMEOUT_MS)]);
	let body: Buffer;
	try {
		body = await requestDoh(url, agent, lookupSignal);
	} catch (error) {
		if (error instanceof DocumentReadError) throw error;
		if (signal.aborted) throw new DocumentReadError("页面读取已取消或超时。");
		throw new DocumentReadError("无法连接 HTTPS DNS 服务。", { cause: error });
	}
	let reply: unknown;
	try {
		reply = JSON.parse(body.toString("utf8"));
	} catch (error) {
		if (error instanceof SyntaxError) throw new DocumentReadError("HTTPS DNS 返回的 JSON 无效。");
		throw error;
	}
	if (!isRecord(reply) || reply.Status !== 0 || !Array.isArray(reply.Answer)) {
		throw new DocumentReadError("HTTPS DNS 未返回有效的 A 记录。");
	}
	const addresses: string[] = [];
	for (const record of reply.Answer) {
		if (isRecord(record) && record.type === 1 && typeof record.data === "string" && isIP(record.data) === 4) addresses.push(record.data);
	}
	return addresses;
}

function requestDoh(url: URL, agent: HttpsAgent, signal: AbortSignal): Promise<Buffer> {
	return new Promise((resolve, reject) => {
		const request = requestHttps(url, {
			method: "GET",
			agent,
			family: 4,
			headers: { Accept: "application/dns-json", "Accept-Encoding": "identity" },
			signal,
		}, (response) => {
			if (response.statusCode !== 200) {
				response.resume();
				reject(new DocumentReadError(`HTTPS DNS 服务返回 HTTP ${response.statusCode} 或无响应正文。`));
				return;
			}
			const chunks: Buffer[] = [];
			let size = 0;
			response.on("data", (chunk: Buffer) => {
				size += chunk.byteLength;
				if (size > MAX_DOH_RESPONSE_BYTES) {
					response.destroy();
					reject(new DocumentReadError("HTTPS DNS 响应超出大小限制。"));
					return;
				}
				chunks.push(chunk);
			});
			response.once("end", () => resolve(Buffer.concat(chunks, size)));
			response.once("error", (error) => reject(error));
			response.once("aborted", () => reject(new Error("HTTPS DNS response was aborted")));
		});
		request.once("error", (error) => reject(error));
		request.end();
	});
}

interface PageContent {
	kind: "content";
	body: Buffer;
	contentType: string;
	contentSecurityPolicy: string | undefined;
	accessControlAllowOrigin?: string;
	truncated: boolean;
}

type DocumentRedirect = { kind: "redirect"; status: 301 | 302 | 307 | 308; location: string };
type ResponseKind = "document" | StaticAssetKind;
type ByteBudget = { wireLeft: number; bodyLeft: number };
type DocumentBudget = ByteBudget & { acceptEncoding: string };
type Capture = { entries: PageTransaction[]; hop: number };
type DocumentRequest = { kind: "document"; acceptEncoding: string; capture?: Capture };
type AssetRequest = { kind: StaticAssetKind; acceptEncoding: string; agent: HttpAgent; origin: string };

class BodyLimitError extends DocumentReadError {}
class TransportError extends DocumentReadError {}
class ResponseIdleError extends Error {
	readonly code = "ERR_RESPONSE_IDLE_TIMEOUT";
}

interface CdnRoute {
	addresses: string[];
	preferred: string | undefined;
}

async function readAsset(
	url: URL, candidates: readonly string[], kind: StaticAssetKind, budget: ByteBudget, signal: AbortSignal,
	agent: HttpAgent, origin: string, onSelected?: (address: string) => void,
): Promise<PageContent> {
	let failure: TransportError | undefined;
	const request: AssetRequest = { kind, acceptEncoding: ACCEPT_ENCODING, agent, origin };
	for (let pass = 0; pass < 2; pass++) {
		for (const address of candidates) {
			try {
				const page = await readPinned(url, address, budget, signal, request);
				onSelected?.(address);
				return page;
			} catch (error) {
				if (!(error instanceof TransportError) || signal.aborted) throw error;
				failure = error;
			}
		}
	}
	throw failure ?? new DocumentReadError("静态资源没有可用的公网 IPv4 地址。");
}

async function readDocument(
	url: URL, addresses: readonly string[], budget: DocumentBudget, signal: AbortSignal, capture?: Capture,
): Promise<{ page: PageContent | DocumentRedirect; address: string }> {
	let failure: TransportError | undefined;
	const request: DocumentRequest = { kind: "document", acceptEncoding: budget.acceptEncoding, capture };
	for (const address of addresses) {
		try {
			return { page: await readPinned(url, address, budget, signal, request), address };
		} catch (error) {
			if (signal.aborted) throw error;
			if (error instanceof DocumentBodyReadError && error.diagnostic.encoding === "br" &&
				budget.acceptEncoding === ACCEPT_ENCODING && budget.wireLeft > 0) {
				// Discard the failed decoded body, but keep its wire cost and the operation deadline.
				budget.bodyLeft = MAX_DOCUMENT_BODY_BYTES;
				budget.acceptEncoding = ACCEPT_ENCODING_FALLBACK;
				request.acceptEncoding = ACCEPT_ENCODING_FALLBACK;
				return { page: await readPinned(url, address, budget, signal, request), address };
			}
			if (!(error instanceof TransportError)) throw error;
			failure = error;
		}
	}
	throw failure ?? new DocumentReadError("主页面没有可用的公网 IPv4 地址。");
}

// Document hops and permitted static origins use only IPs checked by the public-address policy.
function readPinned(
	url: URL, address: string, budget: ByteBudget, signal: AbortSignal, request: DocumentRequest,
): Promise<PageContent | DocumentRedirect>;
function readPinned(
	url: URL, address: string, budget: ByteBudget, signal: AbortSignal, request: AssetRequest,
): Promise<PageContent>;
function readPinned(
	url: URL, address: string, budget: ByteBudget, signal: AbortSignal, request: DocumentRequest | AssetRequest,
): Promise<PageContent | DocumentRedirect> {
	if (signal.aborted) return Promise.reject(new DocumentReadError("页面读取已取消或超时。"));
	const { kind, acceptEncoding } = request;
	if (budget.wireLeft <= 0 || budget.bodyLeft <= 0) {
		return Promise.reject(new DocumentReadError(`${RESPONSE_LABELS[kind]}超出读取大小限制。`));
	}
	const { promise, resolve, reject } = Promise.withResolvers<PageContent | DocumentRedirect>();
	const transport = url.protocol === "http:" ? requestHttp : requestHttps;
	const types = kind === "document" ? DOCUMENT_TYPES : ASSET_TYPES[kind];
	const accept = types.join(", ");
	const headers: Record<string, string> = { Accept: accept, "Accept-Encoding": acceptEncoding };
	if (request.kind !== "document") headers.Origin = request.origin;
	const capture = request.kind === "document" ? request.capture : undefined;
	const startedAt = capture ? new Date().toISOString() : undefined;
	let response: IncomingMessage | undefined;
	const options: RequestOptions = {
		method: "GET",
		agent: request.kind === "document" ? false : request.agent,
		family: 4,
		lookup: (_host, _options, callback) => callback(null, address, 4),
		signal,
		rejectUnauthorized: true,
		timeout: REQUEST_IDLE_TIMEOUT_MS,
		headers,
	};
	const record = capture && startedAt ? (outcome: PageTransaction["outcome"]) => {
		const exchange: PageTransaction = {
			hop: capture.hop, origin: url.origin, path: evidencePath(url.pathname), recordedAt: startedAt,
			method: "GET", accept, acceptEncoding, outcome,
		};
		const last = capture.entries.at(-1);
		// Several address attempts are one unanswered observation; do not retain an unbounded list or resolved IPs.
		if (outcome.kind === "unanswered" && last?.hop === exchange.hop && last.outcome.kind === "unanswered") return;
		if (capture.entries.length < 16) capture.entries.push(exchange);
	} : undefined;
	const req = transport(url, options, (res) => {
		response = res;
		void readResponse(res, kind, types, budget, signal, record).then(resolve, reject);
	});
	req.once("timeout", () => {
		if (response) response.destroy(new ResponseIdleError("Response body idle timeout"));
		else req.destroy(new Error("Request idle timeout"));
	});
	req.once("error", () => {
		// After headers arrive the stream owns errors, including the intentional stop at the body limit.
		if (response) return;
		record?.({ kind: "unanswered" });
		reject(new TransportError(
			signal.aborted ? "页面读取已取消或超时。" : `${url.protocol === "http:" ? "HTTP" : "HTTPS"} 请求失败，无法取得公开页面内容。`,
		));
	});
	req.end();
	return promise;
}

async function readResponse(
	res: IncomingMessage, kind: ResponseKind, types: readonly string[], budget: ByteBudget, signal: AbortSignal,
	record?: (outcome: PageTransaction["outcome"]) => void,
): Promise<PageContent | DocumentRedirect> {
	const label = RESPONSE_LABELS[kind];
	const status = res.statusCode;
	let body: Extract<PageTransaction["outcome"], { kind: "received" }>["body"] = "not_captured";
	try {
		if (kind === "document" && (status === 301 || status === 302 || status === 307 || status === 308)) {
			const locations = res.headersDistinct.location;
			if (locations?.length !== 1 || !locations[0]) {
				throw new DocumentReadError(`主页面返回 HTTP ${status}，但没有唯一有效的 Location 响应头，未跟随。`);
			}
			return { kind: "redirect", status, location: locations[0] };
		}
		if (status !== 200) {
			const note = kind === "document" && status !== undefined ? DOCUMENT_FAILURE_NOTES[status] : undefined;
			throw new DocumentReadError(`${label}返回 HTTP ${status}，${note ?? "未读取正文或跟随跳转。"}`);
		}
		const declared = res.headers["content-type"]?.split(";", 1)[0].trim().toLowerCase() ?? "";
		const inferHtml = kind === "document" && (!declared || declared === "application/octet-stream");
		if (!types.includes(declared) && !inferHtml) {
			throw new DocumentReadError(`${label}的 Content-Type 不受支持：${declared.slice(0, 100) || "缺失"}。`);
		}
		const encoding = res.headers["content-encoding"]?.trim().toLowerCase() || "identity";
		const data = await readResponseBody(res, kind, encoding, budget, signal);
		body = data.truncated ? "truncated" : data.body.length ? "omitted" : "empty";
		if (inferHtml && !HTML_PREFIX.test(data.body.toString("utf8", 0, 1024))) {
			throw new DocumentReadError(`${label}的 Content-Type 为${declared || "空"}，正文没有明确的 HTML 起始标记。`);
		}
		const policy = res.headers["content-security-policy"];
		const allowOrigin = res.headers["access-control-allow-origin"];
		return {
			kind: "content",
			...data,
			contentType: inferHtml || declared === "application/xhtml+xml" ? "text/html" : declared,
			contentSecurityPolicy: Array.isArray(policy) ? policy.join(", ") : policy,
			accessControlAllowOrigin: typeof allowOrigin === "string" ? allowOrigin : undefined,
		};
	} finally {
		if (record) record(measuredResponse(res, body));
		res.destroy();
	}
}

async function readResponseBody(
	res: IncomingMessage, kind: ResponseKind, encoding: string, budget: ByteBudget, signal: AbortSignal,
): Promise<Pick<PageContent, "body" | "truncated">> {
	const label = RESPONSE_LABELS[kind];
	const decoder = Object.hasOwn(DECODERS, encoding) ? DECODERS[encoding]() : undefined;
	if (!decoder && encoding !== "identity") {
		throw new DocumentReadError(`${label}的 Content-Encoding 不受支持：${encoding.slice(0, 100)}。`);
	}

	const wireBefore = budget.wireLeft;
	const chunks: Buffer[] = [];
	let size = 0;
	const sink = new Writable({
		write(chunk: Buffer, _encoding, done) {
			const available = decoder ? budget.bodyLeft : Math.min(budget.wireLeft, budget.bodyLeft);
			const take = Math.min(chunk.length, available);
			if (take) {
				chunks.push(take === chunk.length ? chunk : chunk.subarray(0, take));
				size += take;
				budget.bodyLeft -= take;
				if (!decoder) budget.wireLeft -= take;
			}
			done(take < chunk.length ? new BodyLimitError(`${label}正文超出读取大小限制。`) : undefined);
		},
	});
	let truncated = false;
	try {
		if (decoder) {
			const countWire = new Transform({
				transform(chunk: Buffer, _encoding, done) {
					if (chunk.length > budget.wireLeft) {
						budget.wireLeft = 0;
						done(new DocumentReadError(`${label}的压缩响应超出读取大小限制。`));
					} else {
						budget.wireLeft -= chunk.length;
						done(null, chunk);
					}
				},
			});
			await pipeline(res, countWire, decoder, sink, { signal });
		} else {
			await pipeline(res, sink, { signal });
		}
	} catch (error) {
		const cancelled = signal.aborted ? "页面读取已取消或超时。" : undefined;
		if (!cancelled && kind === "document" && error instanceof BodyLimitError) truncated = true;
		else if (isRecord(error) && typeof error.code === "string") {
			const idle = error instanceof ResponseIdleError;
			const message = cancelled ?? (idle ? `${label}正文读取空闲超时。`
				: decoder ? `${label}读取或解压失败（${encoding}）。` : `${label}响应正文读取失败。`);
			if (kind !== "document") {
				const Failure = idle || error.code === "ECONNRESET" || error.code === "ERR_STREAM_PREMATURE_CLOSE"
					? TransportError : DocumentReadError;
				throw new Failure(message, { cause: error });
			}
			throw new DocumentBodyReadError(message, {
				encoding,
				code: error.code,
				message: typeof error.message === "string" ? error.message : undefined,
				complete: res.complete,
				wireBytes: wireBefore - budget.wireLeft,
				decodedBytes: size,
				contentLength: res.headers["content-length"],
			}, error);
		} else if (cancelled) throw new DocumentReadError(cancelled);
		else throw error;
	}
	return { body: chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, size), truncated };
}
