import { type Static, Type } from "typebox";

export const SURFACE_CATEGORIES = {
	identity: "身份与对象权限",
	conversation: "对话与记忆",
	tool: "工具与人工确认",
	file: "文件与执行隔离",
	integration: "外部集成",
	sharing: "分享与报告",
	operations: "配额与运维",
} as const;

export type SurfaceCategory = keyof typeof SURFACE_CATEGORIES;

export const RESPONSE_HEADERS = [
	"Content-Type", "Server", "Location", "Strict-Transport-Security", "Content-Security-Policy",
	"X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy", "Access-Control-Allow-Origin",
] as const;

export const RESPONSE_TYPES = [
	"text/html", "application/xhtml+xml", "text/plain", "text/markdown", "application/json", "application/octet-stream",
] as const;

const strict = { additionalProperties: false } as const;
const label = Type.String({ minLength: 1, maxLength: 1200 });
const source = Type.String({ minLength: 1, maxLength: 3200 });
const time = Type.String({ pattern: "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d{3})?Z$" });
const id = Type.String({ pattern: "^E[1-9][0-9]*$", maxLength: 8 });
const evidenceIds = Type.Array(id, { minItems: 1, maxItems: 256, uniqueItems: true });
const version = Type.String({ pattern: "^\\d{1,4}(?:\\.\\d{1,4}){1,3}$" });
const status = Type.Integer({ minimum: 100, maximum: 999 });
const contentType = Type.Enum(RESPONSE_TYPES);
const headers = Type.Array(Type.Enum(RESPONSE_HEADERS), { uniqueItems: true, maxItems: RESPONSE_HEADERS.length });
const bodyState = Type.Enum(["not_captured", "empty", "omitted", "truncated"]);

export const PageTransactionSchema = Type.Object({
	hop: Type.Integer({ minimum: 1, maximum: 6 }),
	origin: source,
	path: Type.String({ minLength: 1, maxLength: 2048 }),
	recordedAt: time,
	method: Type.Literal("GET"),
	accept: Type.String({ maxLength: 200 }),
	acceptEncoding: Type.String({ maxLength: 100 }),
	outcome: Type.Union([
		Type.Object({
			kind: Type.Literal("received"),
			status,
			protocol: Type.String({ pattern: "^\\d\\.\\d$" }),
			contentType: Type.Optional(contentType),
			serverVersion: Type.Optional(version),
			headers,
			body: bodyState,
		}, strict),
		Type.Object({ kind: Type.Literal("unanswered") }, strict),
	]),
}, strict);

export type PageTransaction = Static<typeof PageTransactionSchema>;

const evidence = Type.Object({
	id,
	kind: Type.Enum(["measured", "reference"]),
	label,
	source,
	recordedAt: time,
	operation: label,
	excerpt: Type.Optional(label),
	request: Type.Optional(Type.String({ maxLength: 5000 })),
	response: Type.Optional(Type.String({ maxLength: 5000 })),
}, strict);

const detail = Type.Object({
	id: Type.String({ pattern: "^R[1-9][0-9]*$", maxLength: 8 }),
	title: label,
	fact: label,
	limit: label,
	status: label,
	recommendation: label,
	acceptance: label,
	evidenceIds,
}, strict);

const surface = Type.Object({
	id: Type.String({ pattern: "^S[1-9][0-9]*$", maxLength: 8 }),
	category: label,
	object: label,
	owner: source,
	summary: label,
	status: label,
	evidenceIds,
	details: Type.Array(detail, { maxItems: 96 }),
}, strict);

export const AttackSurfaceReportSchema = Type.Object({
	scope: Type.String({ minLength: 1, maxLength: 5000 }),
	unassessed: Type.Array(label, { maxItems: 7 }),
	evidence: Type.Array(evidence, { maxItems: 640 }),
	surfaces: Type.Array(surface, { maxItems: 512 }),
}, strict);

export type AttackSurfaceReport = Static<typeof AttackSurfaceReportSchema>;
