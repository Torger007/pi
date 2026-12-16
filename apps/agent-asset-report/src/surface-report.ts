import type { EvidenceEntry, Observation } from "./entry-contract.ts";
import {
	type AttackSurfaceReport, type PageTransaction, RESPONSE_HEADERS, SURFACE_CATEGORIES, type SurfaceCategory,
} from "./surface-contract.ts";
import { evidencePath } from "./surface-http.ts";

type Surface = AttackSurfaceReport["surfaces"][number];
type Detail = Surface["details"][number];
type Evidence = AttackSurfaceReport["evidence"][number];

export type PageSurfaceKind = "text_input" | "file_input" | "password_input" | "entry" | "attachment" | "tool_access" | "protocol";

export type PageSurface = {
	kind: PageSurfaceKind;
	category: SurfaceCategory;
	label: string;
	evidenceIds: string[];
	related: boolean;
};

const CONTROLS = {
	identity: ["认证要求", "核查服务端的认证策略和受保护资源访问。", "受保护的操作仅允许已认证且获准的主体执行。"],
	authorization: ["操作授权", "核查服务端是否独立执行最小权限检查。", "每个受保护操作均由服务端校验授权，不由界面决定。"],
	tenant_isolation: ["对象归属", "核查附件、会话及其他对象的访问范围。", "读取或修改对象前，服务端校验对象归属及主体权限。"],
	instruction_boundary: ["输入与指令隔离", "核查对话内容是否与系统指令和工具授权分离。", "外部内容不具备系统指令或工具授权的效力。"],
	tool_approval: ["工具审批", "核查工具的最小权限、人工审批和审计。", "需要人工审批的操作由服务端绑定同一主体和同一次操作。"],
	parsing_isolation: ["文件解析隔离", "核查文件解析隔离以及格式、大小和资源限制。", "不可信文件在受限环境中处理，受明确的资源和权限约束。"],
	egress: ["外部连接约束", "核查外部连接的授权范围、出站策略与凭据隔离。", "外部连接仅可访问经批准的服务，不把凭据暴露给其他主体。"],
	share_scope: ["分享范围", "核查分享内容的权限、有效期和撤销状态。", "只有明确批准的对象可以分享，且可撤销、可追溯。"],
	quota: ["资源配额", "核查任务与资源配额是否在服务端执行。", "资源使用不能超出分配给相应主体和任务的额度。"],
	response_headers: ["浏览器响应策略", "核查该页面适用的 HTTPS 强制访问和内容安全策略。", "浏览器收到与当前页面相适用的策略，且不影响正常业务。"],
	version_exposure: ["组件版本可见", "仅在受控运维入口提供精确版本。", "公开响应不返回精确版本，授权运维入口仍能查询版本。"],
} as const;

type Control = keyof typeof CONTROLS;
const PAGE_KINDS: Record<PageSurfaceKind, readonly [string, readonly Control[]]> = {
	text_input: ["文本输入", ["instruction_boundary"]],
	file_input: ["文件上传", ["tenant_isolation", "parsing_isolation"]],
	password_input: ["登录控件", ["identity"]],
	entry: ["访问入口", []],
	attachment: ["附件处理", ["parsing_isolation"]],
	tool_access: ["工具／Skill", ["tool_approval"]],
	protocol: ["协议入口", []],
};
const BODY_NOTES = {
	not_captured: "正文未采集。",
	empty: "正文为空。",
	omitted: "已读取正文；未留存原文。",
	truncated: "正文达到读取上限；未留存原文。",
};
const INVALID_TEXT = /[\x00-\x1f\x7f-\x9f\ud800-\udfff\ufffe\uffff]/gu;
const SECRET_TEXT = /[\w.+-]+@[\w.-]+\.[a-z]{2,}|\b(?:bearer\s+[a-z0-9+/_=.-]+|[a-z0-9_-]{25,})\b/giu;

/** Derive one report snapshot from the fixed page and its recorded main-page transactions. */
export function assembleAttackSurface(
	url: string, coverage: string, observation: Observation | undefined, pageSurfaces: readonly PageSurface[],
): AttackSurfaceReport {
	const target = new URL(url);
	const observed = observation?.kind === "observed" ? observation : undefined;
	const inventory = new Inventory(observed?.evidence ?? []);
	if (observed) addPageSurfaces(inventory, target.origin, observed, pageSurfaces);
	for (const exchange of observation?.transactions ?? []) addTransaction(inventory, target.origin, exchange);
	return {
		scope: [
			`起始地址：${target.origin}${evidencePath(target.pathname)}。`,
			`识别覆盖：${coverage}`,
			"仅列本次观察或取证支持的对象；未列对象及防护不在验证范围内。",
			"已发生的主页面请求仅保留脱敏摘要；相关来源不计入本资产直接面。",
		].join(" "),
		unassessed: Object.entries(SURFACE_CATEGORIES)
			.filter(([category]) => !inventory.covered.has(category as SurfaceCategory))
			.map(([, label]) => label),
		evidence: Array.from(inventory.evidence.values()).sort((left, right) => Number(left.id.slice(1)) - Number(right.id.slice(1))),
		surfaces: Array.from(inventory.surfaces.values()),
	};
}

class Inventory {
	readonly surfaces = new Map<string, Surface>();
	readonly evidence = new Map<string, Evidence>();
	readonly covered = new Set<SurfaceCategory>();
	#nextEvidence: number;
	#nextDetail = 1;

	constructor(pageEvidence: readonly EvidenceEntry[]) {
		this.#nextEvidence = pageEvidence.reduce((next, { id }) => Math.max(next, Number(id.slice(1)) + 1), 1);
	}

	surface(key: string, category: SurfaceCategory, object: string, owner: string, summary: string, status: string): Surface {
		const existing = this.surfaces.get(key);
		if (existing) {
			if (existing.status !== status) existing.status = "多种证据，见逐条记录";
			if (existing.summary !== summary) existing.summary = "同一对象有多份证据，按来源分别记录。";
			return existing;
		}
		const surface: Surface = {
			id: `S${this.surfaces.size + 1}`, category: SURFACE_CATEGORIES[category], object, owner, summary, status, evidenceIds: [], details: [],
		};
		this.surfaces.set(key, surface);
		return surface;
	}

	record(surface: Surface, evidence: Omit<Evidence, "id">, pageId?: string): string {
		let id = pageId;
		if (id) {
			if (!this.evidence.has(id)) this.evidence.set(id, { id, ...evidence });
		} else {
			id = `E${this.#nextEvidence++}`;
			this.evidence.set(id, { id, ...evidence });
		}
		if (!surface.evidenceIds.includes(id)) surface.evidenceIds.push(id);
		return id;
	}

	detail(surface: Surface, control: Control, evidenceIds: readonly string[], status: string, fact: string, limit: string): void {
		const [title, recommendation, acceptance] = CONTROLS[control];
		const existing = surface.details.find((detail) => detail.title === title && detail.status === status && detail.fact === fact && detail.limit === limit);
		if (existing) {
			for (const id of evidenceIds) if (!existing.evidenceIds.includes(id)) existing.evidenceIds.push(id);
			return;
		}
		const detail: Detail = {
			id: `R${this.#nextDetail++}`, title, status, fact, limit, recommendation, acceptance, evidenceIds: [...new Set(evidenceIds)],
		};
		surface.details.push(detail);
	}
}

function addPageSurfaces(inventory: Inventory, target: string, page: Extract<Observation, { kind: "observed" }>, items: readonly PageSurface[]): void {
	const final = new URL(page.sourceUrl);
	const source = `${final.origin}${evidencePath(final.pathname)}`;
	const evidence = new Map(page.evidence.map((entry) => [entry.id, entry]));
	const operation = page.method === "rendered"
		? "从已有隔离渲染内容提取；未与页面交互。"
		: "从已有主页面正文静态提取；未与页面交互。";
	for (const item of items) {
		const refs = item.evidenceIds.map((id) => evidence.get(id)).filter((entry): entry is EvidenceEntry => entry !== undefined);
		if (!refs.length) continue;
		const [label, controls] = PAGE_KINDS[item.kind];
		const declared = item.kind === "attachment" || item.kind === "tool_access" || item.kind === "protocol";
		const owner = item.related ? (refs[0].kind === "link" && refs[0].scope === "external" ? "第三方外链；未访问目的地" : `${final.origin}（关联来源）`)
			: target;
		const status = item.related ? "关联来源，不计入本资产直接面" : declared ? "页面声明；能力未验证" : "入口已观察；防护未验证";
		const summary = item.related ? "证据来自关联来源，不推断其部署或防护，也不计入起始资产的直接面。"
			: declared ? "页面明确声明该能力；未触发或验证。" : "在本次查看范围内观察到该入口；未提交输入或执行操作。";
		const surface = inventory.surface(`page:${item.kind}:${item.category}:${item.evidenceIds.join(":")}`, item.category,
			`${label} · ${item.label}`, owner, summary, status);
		for (const entry of refs) {
			inventory.record(surface, {
				kind: "reference",
				label: entry.kind === "declaration" ? "依据 · 页面声明" : entry.kind === "resource" ? "依据 · 页面资源线索" : "依据 · 可见页面证据",
				source,
				recordedAt: page.observedAt,
				operation,
				excerpt: quote(entry.text),
			}, entry.id);
		}
		if (item.related) continue;
		inventory.covered.add(item.category);
		for (const control of controls) {
			const fact = item.kind === "text_input" ? "可见文本输入控件，未提交内容。"
				: item.kind === "file_input" ? "可见文件上传控件，未提交文件。"
				: item.kind === "password_input" ? "可见登录控件，未登录或提交凭据。"
				: item.kind === "attachment" ? "页面声明附件能力，未观察上传或处理结果。"
				: "页面声明工具能力，未触发或验证调用。";
			const limit = declared ? "页面声明不证明能力已实现、可用或具有有效防护。"
				: "控件可见不证明功能可用、访问控制或隔离有效，也不证明存在缺口。";
			inventory.detail(surface, control, item.evidenceIds, "待复核", fact, limit);
		}
	}
}

function addTransaction(inventory: Inventory, target: string, exchange: PageTransaction): void {
	const { hop, origin, path, recordedAt, method, accept, acceptEncoding, outcome } = exchange;
	const related = origin !== target;
	const object = `${method} ${path}`;
	const surface = inventory.surface(`endpoint:${origin}:${object}`, "operations", object,
		related ? `${origin}（关联来源）` : origin, `主页面读取 · 第 ${hop} 跳`,
		related ? "关联来源，不计入本资产直接面" : "本次采集；防护未验证");
	const request = `${object}\nHost: ${new URL(origin).host}\nAccept: ${accept}\nAccept-Encoding: ${acceptEncoding}`;
	const base = {
		kind: "measured" as const, label: "实测 · 本次主页面读取",
		source: `${origin}${path}`, recordedAt, request,
	};
	if (outcome.kind === "unanswered") {
		inventory.record(surface, { ...base, operation: `第 ${hop} 跳尝试读取主页面；未收到 HTTP 响应，不能确认请求已送达。` });
		if (!related) inventory.covered.add("operations");
		return;
	}
	const evidenceId = inventory.record(surface, {
		...base,
		operation: `第 ${hop} 跳读取主页面；GET，未发送凭据。`,
		response: `${responseExcerpt(`HTTP/${outcome.protocol} ${outcome.status}`, outcome.headers, {
			contentType: outcome.contentType, serverVersion: outcome.serverVersion,
		})}\n\n${BODY_NOTES[outcome.body]}`,
	});
	if (related) return;
	inventory.covered.add("operations");
	if (outcome.serverVersion) {
		inventory.detail(surface, "version_exposure", [evidenceId], "已观察到版本暴露",
			"本次响应的 Server 头包含精确组件版本。",
			"只确认本次响应的字段；不证明存在版本漏洞，也不适用于其他路径或环境。");
	}
	if (origin.startsWith("https:") && outcome.status === 200 && (outcome.contentType === "text/html" || outcome.contentType === "application/xhtml+xml")) {
		const missing = RESPONSE_HEADERS.filter((header) => (header === "Strict-Transport-Security" || header === "Content-Security-Policy")
			&& !outcome.headers.includes(header));
		if (missing.length) {
			inventory.detail(surface, "response_headers", [evidenceId], "待复核",
				`该次 HTTPS 页面响应未出现 ${missing.join("、")}。`,
				"只观察本次响应头；未验证站点其他响应、策略配置或实际防护效果。");
		}
	}
}


function responseExcerpt(line: string, headers: readonly string[], detail: { contentType?: string; serverVersion?: string }): string {
	const lines = [line];
	for (const header of RESPONSE_HEADERS) {
		if (header === "Content-Type") {
			if (detail.contentType) lines.push(`${header}: ${detail.contentType}`);
			else if (headers.includes(header)) lines.push(`${header}: [值未保留]`);
		} else if (header === "Server") {
			if (detail.serverVersion) lines.push(`${header}: [组件名未保留]/${detail.serverVersion}`);
			else if (headers.includes(header)) lines.push(`${header}: [值未保留]`);
		} else if (headers.includes(header)) {
			lines.push(`${header}: ${header === "Location" ? "[地址未保留]" : "[值未保留]"}`);
		}
	}
	return lines.join("\n");
}

function quote(text: string): string {
	const clean = text.replace(INVALID_TEXT, " ").replace(SECRET_TEXT, "[已脱敏]").trim();
	return clean.length <= 280 ? clean : `${clean.slice(0, 277)}…`;
}
