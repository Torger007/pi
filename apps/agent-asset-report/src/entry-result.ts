import type { EntryFindings, EntryResult, EvidenceEntry, Observation } from "./entry-contract.ts";
import type { SurfaceCategory } from "./surface-contract.ts";
import { assembleAttackSurface, type PageSurface, type PageSurfaceKind } from "./surface-report.ts";

type Finding = EntryFindings["findings"][number];
type Preview = Pick<NonNullable<EntryResult["presentation"]>, "summary" | "evidenceIds">;
type ObservedPage = Extract<Observation, { kind: "observed" }>;
type DeclaredCategory = NonNullable<Finding["declaredSurfaces"]>[number]["category"];
type GroundedFinding = {
	finding: Finding;
	anchor: EvidenceEntry;
	refs: EvidenceEntry[];
	declarations?: { category: DeclaredCategory; evidence: EvidenceEntry }[];
};
type ControlSurface = Extract<PageSurfaceKind, "text_input" | "file_input" | "password_input">;

export type EntryReport = {
	result: EntryResult;
	page?: { observation: ObservedPage; findings: GroundedFinding[] };
};

export const TYPE_GUIDE = {
	T1: ["页面主体型", "主区域有交互控件，且与 AI 对话、问答或智能体明确关联。"],
	T2: ["搜索增强型", "搜索区提供明确标识为 AI 的搜索功能或助手入口。"],
	T3: ["导航／产品型", "导航或产品区提供明确的 AI 访问入口。第三方外链不代表本站部署。"],
	T4: ["AI 客服型", "有具体客服入口，且页面明确表明由 AI 提供服务。"],
	T5: ["智能体协议型", "页面明确提供或声明自身的公开协议入口；未验证可用性。"],
	T6: ["资源型线索", "页面相关资源明确指向 AI 组件，但未观察到入口。只记线索。"],
} as const satisfies Record<Finding["type"], readonly [string, string]>;
const CONTROL_SURFACES: Record<ControlSurface, { category: SurfaceCategory; label: string }> = {
	text_input: { category: "conversation", label: "文本输入" },
	file_input: { category: "file", label: "文件上传" },
	password_input: { category: "identity", label: "登录控件" },
};
const PROTOCOL_LABEL = /\b(?:MCP|A2A|Agent[ -]Card)\b|智能体卡片/iu;
const INVALID_XML_TEXT = /[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]/gu;
const MAX_CELL = 30000;

/** A safe, user-facing failure to assemble an entry report. */
export class EntryResultError extends Error {}

/** Use only this run's recorded evidence to decide the verdict and build its report row. */
export function assembleEntryResult(
	url: string, observation: Observation | undefined, candidates?: EntryFindings,
): EntryResult {
	if (!observation) return withoutEvidence(url, "Pi 未调用页面读取工具，未取得页面证据。");
	if (observation.url !== url) throw new EntryResultError("取证记录与本次授权页面不一致。");
	if (observation.kind === "unavailable") return withoutEvidence(url, observation.reason, observation);
	if (observation.kind !== "observed") throw new EntryResultError(observation.reason);
	if (!candidates) throw new EntryResultError("Pi 未保存有效的分类候选。");

	const used = new Set<EvidenceEntry>();
	const types = new Map<Finding["type"], Finding["kind"]>();
	const associatedControls = new Set<string>();
	const associatedGroups = new Set<string>();
	const pendingEntries: { finding: Finding; anchor: EvidenceEntry; refs: EvidenceEntry[] }[] = [];
	const pendingDeclarations: { category: SurfaceCategory; kind: PageSurfaceKind; evidence: EvidenceEntry }[] = [];
	const protocols: PageSurface[] = [];
	const surfaces = new Map<string, PageSurface>();
	const pageRelated = new URL(observation.sourceUrl).origin !== new URL(url).origin;
	let found = false;
	let external = false;
	let sameOrigin = false;
	let primary: { anchor: EvidenceEntry; refs: readonly EvidenceEntry[] } | undefined;

	const addSurface = (key: string, surface: PageSurface): void => {
		const existing = surfaces.get(key);
		if (!existing) {
			surfaces.set(key, { ...surface, evidenceIds: [...new Set(surface.evidenceIds)] });
			return;
		}
		existing.related ||= surface.related;
		for (const id of surface.evidenceIds) if (!existing.evidenceIds.includes(id)) existing.evidenceIds.push(id);
	};

	for (const { finding, refs, anchor, declarations } of groundFindings(observation, candidates)) {
		if (!primary || (!found && finding.kind === "explicit")) primary = { anchor, refs };
		if (types.get(finding.type) !== "explicit") types.set(finding.type, finding.kind);
		for (const ref of refs) {
			used.add(ref);
			if (ref.kind !== "link") continue;
			if (ref.scope === "external") external = true;
			else sameOrigin = true;
		}
		if (finding.kind !== "explicit") continue;
		found = true;
		if (finding.type === "T1" || finding.type === "T2" || finding.type === "T4") {
			for (const ref of refs) {
				if (!isEntryControl(ref)) continue;
				associatedControls.add(ref.id);
				if (ref.group) associatedGroups.add(ref.group);
			}
			for (const declaration of declarations ?? []) {
				const category: SurfaceCategory = declaration.category === "attachment" ? "file" : "tool";
				pendingDeclarations.push({
					category, kind: declaration.category === "attachment" ? "attachment" : "tool_access", evidence: declaration.evidence,
				});
			}
		}
		if (finding.type === "T3" || (finding.type === "T1" || finding.type === "T2" || finding.type === "T4")) {
			pendingEntries.push({ finding, anchor, refs });
		}
		if (finding.type === "T5" && refs.length) {
			protocols.push({
				kind: "protocol", category: "integration", label: shortQuote(anchor.text),
				evidenceIds: refs.map(({ id }) => id), related: pageRelated || (anchor.kind === "link" && anchor.scope === "external"),
			});
		}
	}

	const controls = collectControlSurfaces(observation.evidence, associatedControls, associatedGroups, used, pageRelated);
	const covered = new Set(controls.flatMap(({ evidenceIds }) => evidenceIds));
	for (const surface of controls) addSurface(`control:${surface.category}`, surface);
	for (const { category, kind, evidence } of pendingDeclarations) {
		addSurface(`declaration:${category}:${evidence.id}`, {
			kind, category, label: shortQuote(evidence.text), evidenceIds: [evidence.id], related: pageRelated,
		});
	}
	for (const protocol of protocols) addSurface(`protocol:${protocol.evidenceIds[0]}`, protocol);
	for (const { finding, anchor, refs } of pendingEntries) {
		if (covered.has(anchor.id)) continue;
		const category: SurfaceCategory = finding.type === "T3" ? "integration" : "conversation";
		const label = anchor.kind === "link" ? `${shortQuote(anchor.text)}链接`
			: anchor.kind === "control" && anchor.control === "button" ? `${shortQuote(anchor.text)}按钮`
			: `${shortQuote(anchor.text)}入口`;
		addSurface(`entry:${category}:${anchor.id}`, {
			kind: "entry", category, label, evidenceIds: refs.map(({ id }) => id),
			related: pageRelated || (anchor.kind === "link" && anchor.scope === "external"),
		});
	}

	const attackSurface = assembleAttackSurface(url, observation.note, observation, Array.from(surfaces.values()));
	const verdict = found ? "found" : observation.coverage === "partial" || types.size ? "uncertain" : "not_found";
	const mark = verdict === "found" ? "✓" : verdict === "not_found" ? "✗" : "待确认";
	const summary = verdict === "found" ? "本次查看范围内发现 AI／智能体入口。"
		: verdict === "not_found" ? "本次查看范围内未发现相关入口。" : "本次证据不足以确认入口。";
	const evidenceLines = Array.from(used, evidenceLine);
	const first = evidenceLines.shift() ?? summary;
	const notes: string[] = [];
	if (sameOrigin) notes.push("站内链接，未访问链接目的地。");
	if (external) notes.push("第三方外链，未访问链接目的地，不推断部署位置。");
	if (types.has("T5")) notes.push("页面协议声明，未验证可用性。");
	if (observation.coverage === "partial") notes.push("仅取得部分页面证据。");
	const details = Array.from(types, ([type, kind]) => `${type} ${TYPE_GUIDE[type][0]}${kind === "clue" ? "（线索）" : ""}`);
	details.push(...notes);
	if (attackSurface.surfaces.length) details.push(`攻击面：列入 ${attackSurface.surfaces.length} 项，详见「攻击面分析」。`);
	const preview = primary ? summarizeEvidence(primary.anchor, primary.refs) : {
		summary: observation.coverage === "partial" ? "仅取得部分页面证据，尚无法确认入口。" : summary,
		evidenceIds: [],
	};
	return {
		verdict,
		coverage: observation.coverage,
		coverageNote: observation.note,
		row: [
			url, mark,
			cell([first, `来源：${observation.sourceUrl}`, `采集时间：${observation.observedAt}`, `范围：${observation.note}`, ...evidenceLines]),
			cell(details.length ? details : [summary]),
		],
		attackSurface,
		presentation: {
			...preview,
			types: Array.from(types, ([type, kind]) => `${TYPE_GUIDE[type][0]}（${type}${kind === "clue" ? " · 线索" : ""}）`),
			notes,
		},
	};
}

/** Reattach the recorded citations for export without retaking evidence or asking the model again. */
export function assembleObservedReport(result: EntryResult, observation: Observation | undefined, candidates?: EntryFindings): EntryReport {
	if (observation?.kind !== "observed" || observation.url !== result.row[0] || observation.coverage !== result.coverage || !candidates) {
		throw new EntryResultError("无法读取与本次识别结果对应的判断证据。");
	}
	return { result, page: { observation, findings: Array.from(groundFindings(observation, candidates)) } };
}

function* groundFindings(observation: ObservedPage, candidates: EntryFindings): Iterable<GroundedFinding> {
	const evidence = new Map(observation.evidence.map((item) => [item.id, item]));
	if (evidence.size !== observation.evidence.length) throw new EntryResultError("取证记录含重复的证据编号。");
	for (const finding of candidates.findings) {
		const refs = finding.evidenceIds.map((id) => {
			const entry = evidence.get(id);
			if (!entry) throw new EntryResultError("分类候选引用了不属于本次取证的证据。");
			return entry;
		});
		const anchor = findingAnchor(finding, refs);
		if (!anchor) throw new EntryResultError("分类候选与取证记录中的入口类型不匹配。");
		const declarations = finding.declaredSurfaces?.map(({ category, evidenceId }) => {
			const entry = refs.find(({ id }) => id === evidenceId);
			if (finding.kind !== "explicit" || finding.type === "T3" || finding.type === "T5" || !entry ||
				(entry.kind !== "text" && entry.kind !== "control") ||
				(anchor.group && entry.group && anchor.group !== entry.group)) {
				throw new EntryResultError("页面能力声明缺少同一入口的证据。");
			}
			return { category, evidence: entry };
		});
		if (declarations?.length === 2 && declarations[0].category === declarations[1].category) {
			throw new EntryResultError("同一入口重复记录同类能力声明。");
		}
		yield { finding, anchor, refs, declarations };
	}
}

function withoutEvidence(url: string, reason: string, observation?: Observation): EntryResult {
	return {
		verdict: "uncertain",
		coverage: "no_evidence",
		coverageNote: reason,
		row: [url, "待确认", cell([reason, `指定页面：${url}`]), "证据不足，无法分析。"],
		attackSurface: assembleAttackSurface(url, `未取得可用页面证据：${reason}`, observation, []),
		presentation: { summary: "未取得页面证据。", evidenceIds: [], types: [], notes: [] },
	};
}

function findingAnchor(finding: Finding, refs: readonly EvidenceEntry[]): EvidenceEntry | undefined {
	const isEntry = (entry: EvidenceEntry) => entry.kind === "link" || isEntryControl(entry);
	switch (finding.type) {
		case "T1":
			return refs.find((entry) => entry.region === "main" && isEntryControl(entry));
		case "T2":
			return refs.find((entry) => entry.region === "search" && isEntry(entry));
		case "T3":
			return refs.find((entry) => (entry.region === "navigation" || entry.region === "product") && isEntry(entry));
		case "T4":
			return refs.find(isEntry);
		case "T5":
			return refs.find((entry) => entry.kind === "declaration" || (entry.kind === "link" && PROTOCOL_LABEL.test(entry.text)));
		case "T6":
			return finding.kind === "clue" ? refs.find((entry) => entry.kind === "resource") : undefined;
	}
}

function isEntryControl(entry: EvidenceEntry): entry is Extract<EvidenceEntry, { kind: "control" }> {
	return entry.kind === "control" && entry.control !== "file_input" && entry.control !== "password_input";
}

function summarizeEvidence(anchor: EvidenceEntry, refs: readonly EvidenceEntry[]): Preview {
	const evidenceIds = [anchor.id];
	if (anchor.kind === "declaration" || anchor.kind === "resource") {
		const label = anchor.kind === "declaration" ? "页面声明" : "页面资源线索";
		return { summary: `${label}：${shortQuote(anchor.text)}。`, evidenceIds };
	}
	const context = refs.find((entry) => entry.kind === "text" && entry.region === anchor.region);
	const textInput = anchor.kind === "control" && anchor.control === "text_input";
	let entryLabel = textInput ? (context ? "文本输入框" : `文本输入框${shortQuote(anchor.text)}`)
		: anchor.kind === "link" ? `链接${shortQuote(anchor.text)}`
		: anchor.kind === "control" && anchor.control === "button" ? `${shortQuote(anchor.text)}按钮`
		: `控件${shortQuote(anchor.text)}`;
	if (textInput) {
		const button = refs.find((entry) => entry.kind === "control" && entry.control === "button" && entry.region === anchor.region &&
			(!anchor.group || !entry.group || anchor.group === entry.group));
		if (button) {
			entryLabel += `和${shortQuote(button.text)}按钮`;
			evidenceIds.push(button.id);
		}
	}
	if (context) {
		evidenceIds.unshift(context.id);
		return { summary: `页面写有${shortQuote(context.text)}，并显示${entryLabel}。`, evidenceIds };
	}
	return { summary: `页面显示${entryLabel}。`, evidenceIds };
}

function shortQuote(text: string): string {
	const excerpt = /^.{0,40}/su.exec(text)![0];
	return `「${excerpt}${excerpt.length < text.length ? "…" : ""}」`;
}

function collectControlSurfaces(
	evidence: readonly EvidenceEntry[], controls: ReadonlySet<string>, groups: ReadonlySet<string>, used: Set<EvidenceEntry>, related: boolean,
): PageSurface[] {
	const byControl = new Map<ControlSurface, EvidenceEntry[]>();
	for (const item of evidence) {
		if (item.kind !== "control" || !Object.hasOwn(CONTROL_SURFACES, item.control)) continue;
		if (!controls.has(item.id) && (!item.group || !groups.has(item.group))) continue;
		const control = item.control as ControlSurface;
		const entries = byControl.get(control);
		if (entries) entries.push(item);
		else byControl.set(control, [item]);
		used.add(item);
	}
	return Array.from(byControl, ([control, entries]) => ({
		kind: control,
		category: CONTROL_SURFACES[control].category,
		label: shortQuote(entries[0].text),
		evidenceIds: entries.map(({ id }) => id),
		related,
	}));
}

function evidenceLine(entry: EvidenceEntry): string {
	return `${entry.id} · ${entry.text}`;
}

function cell(lines: string[]): string {
	const text = lines.join("\n").replace(INVALID_XML_TEXT, "");
	return text.length <= MAX_CELL ? text : `${text.slice(0, MAX_CELL - 20)}\n（摘录已截断）`;
}
