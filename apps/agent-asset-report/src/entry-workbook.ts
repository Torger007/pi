import writeXlsxFile, { type CellObject, type Row } from "write-excel-file/node";
import { getCellAddress, getSelfClosingTagMarkup, insertElementMarkupAccordingToOrderOfSiblings } from "write-excel-file/utility";
import type { BatchIssue } from "./batch-runs.ts";
import type { EvidenceEntry } from "./entry-contract.ts";
import { type EntryReport, TYPE_GUIDE } from "./entry-result.ts";

const SHEET_XML = "xl/worksheets/sheet{id}.xml";
const HEADER_ROW = 2;
const VERDICTS = { found: "发现入口", clue: "仅有线索", not_found: "未发现", uncertain: "无法判定" } as const;
type Verdict = keyof typeof VERDICTS;

const REGIONS: Record<EvidenceEntry["region"], string> = {
	main: "主体", navigation: "导航", search: "搜索区", product: "产品区", customer_service: "客服区", other: "其他区域",
};
const EVIDENCE_LABELS: Record<EvidenceEntry["kind"], string> = {
	text: "文案", declaration: "公开声明", resource: "资源线索", link: "链接", control: "控件",
};

/** Export a navigable snapshot. Only server-generated sheet references can become links. */
export function reportWorkbook(entries: readonly EntryReport[], issues: readonly BatchIssue[] = []): Promise<Buffer> {
	const overview = table("资产总览", "",
		["序号", "目标地址（IP／域名）", "是否发现 AI／智能体入口", "类型", "证据等级", "攻击面状态", "一句话结论", "详情"],
		[8, 38, 24, 14, 13, 16, 53, 14]);
	const evidence = table("详情-判断证据", "每条分类对应一行。原文与判定理由分列，详情保留实际来源、时间和观察范围。",
		["序号", "目标地址", "类型", "证据等级", "证据编号", "来源与采集时间", "证据原文与位置", "判断理由", "验证范围／不确定性", "攻击面"],
		[8, 38, 12, 13, 17, 34, 57, 44, 38, 14]);
	const surfaces = table("详情-攻击面分析", "每个攻击面和风险面详述一行。请求、响应为主页面读取的脱敏摘要，不拼造报文，未自动定级。",
		["序号", "目标地址", "攻击面编号", "攻击面类别", "对象／入口", "归属", "攻击面状态", "风险编号", "风险标题", "判定状态",
			"操作及条件", "证据编号", "证据来源与记录时间", "请求摘录", "返回摘录", "判断事实", "限制与口径", "修复建议", "复核标准", "判断证据"],
		[8, 34, 11, 16, 38, 26, 21, 11, 22, 24, 32, 15, 38, 48, 48, 40, 40, 40, 36, 14]);
	const guide = table("类型与评估说明", "本报告只覆盖任务实际获得的页面证据与主页面读取事务，不判断部署归属、服务可用性或防护效果。",
		["代码／状态", "含义", "口径"], [16, 27, 80]);
	for (const [type, [label, rule]] of Object.entries(TYPE_GUIDE)) guide.data.push(textRow([type, label, rule]));
	guide.data.push(
		textRow(["明确", "有对应入口证据", "入口与 AI 属性同时有证据且能够关联；页面声明不代表实际运行。"]),
		textRow(["线索", "尚未确认", "有可核对的具体线索，但未达明确发现条件。仅有线索不算发现入口。"]),
		textRow(["未发现", "本次范围内无发现", "页面覆盖足够，且本次未发现符合条件的入口或线索。"]),
		textRow(["无法判定", "证据不足", "无可用证据，或部分覆盖且没有明确入口或线索。"]),
		textRow(["实测", "已有事务记录", "本次主页面读取实际发生的 HTTP 事务。只保留脱敏摘要，不保存完整报文。"]),
		textRow(["依据", "可见页面证据", "来自页面正文、控件、链接或公开声明；不代表当前可用性或防护有效。"]),
		textRow(["定级", "未验证不自动定级", "判定状态只描述证据与核查事项；不自动生成 P0–P3，是否优先复核由影响与证据人工判断。"]),
	);

	const counts: Record<Verdict, number> = { found: 0, clue: 0, not_found: 0, uncertain: 0 };
	for (const [index, entry] of entries.entries()) {
		const { page, result } = entry;
		const target = [String(index + 1), result.row[0]];
		const verdict = result.verdict === "uncertain" && page?.findings.length ? "clue" : result.verdict;
		counts[verdict]++;
		const grade = verdict === "found" ? "明确" : verdict === "clue" ? "线索" : "—";
		const types = new Set<string>();
		for (const { finding } of page?.findings ?? []) {
			if (verdict === "clue" || finding.kind === "explicit") types.add(finding.type);
		}
		const overviewStart = overview.data.length;
		const evidenceStart = evidence.data.length;
		const surfaceStart = surfaces.data.length;
		const listed = result.attackSurface.surfaces;
		const needsReview = listed.some((surface) => surface.details.length > 0);
		const surfaceState = listed.length ? (needsReview ? "待复核" : "已列条目") : result.coverage === "no_evidence" ? "未评估" : "未列条目";
		const summary = result.coverage === "no_evidence" ? result.coverageNote
			: [result.presentation?.summary ?? VERDICTS[verdict], ...(result.presentation?.notes ?? [])].join(" ");
		overview.data.push(textRow([...target, VERDICTS[verdict], Array.from(types).sort().join("+") || "—", grade, surfaceState, summary]));
		appendEvidence(evidence, entry, target);
		appendSurfaces(surfaces, entry, target);
		link(overview, overviewStart, evidence, evidenceStart, "查看详情 →");
		link(evidence, evidenceStart, surfaces, surfaceStart, "查看攻击面 →");
		for (let row = surfaceStart; row < surfaces.data.length; row++) link(surfaces, row, evidence, evidenceStart, "返回证据 →");
	}
	overview.data[1] = [banner(
		`目标数：${entries.length}    发现入口：${counts.found}    仅有线索：${counts.clue}    未发现：${counts.not_found}    无法判定：${counts.uncertain}`,
		overview.columns.length, "note",
	)];

	const sheets = [overview, evidence, surfaces, guide];
	if (issues.length) {
		const skipped = table("跳过与失败", "这些输入没有可交付的识别结果，不计入资产总览。",
			["行号", "输入地址", "状态", "原因"], [9, 44, 12, 64]);
		for (const issue of issues) skipped.data.push(textRow(issue));
		sheets.push(skipped);
	}
	return writeXlsxFile(sheets, {
		features: [{ files: { transform: { [SHEET_XML]: { transform(xml, _options, { sheetIndex }) {
			const { data, columns, links } = sheets[sheetIndex];
			if (data.length > HEADER_ROW + 1) {
				const ref = `A${HEADER_ROW + 1}:${getCellAddress(data.length - 1, columns.length - 1)}`;
				xml = insertElementMarkupAccordingToOrderOfSiblings(xml, SHEET_XML, "worksheet", getSelfClosingTagMarkup("autoFilter", { ref }));
			}
			return links.length
				? insertElementMarkupAccordingToOrderOfSiblings(xml, SHEET_XML, "worksheet", `<hyperlinks>${links.join("")}</hyperlinks>`)
				: xml;
		} } } } }],
	}).toBuffer();
}

function appendEvidence(sheet: Table, { result, page }: EntryReport, target: readonly string[]): void {
	const source = page && `${page.observation.sourceUrl}\n${page.observation.observedAt}\n${page.observation.method === "rendered" ? "隔离渲染" : "静态提取"}`;
	const unassessed = result.attackSurface.unassessed.length ? `未评估：${result.attackSurface.unassessed.join("、")}` : "已列证据涉及全部评估维度（不代表已验证）。";
	const scope = [result.coverageNote, ...(result.presentation?.notes ?? []), result.attackSurface.scope, unassessed].join("\n");
	if (page?.findings.length) {
		for (const { finding, refs } of page.findings) {
			sheet.data.push(textRow([...target, finding.type, finding.kind === "explicit" ? "明确" : "线索",
				finding.evidenceIds.join("、"), source ?? "—", refs.map(evidenceLine).join("\n"), finding.reason, scope]));
		}
	} else {
		sheet.data.push(textRow([...target, "—", "—", "—", source ?? "—", "—",
			result.presentation?.summary ?? VERDICTS[result.verdict], scope]));
	}
}

function appendSurfaces(sheet: Table, { result }: EntryReport, target: readonly string[]): void {
	const report = result.attackSurface;
	const byId = new Map(report.evidence.map((entry) => [entry.id, entry]));
	if (!report.surfaces.length) {
		const state = result.coverage === "no_evidence" ? "未评估" : "未列条目";
		const unassessed = report.unassessed.length ? `未评估维度：${report.unassessed.join("、")}` : "未列攻击面条目；不代表无风险。";
		sheet.data.push(textRow([...target, "—", "—", "—", "—", state, "—", "—", "—", "—", "—", "—", "—", "—", "—",
			report.scope, unassessed, "—", "—"]));
		return;
	}
	for (const surface of report.surfaces) {
		const rows = surface.details.length ? surface.details : [undefined];
		for (const detail of rows) {
			const ids = detail ? detail.evidenceIds : surface.evidenceIds;
			const evidence = ids.flatMap((id) => byId.get(id) ?? []);
			const operations = Array.from(new Set(evidence.map((entry) => entry.operation)));
			const excerpts = evidence.flatMap((entry) => entry.excerpt ? [entry.excerpt] : []);
			const sources = evidence.map((entry) => `${entry.id} · ${entry.label}\n${entry.source}\n${entry.recordedAt}`);
			const requests = evidence.flatMap((entry) => entry.request ? [`${evidence.length > 1 ? `${entry.id} · ` : ""}${entry.request}`] : []);
			const responses = evidence.flatMap((entry) => entry.response ? [`${evidence.length > 1 ? `${entry.id} · ` : ""}${entry.response}`] : []);
			const missing = detail ? "未提供" : "—";
			sheet.data.push(textRow([
				...target, surface.id, surface.category, surface.object, surface.owner, surface.status,
				detail?.id ?? "—", detail?.title ?? "—", detail?.status ?? surface.status,
				operations.join("\n") || "—", ids.join("、"), sources.join("\n\n") || "—",
				requests.join("\n\n") || missing, responses.join("\n\n") || missing,
				detail ? [detail.fact, ...excerpts.map((excerpt) => `证据摘录：${excerpt}`)].join("\n")
					: [surface.summary, ...excerpts].join("\n"),
				detail?.limit ?? report.scope,
				detail?.recommendation ?? "—", detail?.acceptance ?? "—",
			]));
		}
	}
}

function evidenceLine(entry: EvidenceEntry): string {
	const location = entry.kind === "link" && entry.scope === "external" ? "第三方外链，未访问" : EVIDENCE_LABELS[entry.kind];
	return `${entry.id} · ${REGIONS[entry.region]}／${location} · ${entry.text}`;
}

type Table = {
	sheet: string;
	data: Row[];
	columns: { width: number }[];
	links: string[];
	showGridLines: boolean;
	stickyRowsCount: number;
};

function table(sheet: string, intro: string, headers: readonly string[], widths: readonly number[]): Table {
	const data: Row[] = [
		[banner(sheet, headers.length, "title")],
		intro ? [banner(intro, headers.length, "note")] : [],
		headers.map(heading),
	];
	return {
		sheet, data, columns: widths.map((width) => ({ width })), links: [],
		showGridLines: false, stickyRowsCount: HEADER_ROW + 1,
	};
}

function link(from: Table, row: number, to: Table, targetRow: number, label: string): void {
	const column = from.columns.length - 1;
	from.data[row][column] = {
		value: label, type: String, textColor: "#174F93", textDecoration: { underline: true }, alignVertical: "top",
	};
	from.links.push(getSelfClosingTagMarkup("hyperlink", {
		ref: getCellAddress(row, column),
		location: `'${to.sheet}'!A${targetRow + 1}`,
	}));
}

function heading(value: string): CellObject {
	return { value, type: String, backgroundColor: "#254665", textColor: "#FFFFFF", fontWeight: "bold", wrap: true, height: 26 };
}

function banner(value: string, columnSpan: number, kind: "title" | "note"): CellObject {
	const title = kind === "title";
	return {
		value, type: String, columnSpan, wrap: true, height: title ? 30 : 24,
		backgroundColor: title ? "#17324C" : "#E8F1F7", textColor: title ? "#FFFFFF" : "#17324C",
		fontSize: title ? 16 : 11, fontWeight: "bold",
	};
}

function textRow(values: readonly string[]): Row {
	return values.map<CellObject>((value) => ({
		value: value.length > 32_767 ? `${value.slice(0, 32_700)}\n（摘录已截断）` : value,
		type: String, wrap: true, alignVertical: "top",
	}));
}
