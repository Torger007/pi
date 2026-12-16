import assert from "node:assert/strict";
import { test } from "node:test";
import { inflateRawSync } from "node:zlib";
import type { EntryFindings, Observation } from "../src/entry-contract.ts";
import { assembleEntryResult, assembleObservedReport } from "../src/entry-result.ts";
import { reportWorkbook } from "../src/entry-workbook.ts";

function zipMember(bytes: Buffer, name: string): string {
	const end = bytes.lastIndexOf(Buffer.from([0x50, 0x4b, 5, 6]));
	assert.ok(end >= 0, "XLSX must have a ZIP central directory");
	const count = bytes.readUInt16LE(end + 10);
	let offset = bytes.readUInt32LE(end + 16);
	for (let index = 0; index < count; index++) {
		assert.equal(bytes.readUInt32LE(offset), 0x02014b50);
		const nameLength = bytes.readUInt16LE(offset + 28);
		const extraLength = bytes.readUInt16LE(offset + 30);
		const commentLength = bytes.readUInt16LE(offset + 32);
		if (bytes.toString("utf8", offset + 46, offset + 46 + nameLength) === name) {
			const local = bytes.readUInt32LE(offset + 42);
			assert.equal(bytes.readUInt32LE(local), 0x04034b50);
			const start = local + 30 + bytes.readUInt16LE(local + 26) + bytes.readUInt16LE(local + 28);
			const compressed = bytes.subarray(start, start + bytes.readUInt32LE(offset + 20));
			const method = bytes.readUInt16LE(offset + 10);
			if (method === 0) return compressed.toString("utf8");
			assert.equal(method, 8);
			return inflateRawSync(compressed).toString("utf8");
		}
		offset += 46 + nameLength + extraLength + commentLength;
	}
	assert.fail(`Missing workbook member: ${name}`);
}

function sheetNames(bytes: Buffer): string[] {
	return Array.from(zipMember(bytes, "xl/workbook.xml").matchAll(/<sheet\b[^>]*\bname="([^"]+)"/gu), (match) => match[1]);
}

function sharedStrings(bytes: Buffer): string[] {
	return Array.from(zipMember(bytes, "xl/sharedStrings.xml").matchAll(/<si>\s*<t\b[^>]*>([\s\S]*?)<\/t>\s*<\/si>/gu), (match) => match[1]);
}

function textRows(bytes: Buffer, sheetNumber: number, strings: readonly string[]): string[][] {
	const sheet = zipMember(bytes, `xl/worksheets/sheet${sheetNumber}.xml`);
	assert.doesNotMatch(sheet, /<f\b|<hyperlink\b[^>]*\br:id=/u);
	return Array.from(sheet.matchAll(/<row\b[^>]*>([\s\S]*?)<\/row>/gu), (match) =>
		Array.from(match[1].matchAll(/<c\b([^>]*)>\s*<v>(\d+)<\/v>\s*<\/c>/gu), (cell) => {
			assert.match(cell[1], /\bt="s"/u);
			return strings[Number(cell[2])];
		}),
	);
}

const url = "https://report.example:8443/assistant";
const sourceUrl = "https://evidence.example/";
const observedAt = "2026-12-01T12:00:00Z";
const directPage = {
	kind: "observed", url, sourceUrl, observedAt, method: "rendered", coverage: "partial", note: "仅观察已加载内容。",
	evidence: [
		{ id: "E1", kind: "control", control: "text_input", region: "main", text: "=1+1" },
		{ id: "E2", kind: "text", region: "main", text: "向 AI 助手提问，可添加附件或授权调用工具。" },
		{ id: "E3", kind: "declaration", region: "main", text: "本服务提供 MCP 入口。" },
		{ id: "E4", kind: "resource", region: "other", text: "页面关联资源声明了另一处 AI 组件。" },
		{ id: "E5", kind: "control", control: "button", region: "customer_service", text: "在线客服" },
	],
} satisfies Observation;

function report(page: typeof directPage, findings: EntryFindings["findings"]) {
	const candidates = { findings };
	return assembleObservedReport(assembleEntryResult(page.url, page, candidates), page, candidates);
}

function jumpLocations(bytes: Buffer, sheet: number): string[][] {
	const xml = zipMember(bytes, `xl/worksheets/sheet${sheet}.xml`);
	return Array.from(xml.matchAll(/<hyperlink ref="([^"]+)" location="([^"]+)"/gu), ([, ref, location]) => [ref, location.replaceAll("&apos;", "'")]);
}

test("the same report connects an overview to its evidence and to defensive reviews without verified risk ratings", async () => {
	const entry = report(directPage, [
		{ type: "T1", kind: "explicit", evidenceIds: ["E1", "E2"], reason: "主体可见输入框和 AI 用途说明。",
			declaredSurfaces: [{ category: "attachment", evidenceId: "E2" }, { category: "tool_access", evidenceId: "E2" }] },
		{ type: "T5", kind: "explicit", evidenceIds: ["E3"], reason: "页面提供自身协议入口的声明。" },
		{ type: "T6", kind: "clue", evidenceIds: ["E4"], reason: "组件线索不等于入口。" },
	]);
	const book = await reportWorkbook([entry]);
	const strings = sharedStrings(book);
	assert.deepEqual(sheetNames(book), ["资产总览", "详情-判断证据", "详情-攻击面分析", "类型与评估说明"]);
	const overview = textRows(book, 1, strings);
	assert.match(overview[1][0], /发现入口：1.*仅有线索：0.*无法判定：0/u);
	const [asset] = overview.slice(3);
	assert.deepEqual(asset.slice(0, 6), ["1", url, "发现入口", "T1+T5", "明确", "已列条目"]);
	assert.match(asset[6], /仅取得部分页面证据/u);
	assert.deepEqual(jumpLocations(book, 1), [["H4", "'详情-判断证据'!A4"]]);
	assert.deepEqual(jumpLocations(book, 2), [["J4", "'详情-攻击面分析'!A4"]]);
	assert.deepEqual(jumpLocations(book, 3), [
		["T4", "'详情-判断证据'!A4"], ["T5", "'详情-判断证据'!A4"],
		["T6", "'详情-判断证据'!A4"], ["T7", "'详情-判断证据'!A4"],
	]);
	assert.match(zipMember(book, "xl/worksheets/sheet1.xml"), /<autoFilter ref="A3:H4"/u);

	const findings = textRows(book, 2, strings).slice(3);
	assert.deepEqual(findings.map((row) => row.slice(2, 5)), [
		["T1", "明确", "E1、E2"], ["T5", "明确", "E3"], ["T6", "线索", "E4"],
	]);
	assert.ok(findings[0][5].includes(observedAt));
	assert.ok(findings[0][5].startsWith(sourceUrl));
	assert.match(findings[0][6], /E1 · 主体／控件 · =1\+1/u);
	assert.equal(findings[0][7], "主体可见输入框和 AI 用途说明。");
	assert.match(findings[0][8], /未评估：/u);

	const reviews = textRows(book, 3, strings).slice(3);
	assert.deepEqual(reviews.map((row) => [row[2], row[3], row[6]]), [
		["S1", "对话与记忆", "关联来源，不计入本资产直接面"],
		["S2", "文件与执行隔离", "关联来源，不计入本资产直接面"],
		["S3", "工具与人工确认", "关联来源，不计入本资产直接面"],
		["S4", "外部集成", "关联来源，不计入本资产直接面"],
	]);
	assert.deepEqual(reviews.map((row) => [row[7], row[11]]), [["—", "E1"], ["—", "E2"], ["—", "E2"], ["—", "E3"]]);
	assert.match(reviews[0][4], /文本输入.*=1\+1/u);
	assert.match(reviews[0][15], /=1\+1/u);
	assert.match(reviews[1][12], /依据 · 可见页面证据/u);
	assert.match(reviews[3][12], /依据 · 页面声明/u);
	textRows(book, 4, strings);
});

test("batch distinguishes a clue, a checked absence, and missing evidence and keeps each row's jump", async () => {
	const clue = report(directPage, [
		{ type: "T6", kind: "clue", evidenceIds: ["E4"], reason: "只有资源线索。" },
		{ type: "T4", kind: "clue", evidenceIds: ["E5"], reason: "客服入口的 AI 属性不明。" },
	]);
	const negativeUrl = "https://report.example/plain";
	const checkedPage = { ...directPage, url: negativeUrl, coverage: "checked" } as const;
	const checkedResult = assembleEntryResult(negativeUrl, checkedPage, { findings: [] });
	const checked = assembleObservedReport(checkedResult, checkedPage, { findings: [] });
	const unavailableUrl = "https://report.example/unavailable";
	const noPage = { result: assembleEntryResult(unavailableUrl, {
		kind: "unavailable", url: unavailableUrl, reason: "主页面返回 HTTP 403。",
	}) };
	const book = await reportWorkbook([clue, checked, noPage], [
		["6", "=9+9", "跳过", "地址无效"],
		["8", "https://report.example/failed", "失败", "模型连接失败。"],
	]);
	const strings = sharedStrings(book);
	assert.deepEqual(sheetNames(book), ["资产总览", "详情-判断证据", "详情-攻击面分析", "类型与评估说明", "跳过与失败"]);
	const overview = textRows(book, 1, strings);
	assert.match(overview[1][0], /仅有线索：1.*未发现：1.*无法判定：1/u);
	assert.deepEqual(overview.slice(3).map((row) => row.slice(1, 6)), [
		[url, "仅有线索", "T4+T6", "线索", "未列条目"],
		[negativeUrl, "未发现", "—", "—", "未列条目"],
		[unavailableUrl, "无法判定", "—", "—", "未评估"],
	]);
	assert.match(overview[5][6], /HTTP 403/u);
	assert.deepEqual(jumpLocations(book, 1), [
		["H4", "'详情-判断证据'!A4"], ["H5", "'详情-判断证据'!A6"], ["H6", "'详情-判断证据'!A7"],
	]);
	assert.deepEqual(textRows(book, 3, strings).slice(3).map((row) => row[6]), ["未列条目", "未列条目", "未评估"]);
	assert.deepEqual(jumpLocations(book, 3), [
		["T4", "'详情-判断证据'!A4"], ["T5", "'详情-判断证据'!A6"], ["T6", "'详情-判断证据'!A7"],
	]);
	assert.deepEqual(textRows(book, 5, strings).slice(3), [
		["6", "=9+9", "跳过", "地址无效"],
		["8", "https://report.example/failed", "失败", "模型连接失败。"],
	]);
});

test("nests risk details under their attack surface and shows main-page request and response metadata", async () => {
	const sameUrl = "https://report.example:8443/assistant";
	const page: Observation = {
		kind: "observed", url: sameUrl, sourceUrl: sameUrl, observedAt, method: "static", coverage: "checked",
		note: "仅查看指定页面，未交互。",
		evidence: [
			{ id: "E1", kind: "control", control: "text_input", region: "main", group: "G1", text: "=1+1" },
			{ id: "E2", kind: "control", control: "file_input", region: "main", group: "G1", text: "上传附件" },
		],
		transactions: [{
			hop: 1, origin: "https://report.example:8443", path: "/assistant", recordedAt: observedAt, method: "GET",
			accept: "text/html", acceptEncoding: "identity",
			outcome: {
				kind: "received", status: 200, protocol: "1.1", contentType: "text/html", serverVersion: "2.0.1",
				headers: ["Content-Type", "Server"], body: "omitted",
			},
		}],
	};
	const candidates: EntryFindings = {
		findings: [{ type: "T1", kind: "explicit", evidenceIds: ["E1", "E2"], reason: "主区可见对话与附件控件。" }],
	};
	const result = assembleEntryResult(sameUrl, page, candidates);
	const entry = assembleObservedReport(result, page, candidates);
	const book = await reportWorkbook([entry]);
	const strings = sharedStrings(book);
	const rows = textRows(book, 3, strings).slice(3);
	assert.equal(rows.length, 5);
	assert.deepEqual(rows.map((row) => [row[2], row[7], row[9]]), [
		["S1", "R1", "待复核"],
		["S2", "R2", "待复核"],
		["S2", "R3", "待复核"],
		["S3", "R4", "已观察到版本暴露"],
		["S3", "R5", "待复核"],
	]);
	const version = rows[3];
	assert.equal(version[8], "组件版本可见");
	assert.match(version[10], /第 1 跳读取主页面/u);
	assert.equal(version[11], "E3");
	assert.match(version[12], /实测 · 本次主页面读取[\s\S]*2026-12-01T12:00:00Z/u);
	assert.match(version[13], /^GET \/assistant\nHost: report\.example:8443/u);
	assert.match(version[14], /HTTP\/1\.1 200[\s\S]*Content-Type: text\/html[\s\S]*Server: \[组件名未保留\]\/2\.0\.1[\s\S]*已读取正文；未留存原文/u);
	assert.match(version[15], /Server 头包含精确组件版本/u);
	assert.match(version[18], /公开响应不返回精确版本/u);
	assert.match(rows[4][14], /HTTP\/1\.1 200/u);
	assert.match(rows[4][15], /未出现 Strict-Transport-Security、Content-Security-Policy/u);
	assert.equal(rows[0][12], "E1 · 依据 · 可见页面证据\nhttps://report.example:8443/assistant\n2026-12-01T12:00:00Z");
	assert.match(rows[0][15], /可见文本输入控件，未提交内容。\n证据摘录：=1\+1/u);
	assert.equal(rows[0][13], "未提供");
	assert.equal(rows[0][14], "未提供");
	assert.deepEqual(jumpLocations(book, 3), rows.map((_, index) => [`T${index + 4}`, "'详情-判断证据'!A4"]));
	const findings = textRows(book, 2, strings).slice(3);
	assert.match(findings[0][8], /未评估：身份与对象权限、工具与人工确认、外部集成、分享与报告/u);
	const guide = textRows(book, 4, strings);
	for (const label of ["实测", "依据"]) assert.ok(guide.some((row) => row[0] === label), label);
	assert.ok(!guide.some((row) => row[0] === "还原"));
});
