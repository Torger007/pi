import { defineTool, type ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Type } from "typebox";
import { DestinationPolicyError, DocumentBodyReadError, DocumentReadError, MAX_ARTIFACT_BYTES, TOOL_POLICY_RECEIPT } from "./contract.ts";
import { FINDINGS_FILE, OBSERVATION_FILE, type Observation } from "./entry-contract.ts";
import { publicDocumentUrl, readPublicDocument } from "./public-document.ts";
import type { PageTransaction } from "./surface-contract.ts";

const readParameters = Type.Object({}, { additionalProperties: false });
const writeParameters = Type.Object({ path: Type.Literal(FINDINGS_FILE), content: Type.String() }, { additionalProperties: false });
type RecordedPage = { kind: Observation["kind"]; text: string };

/** Enable only the fixed page reader and the current task's candidate writer. */
export default function reportToolPolicy(pi: ExtensionAPI): void {
	const input = process.env.PI_ASSET_JOB_URL;
	if (!input) throw new Error("Missing authorized report URL");
	const target = publicDocumentUrl(input);
	const directory = process.cwd();
	let observation: Promise<RecordedPage> | undefined;

	pi.registerTool(defineTool<typeof readParameters>({
		name: "read_public_page",
		label: "读取授权页面",
		description: "从已授权的起始地址读取主页面，自动跟随通过公网检查的 HTTP 301、302、307、308，返回最终页面的证据或取证状态。不接受参数，不与页面交互。",
		parameters: readParameters,
		async execute(_id, _params, signal) {
			const result = await (observation ??= recordPage(target, directory, signal));
			return { content: [{ type: "text", text: result.text }], details: {} };
		},
	}));
	pi.registerTool(defineTool<typeof writeParameters>({
		name: "write",
		label: "保存入口识别候选",
		description: "有可用页面证据时，只保存本任务的 entry-findings.json。",
		parameters: writeParameters,
		async execute(_id, params) {
			if ((await observation)?.kind !== "observed") throw new Error("未取得页面证据，不能保存分类候选。");
			if (Buffer.byteLength(params.content) > MAX_ARTIFACT_BYTES) throw new Error("分类候选超出 512 KiB。");
			await writeFile(join(directory, FINDINGS_FILE), params.content, { mode: 0o600, flag: "wx" });
			return { content: [{ type: "text", text: `已保存 ${FINDINGS_FILE}` }], details: {} };
		},
	}));

	// Built-ins are disabled; only these two app definitions may reach the model.
	pi.on("session_start", async () => {
		pi.setActiveTools(["read_public_page", "write"]);
		const active = pi.getActiveTools();
		if (active.length !== 2 || !active.includes("read_public_page") || !active.includes("write")) {
			throw new Error("Report tool policy was not applied");
		}
		await writeFile(join(directory, TOOL_POLICY_RECEIPT), "", { mode: 0o600 });
	});
}

async function recordPage(target: URL, directory: string, signal: AbortSignal | undefined): Promise<RecordedPage> {
	const transactions: PageTransaction[] = [];
	let outcome: Observation;
	try {
		outcome = { kind: "observed", url: target.href, ...(await readPublicDocument(target, signal, transactions)) };
	} catch (error) {
		const kind = error instanceof DestinationPolicyError ? "denied" : error instanceof DocumentReadError ? "unavailable" : "failed";
		outcome = {
			kind,
			url: target.href,
			reason: error instanceof DocumentReadError ? error.message : "读取页面证据时发生内部错误。",
		};
		// Redirect failures retain the body error as their cause.
		const bodyError = error instanceof DocumentBodyReadError ? error : error instanceof DocumentReadError ? error.cause : undefined;
		if (bodyError instanceof DocumentBodyReadError) {
			process.send?.({
				kind: "document-body-read-failure",
				targetUrl: target.href,
				reason: outcome.reason,
				...bodyError.diagnostic,
			}, () => {});
		}
	}
	const text = JSON.stringify(outcome);
	try {
		const record = transactions.length ? JSON.stringify({ ...outcome, transactions }) : text;
		await writeFile(join(directory, OBSERVATION_FILE), record, { mode: 0o600, flag: "wx" });
	} catch {
		// The parent must distinguish an unrecordable attempt from a tool that was never called.
		process.exitCode = 1;
		throw new Error("无法保存页面取证记录。");
	}
	return { kind: outcome.kind, text };
}
