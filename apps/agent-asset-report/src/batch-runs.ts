import { randomUUID } from "node:crypto";
import { readFile, rename, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { type Static, Type } from "typebox";
import { Check } from "typebox/value";
import { HttpError, isRecord, UUID_PATTERN } from "./contract.ts";
import { ResultSchema } from "./entry-contract.ts";
import type { EntryReport } from "./entry-result.ts";
import { publicDocumentUrl } from "./public-document.ts";
import type { ReportRuns, RunSession } from "./run.ts";

const MAX_ROWS = 100;
const MAX_CELL_LENGTH = 32_767;
const INTERRUPTED = "批次中断，未完成本行识别。";

const id = Type.String({ pattern: `^${UUID_PATTERN}$` });
const inputRow = { line: Type.Integer({ minimum: 1, maximum: MAX_ROWS }), input: Type.String({ maxLength: MAX_CELL_LENGTH }) };
const targetRow = { ...inputRow, url: ResultSchema.properties.row.items[0] };
const summary = Type.Object({
	verdict: ResultSchema.properties.verdict,
	coverage: ResultSchema.properties.coverage,
	mark: ResultSchema.properties.row.items[1],
	summary: Type.Optional(Type.String()),
});
const rowSchema = Type.Union([
	Type.Object({ ...inputRow, status: Type.Literal("skipped"), error: Type.String() }),
	Type.Object({ ...targetRow, status: Type.Literal("queued") }),
	Type.Object({ ...targetRow, status: Type.Literal("running") }),
	Type.Object({ ...targetRow, status: Type.Literal("failed"), error: Type.String() }),
	Type.Object({ ...targetRow, status: Type.Literal("completed"), runId: id, result: summary }),
]);
const batchSchema = Type.Object({
	id,
	status: Type.Union([Type.Literal("running"), Type.Literal("completed")]),
	rows: Type.Array(rowSchema, { maxItems: MAX_ROWS }),
});

export type BatchView = Static<typeof batchSchema>;
export type BatchIssue = readonly [line: string, input: string, status: "跳过" | "失败", reason: string];

type BatchRow = BatchView["rows"][number];
type QueuedRow = Extract<BatchRow, { status: "queued" }>;
type SettledRow = Extract<BatchRow, { status: "completed" | "failed" }>;
type PreviewRow =
	| { status: "empty" }
	| { status: "invalid"; error: string }
	| { status: "duplicate"; firstLine: number }
	| { status: "ready"; url: string };

/** Checks the list at the request boundary without resolving or visiting any address. */
export function previewBatch(input: unknown): { rows: PreviewRow[] } {
	return { rows: checkBatch(input).rows };
}

/** Serializes a confirmed list through the regular single-page worker. */
export class BatchRuns {
	readonly #root: string;
	readonly #runs: ReportRuns;
	#active?: BatchView;

	constructor(root: string, runs: ReportRuns) {
		this.#root = root;
		this.#runs = runs;
	}

	async start(input: unknown): Promise<BatchView> {
		const { addresses, rows: checked } = checkBatch(input);
		const rows: BatchRow[] = [];
		let queued = 0;
		for (const [index, row] of checked.entries()) {
			if (row.status === "empty") continue;
			const entry = { line: index + 1, input: addresses[index] };
			if (row.status === "ready") {
				rows.push({ ...entry, status: "queued", url: row.url });
				queued++;
			} else {
				rows.push({ ...entry, status: "skipped", error: row.status === "invalid" ? row.error : `与第 ${row.firstLine} 行重复。` });
			}
		}
		if (queued === 0) throw new HttpError(400, "批量清单里没有可提交的地址。");
		const session = await this.#runs.reserve();
		const batch: BatchView = { id: randomUUID(), status: "running", rows };
		try {
			await this.#save(batch);
		} catch (error) {
			session.release();
			throw error;
		}
		this.#active = batch;
		void this.#execute(batch, session).catch(() => {
			console.error("无法持久化批量识别任务状态。");
		}).finally(() => {
			this.#active = undefined;
			session.release();
		});
		return batch;
	}

	async view(id: string): Promise<BatchView> {
		if (this.#active?.id === id) return this.#active;
		let raw: string;
		try {
			raw = await readFile(join(this.#root, `${id}.json`), "utf8");
		} catch (error) {
			if (isRecord(error) && error.code === "ENOENT") throw new HttpError(404, "找不到该批量识别任务。");
			throw error;
		}
		const saved: unknown = JSON.parse(raw);
		if (!Check(batchSchema, saved) || saved.id !== id) throw new Error("Invalid persisted batch state");
		return saved.status === "completed" ? saved : interrupt(saved);
	}

	async report(id: string): Promise<{ entries: EntryReport[]; issues: BatchIssue[] }> {
		const batch = await this.view(id);
		if (batch.status === "running") throw new HttpError(409, "批次仍在运行。");
		const entries: EntryReport[] = [];
		const issues: BatchIssue[] = [];
		for (const row of batch.rows) {
			switch (row.status) {
				case "skipped":
					issues.push([String(row.line), row.input, "跳过", row.error]);
					break;
				case "failed":
					issues.push([String(row.line), row.input, "失败", row.error]);
					break;
				case "completed": {
					let reason = "无法读取本次识别结果。";
					try {
						const run = await this.#runs.view(row.runId);
						if (run.status === "completed") {
							entries.push(await this.#runs.report(run));
							break;
						}
						if (run.status === "failed") reason = run.error;
					} catch (error) {
						if (!(error instanceof HttpError) || error.status !== 404) throw error;
						reason = error.message;
					}
					issues.push([String(row.line), row.input, "失败", reason]);
					break;
				}
			}
		}
		return { entries, issues };
	}

	async #execute(batch: BatchView, session: RunSession): Promise<void> {
		for (const [index, row] of batch.rows.entries()) {
			if (session.signal.aborted) break;
			if (row.status !== "queued") continue;
			batch.rows[index] = { ...row, status: "running" };
			batch.rows[index] = await executeRow(row, session);
			// Checkpoint the finished row before beginning any more network work.
			await this.#save(batch);
		}
		await this.#save(session.signal.aborted ? interrupt(batch) : { ...batch, status: "completed" });
	}

	async #save(batch: BatchView): Promise<void> {
		const path = join(this.#root, `${batch.id}.json`);
		const temporary = `${path}.next`;
		await writeFile(temporary, JSON.stringify(batch), { mode: 0o600 });
		await rename(temporary, path);
	}
}

function checkBatch(input: unknown): { addresses: string[]; rows: PreviewRow[] } {
	if (!isRecord(input) || !Array.isArray(input.addresses)) throw new HttpError(400, "请提供待识别的地址清单。");
	const addresses: unknown[] = input.addresses;
	if (addresses.length > MAX_ROWS) throw new HttpError(413, `每批最多 ${MAX_ROWS} 行。`);
	if (!addresses.every((address): address is string => typeof address === "string")) {
		throw new HttpError(400, "清单中每行都应为地址文本。");
	}
	const seen = new Map<string, number>();
	const rows = addresses.map<PreviewRow>((address, index) => {
		if (address.length > MAX_CELL_LENGTH) throw new HttpError(413, `第 ${index + 1} 行过长，无法在 Excel 中完整记录。`);
		if (!address.trim()) return { status: "empty" };
		try {
			const url = publicDocumentUrl(address).href;
			const firstLine = seen.get(url);
			if (firstLine !== undefined) return { status: "duplicate", firstLine };
			seen.set(url, index + 1);
			return { status: "ready", url };
		} catch (error) {
			if (!(error instanceof HttpError)) throw error;
			return { status: "invalid", error: error.message };
		}
	});
	return { addresses, rows };
}

async function executeRow(row: QueuedRow, session: RunSession): Promise<SettledRow> {
	try {
		const { done } = await session.start(row.url);
		const run = await done;
		if (run.status === "failed") return { ...row, status: "failed", error: run.error };
		const { verdict, coverage, row: [, mark], presentation } = run.result;
		return { ...row, status: "completed", runId: run.id, result: { verdict, coverage, mark, summary: presentation?.summary } };
	} catch {
		return { ...row, status: "failed", error: "无法创建识别任务或保存结果。" };
	}
}

function interrupt(batch: BatchView): BatchView {
	return {
		...batch,
		status: "completed",
		rows: batch.rows.map((row) => row.status === "queued" || row.status === "running"
			? { ...row, status: "failed", error: INTERRUPTED }
			: row),
	};
}
