import { type ChildProcessByStdio, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { access, mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { Readable, Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import { HttpError, isRecord, MAX_ARTIFACT_BYTES, TOOL_POLICY_RECEIPT } from "./contract.ts";
import { type EntryResult, FINDINGS_FILE, FindingsSchema, OBSERVATION_FILE, ObservationSchema, RESULT_FILE, ResultSchema } from "./entry-contract.ts";
import { readEntryFile } from "./entry-files.ts";
import { assembleEntryResult, assembleObservedReport, type EntryReport, EntryResultError } from "./entry-result.ts";
import type { ModelConfig, ModelSelection } from "./model-config.ts";
import { authorizeDocument } from "./public-document.ts";

const SOURCE_RESOLVER = new URL("../../../packages/coding-agent/src/experimental/source-resolver.ts", import.meta.url);
const PI_ENTRY = fileURLToPath(new URL("../../../packages/coding-agent/src/cli.ts", import.meta.url));
const TOOLS = fileURLToPath(new URL("./job-tools.ts", import.meta.url));
const PROMPT = new URL("./entry-detection.prompt.md", import.meta.url);
const TIME_LIMIT_MS = 6 * 60 * 1000;
const RUN_METADATA = ".run.json";

type RunIdentity = { id: string; url: string };
type RunningRun = RunIdentity & { status: "running" };
type FailedRun = RunIdentity & { status: "failed"; error: string };
type RunState = RunningRun | FailedRun | (RunIdentity & { status: "completed" });

type FinishedRun = FailedRun | (RunIdentity & { status: "completed"; result: EntryResult });
type Reservation = { id?: string; controller: AbortController };

export type RunView = RunningRun | FinishedRun;

/** Holds the only execution slot, including between a batch's individual runs. */
export type RunSession = {
	signal: AbortSignal;
	start(url: string): Promise<{ run: RunningRun; done: Promise<FinishedRun> }>;
	release(): void;
};

export class ReportRuns {
	readonly #root: string;
	readonly #agentDir: string;
	readonly #models: ModelConfig;
	readonly #approved: ReadonlySet<string>;
	#active?: Reservation;

	constructor(root: string, agentDir: string, models: ModelConfig, approved: ReadonlySet<string>) {
		this.#root = root;
		this.#agentDir = agentDir;
		this.#models = models;
		this.#approved = approved;
	}

	get busy(): boolean {
		return this.#active !== undefined;
	}

	stop(): void {
		this.#active?.controller.abort();
	}

	async start(input: unknown): Promise<RunView> {
		if (!isRecord(input) || typeof input.url !== "string") throw new HttpError(400, "请输入公网 IPv4 或网页地址。");
		const url = authorizeDocument(input.url, this.#approved);
		const session = await this.reserve();
		try {
			const { run, done } = await session.start(url.href);
			void done.catch(() => { console.error("无法持久化分析任务状态。"); }).finally(session.release);
			return run;
		} catch (error) {
			session.release();
			throw error;
		}
	}

	/** Reserves the worker and current model for starts authorized by the caller. */
	async reserve(): Promise<RunSession> {
		if (this.busy || this.#models.busy) throw new HttpError(409, "请等待当前分析或配置操作结束。");
		const active: Reservation = { controller: new AbortController() };
		this.#active = active;
		try {
			const selection = await this.#models.current();
			if (!selection) throw new HttpError(409, "请先在「配置」中选择可用模型。");
			return {
				signal: active.controller.signal,
				start: (url) => this.#launch(url, selection, active),
				release: () => { this.#active = undefined; },
			};
		} catch (error) {
			this.#active = undefined;
			throw error;
		}
	}

	async view(id: string): Promise<RunView> {
		const directory = join(this.#root, id);
		const run = await readState(directory);
		if (run.status === "running" && this.#active?.id !== id) {
			return { ...run, status: "failed", error: "任务中断，未生成可交付结果。" };
		}
		if (run.status !== "completed") return run;
		const result = await readEntryFile(directory, RESULT_FILE, ResultSchema);
		if (result.kind !== "present" || result.value.row[0] !== run.url) {
			return { ...run, status: "failed", error: "无法读取本次识别结果。" };
		}
		return { ...run, result: result.value };
	}

	async report(run: Extract<FinishedRun, { status: "completed" }>): Promise<EntryReport> {
		if (run.result.coverage === "no_evidence") return { result: run.result };
		try {
			const { page, candidates } = await readEvidence(join(this.#root, run.id));
			return assembleObservedReport(run.result, page, candidates);
		} catch (error) {
			if (error instanceof EntryResultError) throw new HttpError(404, error.message);
			throw error;
		}
	}

	async #launch(url: string, selection: ModelSelection, active: Reservation): Promise<{ run: RunningRun; done: Promise<FinishedRun> }> {
		const signal = active.controller.signal;
		signal.throwIfAborted();
		const id = randomUUID();
		const directory = join(this.#root, id);
		await mkdir(directory, { mode: 0o700 });
		const run: RunningRun = { id, url, status: "running" };
		await saveState(directory, run);
		active.id = id;
		return { run, done: this.#finish(run, directory, selection, signal) };
	}

	async #finish(run: RunningRun, directory: string, selection: ModelSelection, signal: AbortSignal): Promise<FinishedRun> {
		let result: EntryResult;
		try {
			const prompt = await readFile(PROMPT, "utf8");
			const error = await runPi(this.#agentDir, directory, selection, run.url, prompt, signal);
			if (error) throw new EntryResultError(error);
			if (!(await hasToolPolicy(directory))) throw new EntryResultError("Pi 未能加载本次任务的工具限制。");

			const { page, candidates } = await readEvidence(directory);
			result = assembleEntryResult(run.url, page, candidates);
			await writeFile(join(directory, RESULT_FILE), JSON.stringify(result), { mode: 0o600, flag: "wx" });
		} catch (error) {
			const message = error instanceof EntryResultError ? error.message : "无法执行 Pi 任务或保存识别结果。";
			const failed: FailedRun = { ...run, status: "failed", error: message };
			await saveState(directory, failed);
			return failed;
		}
		const state = { ...run, status: "completed" as const };
		await saveState(directory, state);
		return { ...state, result };
	}
}

async function readEvidence(directory: string) {
	const observation = await readEntryFile(directory, OBSERVATION_FILE, ObservationSchema);
	if (observation.kind === "invalid") throw new EntryResultError("无法读取有效的页面取证记录。");
	const page = observation.kind === "present" ? observation.value : undefined;
	const candidates = page?.kind === "observed" ? await readEntryFile(directory, FINDINGS_FILE, FindingsSchema) : undefined;
	return { page, candidates: candidates?.kind === "present" ? candidates.value : undefined };
}

async function saveState(directory: string, run: RunState): Promise<void> {
	const path = join(directory, RUN_METADATA);
	const temporary = `${path}.next`;
	await writeFile(temporary, JSON.stringify(run), { mode: 0o600 });
	await rename(temporary, path);
}

async function readState(directory: string): Promise<RunState> {
	let raw: string;
	try {
		raw = await readFile(join(directory, RUN_METADATA), "utf8");
	} catch (error) {
		if (isRecord(error) && error.code === "ENOENT") throw new HttpError(404, "找不到该分析任务。");
		throw error;
	}
	const value: unknown = JSON.parse(raw);
	if (!isRecord(value) || typeof value.id !== "string" || typeof value.url !== "string") {
		throw new Error("Invalid persisted run state");
	}
	const { id, url, status, error } = value;
	if (status === "running" || status === "completed") return { id, url, status };
	if (status === "failed" && typeof error === "string") return { id, url, status, error };
	throw new Error("Invalid persisted run state");
}

async function hasToolPolicy(directory: string): Promise<boolean> {
	try {
		await access(join(directory, TOOL_POLICY_RECEIPT));
		return true;
	} catch (error) {
		if (isRecord(error) && error.code === "ENOENT") return false;
		throw error;
	}
}

async function runPi(
	agentDir: string,
	directory: string,
	selection: ModelSelection,
	url: string,
	prompt: string,
	signal: AbortSignal,
): Promise<string | undefined> {
	signal.throwIfAborted();
	// The Node typings infer the two pipes only for a three-entry stdio tuple.
	const child = spawn(process.execPath, [
		"--import", SOURCE_RESOLVER.href, PI_ENTRY,
		"--print", "--no-session", "--offline", "--no-approve", "--no-context-files",
		"--no-builtin-tools", "--no-extensions", "--no-mcp", "--no-skills", "--no-prompt-templates",
		"--extension", TOOLS, "--agent-dir", agentDir,
		"--model", `${selection.provider}/${selection.modelId}`, "--thinking", selection.thinking,
	], {
		cwd: directory,
		env: {
			PATH: process.env.PATH,
			HOME: agentDir,
			USERPROFILE: agentDir,
			LANG: process.env.LANG,
			CHROMIUM_BIN: process.env.CHROMIUM_BIN,
			PI_ASSET_JOB_URL: url,
			PI_ASSET_DOH_URL: process.env.PI_ASSET_DOH_URL,
		},
		// Provider stderr can contain sensitive responses. Only tagged page diagnostics are forwarded over IPC.
		stdio: ["pipe", "pipe", "ignore", "ipc"],
	}) as ChildProcessByStdio<Writable, Readable, null>;
	const { promise, resolve, reject } = Promise.withResolvers<number | null>();
	let size = 0;
	let failure: string | undefined;
	function stop(message: string): void {
		failure ??= message;
		child.kill("SIGKILL");
	}
	const abort = () => stop("任务中断，未生成可交付结果。");
	const timer = setTimeout(() => stop("识别超时，未生成可交付结果。"), TIME_LIMIT_MS).unref();
	signal.addEventListener("abort", abort, { once: true });
	child.stdout.on("data", (chunk: Buffer) => {
		size += chunk.byteLength;
		if (size > MAX_ARTIFACT_BYTES) stop("Pi 输出超过大小限制，未采用任务结果。");
	});
	child.on("message", (message: unknown) => {
		if (isRecord(message) && message.kind === "document-body-read-failure") {
			console.error("主页面读取诊断：%j", message);
		}
	});
	child.once("error", reject);
	child.once("close", resolve);
	// Early CLI errors may close stdin before the prompt is consumed; the exit status is authoritative.
	child.stdin.once("error", () => {});
	child.stdin.end(prompt);
	try {
		const code = await promise;
		return failure ?? (code !== 0 ? "Pi 执行失败，请检查模型配置和连接。" : undefined);
	} finally {
		clearTimeout(timer);
		signal.removeEventListener("abort", abort);
	}
}
