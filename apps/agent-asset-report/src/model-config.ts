import { randomUUID } from "node:crypto";
import { access, chmod, copyFile, link, mkdir, readFile, rename, rm, unlink, writeFile } from "node:fs/promises";
import { isIPv4 } from "node:net";
import { join } from "node:path";
import {
	type AuthEvent,
	type AuthInteraction,
	type AuthPrompt,
	type AuthType,
	getSupportedThinkingLevels,
	type ModelThinkingLevel,
	type Provider,
} from "@earendil-works/pi-ai";
import { MODEL_THINKING_LEVELS } from "@earendil-works/pi-ai/providers/model-schema";
import { CredentialSynchronizationError, ModelRuntime, SettingsManager } from "@earendil-works/pi-coding-agent";
import { HttpError, isRecord } from "./contract.ts";

export interface ModelSelection {
	provider: string;
	modelId: string;
	thinking: ModelThinkingLevel;
}

interface CustomGateway {
	provider: string;
	baseUrl: string;
	modelId: string;
}

export interface ModelConfigView {
	providers: { id: string; name: string; methods: AuthType[]; configured: boolean }[];
	models: { provider: string; id: string; name: string; levels: string[] }[];
	selection?: ModelSelection;
	custom?: CustomGateway;
}

interface LoginPrompt {
	id: string;
	type: AuthPrompt["type"];
	message: string;
	options?: { id: string; label: string; description?: string }[];
}

export interface LoginView {
	id: string;
	state: "pending" | "done" | "failed";
	notice?: string;
	link?: { url: string; code?: string; instructions?: string };
	prompt?: LoginPrompt;
	error?: string;
}

interface LoginSession {
	view: LoginView;
	method: AuthType;
	controller: AbortController;
	expiresAt: number;
	timer?: NodeJS.Timeout;
	refreshing: boolean;
	prompt?: { view: LoginPrompt; answer(value: string): void; cancel(): void };
}

const CUSTOM_PROVIDER = "agent-asset-report-custom";
const AUTH_FILE = "auth.json";
const MODELS_FILE = "models.json";
const SELECTION_FILE = "asset-report-selection.json";
const GATEWAY_FILES = [AUTH_FILE, MODELS_FILE, SELECTION_FILE] as const;
const GATEWAY_STAGE = ".asset-report-gateway-update";
const GATEWAY_PENDING = "pending";
const LOGIN_TIMEOUT_MS = 10 * 60 * 1000;
const REFRESH_TIMEOUT_MS = 12_000;
const TEST_TIMEOUT_MS = 20_000;
const MAX_ANSWER_LENGTH = 16_384;

export class ModelConfig {
	private readonly agentDir: string;
	private readonly runtime: ModelRuntime;
	private readonly settings: SettingsManager;
	private snapshot: ModelConfigView;
	private selected: ModelSelection | undefined;
	private login: LoginSession | undefined;
	private operating = false;
	private recoveryRequired = false;

	private constructor(agentDir: string, runtime: ModelRuntime, selected: ModelSelection | undefined) {
		this.agentDir = agentDir;
		this.runtime = runtime;
		this.settings = SettingsManager.create(agentDir, agentDir, { projectTrusted: false });
		this.selected = selected;
		this.snapshot = this.buildView();
	}

	static async open(agentDir: string): Promise<ModelConfig> {
		await mkdir(agentDir, { recursive: true, mode: 0o700 });
		await recoverGateway(agentDir);
		const runtime = await ModelRuntime.create({
			authPath: join(agentDir, AUTH_FILE),
			modelsPath: join(agentDir, MODELS_FILE),
			allowModelNetwork: false,
			signal: AbortSignal.timeout(REFRESH_TIMEOUT_MS),
		});
		const selection = await readJson(join(agentDir, SELECTION_FILE));
		return new ModelConfig(agentDir, runtime, readSelection(selection));
	}

	get busy(): boolean {
		return this.operating || this.recoveryRequired;
	}

	async view(): Promise<ModelConfigView> {
		return this.snapshot;
	}

	async current(): Promise<ModelSelection | undefined> {
		return this.recoveryRequired ? undefined : this.snapshot.selection;
	}

	async select(input: unknown): Promise<ModelConfigView> {
		this.requireIdle();
		const selection = readSelection(input);
		if (!selection) throw new HttpError(400, "请提供有效的服务商、模型和推理级别。");
		const model = this.snapshot.models.find((entry) => entry.provider === selection.provider && entry.id === selection.modelId);
		if (!model) throw new HttpError(400, "所选模型不可用，请先完成服务商认证。");
		if (!model.levels.includes(selection.thinking)) throw new HttpError(400, "所选模型不支持此推理级别。");
		this.operating = true;
		try {
			await writeSelection(this.agentDir, selection);
			this.selected = selection;
			this.snapshot = { ...this.snapshot, selection };
			return this.snapshot;
		} catch {
			throw new HttpError(500, "无法保存模型选择。");
		} finally {
			this.operating = false;
		}
	}

	async saveCustom(input: unknown): Promise<ModelConfigView> {
		this.requireIdle();
		if (
			!isRecord(input) ||
			typeof input.baseUrl !== "string" ||
			typeof input.modelId !== "string" ||
			(input.apiKey !== undefined && typeof input.apiKey !== "string")
		) {
			throw new HttpError(400, "请提供自定义网关的 Base URL 和模型 ID。");
		}
		const baseUrl = gatewayUrl(input.baseUrl);
		if (!baseUrl) {
			throw new HttpError(400, "Base URL 必须使用 HTTPS（本机回环可用 HTTP），且不能含用户名、密码、查询或片段。");
		}
		const modelId = input.modelId.trim();
		if (!modelId || modelId.length > 256 || /\p{Cc}/u.test(modelId)) throw new HttpError(400, "模型 ID 无效。");
		const selection: ModelSelection = { provider: CUSTOM_PROVIDER, modelId, thinking: "off" };
		const stage = join(this.agentDir, GATEWAY_STAGE);
		this.operating = true;
		try {
			await mkdir(stage, { mode: 0o700 });
			const apiKey = await this.stageGateway(stage, baseUrl, modelId, input.apiKey?.trim());
			await testGateway(stage, modelId, apiKey);
			await writeJson(join(stage, SELECTION_FILE), selection);
			await this.publishGateway(stage);
			this.selected = selection;
			this.snapshot = this.buildView();
			return this.snapshot;
		} catch (error) {
			if (error instanceof HttpError) throw error;
			throw new HttpError(500, "无法保存自定义网关，原有配置未更改。");
		} finally {
			if (!this.recoveryRequired) await rm(stage, { recursive: true, force: true }).catch(() => {});
			this.operating = false;
		}
	}

	startLogin(input: unknown): LoginView {
		this.requireIdle();
		if (!isRecord(input) || typeof input.provider !== "string" || (input.method !== "oauth" && input.method !== "api_key")) {
			throw new HttpError(400, "请选择服务商和认证方式。");
		}
		const provider = this.runtime.getProvider(input.provider);
		if (!provider || !loginMethods(provider).includes(input.method)) throw new HttpError(400, "此服务商不支持所选认证方式。");
		const session: LoginSession = {
			view: { id: randomUUID(), state: "pending", notice: "正在启动服务商认证。" },
			method: input.method,
			controller: new AbortController(),
			expiresAt: Date.now() + LOGIN_TIMEOUT_MS,
			refreshing: false,
		};
		this.login = session;
		this.operating = true;
		armLoginExpiry(session);
		void this.runLogin(provider.id, session);
		return session.view;
	}

	getLogin(id: string): LoginView {
		return this.findLogin(id).view;
	}

	answerLogin(id: string, input: unknown): LoginView {
		const session = this.findLogin(id);
		if (!isRecord(input) || typeof input.promptId !== "string" || typeof input.answer !== "string" ||
			input.answer.length > MAX_ANSWER_LENGTH) {
			throw new HttpError(400, "认证回答格式无效。");
		}
		const prompt = session.prompt;
		if (!prompt || input.promptId !== prompt.view.id) throw new HttpError(409, "此认证提示已失效，请查看最新状态。");
		const answer = input.answer.trim();
		switch (prompt.view.type) {
			case "select":
				if (!prompt.view.options?.some((option) => option.id === answer)) throw new HttpError(400, "请选择有效选项。");
				break;
			case "secret":
				if (session.method === "api_key") validateApiKey(answer);
				else if (!answer) throw new HttpError(400, "认证回答不能为空。");
				break;
			case "manual_code":
				if (!answer) throw new HttpError(400, "请输入授权码或重定向地址。");
				break;
		}
		prompt.answer(answer);
		return session.view;
	}

	cancelLogin(id: string): LoginView {
		const session = this.findLogin(id);
		if (session.view.state === "pending") {
			interruptLogin(session, "认证已取消。");
		}
		return session.view;
	}

	private requireIdle(): void {
		if (this.recoveryRequired) throw new HttpError(503, "配置恢复失败，请重启服务后重试。");
		if (this.operating) throw new HttpError(409, "正在处理另一项模型配置操作。");
	}

	private findLogin(id: string): LoginSession {
		const session = this.login;
		if (!session || session.view.id !== id) throw new HttpError(404, "此认证会话不存在或已失效。");
		if (session.view.state === "pending" && !session.refreshing && Date.now() >= session.expiresAt) {
			interruptLogin(session, "认证已过期，请重新开始。");
		}
		return session;
	}

	private async runLogin(provider: string, session: LoginSession): Promise<void> {
		const signal = session.controller.signal;
		const interaction: AuthInteraction = {
			signal,
			prompt: (prompt) => requestAnswer(session, prompt),
			notify: (event) => showAuthEvent(session, event),
		};
		try {
			try {
				await this.runtime.login(provider, session.method, interaction, {
					getDeviceId: () => this.settings.getOrCreateDeviceId(),
				});
			} catch (error) {
				if (!(error instanceof CredentialSynchronizationError) || signal.aborted) throw error;
			}
			if (signal.aborted) return;
			clearTimeout(session.timer);
			session.refreshing = true;
			closeLoginPrompt(session);
			session.view = { id: session.view.id, state: "pending", notice: "凭据已保存，正在刷新模型列表。" };
			const refreshSignal = AbortSignal.any([signal, AbortSignal.timeout(REFRESH_TIMEOUT_MS)]);
			let notice = "认证成功，模型列表已刷新。";
			try {
				const result = await this.runtime.refresh({ providers: [provider], signal: refreshSignal });
				if (result.aborted || result.errors.size > 0) notice = "凭据已保存；无法刷新模型列表，正在使用现有列表。";
			} catch {
				notice = "凭据已保存；无法刷新模型列表，正在使用现有列表。";
			}
			if (session.view.state === "pending") session.view = { id: session.view.id, state: "done", notice };
		} catch {
			if (session.view.state === "pending") {
				session.view = { id: session.view.id, state: "failed", error: "服务商认证失败，请检查输入或重新认证。" };
			}
		} finally {
			clearTimeout(session.timer);
			closeLoginPrompt(session);
			this.snapshot = this.buildView();
			this.operating = false;
		}
	}

	private buildView(): ModelConfigView {
		// The CLI intentionally does not inherit provider environment credentials from the host.
		// Show availability from this app's dedicated Pi credential store only.
		const stored = new Set<string>();
		const providers = this.runtime.getProviders().map((provider) => {
			const status = this.runtime.getProviderAuthStatus(provider.id);
			const configured = status.source === "stored" && status.configured;
			if (configured) stored.add(provider.id);
			return { id: provider.id, name: displayText(provider.name), methods: loginMethods(provider), configured };
		});
		const models = this.runtime.getAvailableSnapshot().filter((model) => stored.has(model.provider)).map((model) => ({
			provider: model.provider,
			id: model.id,
			name: displayText(model.name),
			levels: getSupportedThinkingLevels(model),
		}));
		const result: ModelConfigView = { providers, models };
		const selection = this.selected;
		if (
			selection &&
			models.some(
				(model) =>
					model.provider === selection.provider && model.id === selection.modelId && model.levels.includes(selection.thinking),
			)
		) {
			result.selection = selection;
		}
		const custom = this.runtime.getModels(CUSTOM_PROVIDER)[0];
		const baseUrl = custom && gatewayUrl(custom.baseUrl);
		if (custom && baseUrl) result.custom = { provider: CUSTOM_PROVIDER, baseUrl, modelId: custom.id };
		return result;
	}

	private async stageGateway(stage: string, baseUrl: string, modelId: string, suppliedKey?: string): Promise<string> {
		const config = (await readJson(join(this.agentDir, MODELS_FILE))) ?? { providers: {} };
		if (!isRecord(config) || !isRecord(config.providers)) throw new HttpError(500, "无法读取现有 Pi 模型配置。");
		const previous = config.providers[CUSTOM_PROVIDER];
		const authPath = join(this.agentDir, AUTH_FILE);
		let key = suppliedKey;
		if (!key && isRecord(previous) && typeof previous.baseUrl === "string" && gatewayUrl(previous.baseUrl) === baseUrl) {
			const auth = await readJson(authPath);
			const stored = isRecord(auth) ? auth[CUSTOM_PROVIDER] : undefined;
			if (isRecord(stored) && stored.type === "api_key" && typeof stored.key === "string") key = stored.key;
		}
		if (!key) throw new HttpError(400, "首次配置或更改 Base URL 时必须提供 API Key。");
		validateApiKey(key);
		const stagedAuth = join(stage, AUTH_FILE);
		if (await copyIfPresent(authPath, stagedAuth)) await chmod(stagedAuth, 0o600);
		await writeJson(join(stage, MODELS_FILE), {
			...config,
			providers: {
				...config.providers,
				[CUSTOM_PROVIDER]: {
					name: "自定义 OpenAI 兼容网关",
					baseUrl,
					api: "openai-completions",
					models: [{ id: modelId, reasoning: false }],
				},
			},
		});
		return key;
	}

	private async publishGateway(stage: string): Promise<void> {
		for (const file of GATEWAY_FILES) {
			try {
				await link(join(this.agentDir, file), join(stage, `${file}.previous`));
			} catch (error) {
				if (!isMissing(error)) throw error;
			}
		}
		// A restart rolls back all three files if publication stopped before this marker was removed.
		const pending = join(stage, GATEWAY_PENDING);
		await writeFile(pending, "", { mode: 0o600, flag: "wx" });
		try {
			for (const file of GATEWAY_FILES) await rename(join(stage, file), join(this.agentDir, file));
			await this.reloadGateway();
			await unlink(pending);
		} catch (error) {
			try {
				await recoverGateway(this.agentDir);
				await this.reloadGateway();
			} catch {
				this.recoveryRequired = true;
				throw new HttpError(503, "配置恢复失败，请重启服务后重试。");
			}
			throw error;
		}
	}

	private async reloadGateway(): Promise<void> {
		const result = await this.runtime.refresh({
			providers: [CUSTOM_PROVIDER],
			allowNetwork: false,
			signal: AbortSignal.timeout(REFRESH_TIMEOUT_MS),
		});
		if (result.aborted || result.errors.size > 0) throw new Error("Custom provider refresh failed");
	}
}

function loginMethods(provider: Provider): AuthType[] {
	const methods: AuthType[] = [];
	if (provider.id === CUSTOM_PROVIDER) return methods; // All custom changes require a successful test request.
	if (provider.auth.oauth?.login) methods.push("oauth");
	if (provider.auth.apiKey?.login) methods.push("api_key");
	return methods;
}

function readSelection(input: unknown): ModelSelection | undefined {
	if (!isRecord(input) || typeof input.provider !== "string" || !input.provider ||
		typeof input.modelId !== "string" || !input.modelId) return undefined;
	const thinking = MODEL_THINKING_LEVELS.find((level) => level === input.thinking);
	if (thinking) return { provider: input.provider, modelId: input.modelId, thinking };
}

function displayText(value: string): string {
	return value.replace(/[\p{Cc}\u202a-\u202e\u2066-\u2069]+/gu, " ").trim().slice(0, 600);
}

function authLink(value: string, userCode?: string): string | undefined {
	if (value.length > 8192 || !/^https:\/\/[^/@?#\\]+(?:[/?]|$)/iu.test(value) || /[#\\\p{Cc}]/u.test(value)) {
		return undefined;
	}
	const url = URL.parse(value);
	if (!url || url.username || url.password) return undefined;
	for (const [key, field] of url.searchParams) {
		if (
			/^(?:access[_-]?token|refresh[_-]?token|id[_-]?token|token|api[_-]?key|client[_-]?secret|password|device[_-]?code)$/iu.test(key) ||
			(/^code$/iu.test(key) && field !== userCode)
		) {
			return undefined;
		}
	}
	return url.href;
}

function showAuthEvent(session: LoginSession, event: AuthEvent): void {
	if (session.view.state !== "pending" || session.refreshing) return;
	switch (event.type) {
		case "auth_url": {
			const url = authLink(event.url);
			if (url) {
				session.view = {
					...session.view,
					link: { url, instructions: event.instructions ? displayText(event.instructions) : undefined },
				};
			}
			break;
		}
		case "device_code": {
			const code = /^[a-z\d_-]{1,64}$/iu.test(event.userCode) ? event.userCode : undefined;
			const url = authLink(event.verificationUri, code);
			if (url && code) {
				session.view = { ...session.view, link: { url, code }, notice: "请在服务商页面输入设备验证码。" };
			}
			if (event.expiresInSeconds && event.expiresInSeconds > 0) {
				session.expiresAt = Math.min(session.expiresAt, Date.now() + event.expiresInSeconds * 1000);
				armLoginExpiry(session);
			}
			break;
		}
		case "info": {
			let url: string | undefined;
			for (const entry of event.links ?? []) {
				url = authLink(entry.url);
				if (url) break;
			}
			session.view = { ...session.view, notice: displayText(event.message), ...(url ? { link: { url } } : {}) };
			break;
		}
		case "progress":
			session.view = { ...session.view, notice: "正在等待服务商完成认证。" };
			break;
	}
}

function armLoginExpiry(session: LoginSession): void {
	clearTimeout(session.timer);
	session.timer = setTimeout(() => interruptLogin(session, "认证已过期，请重新开始。"), session.expiresAt - Date.now());
	session.timer.unref();
}

function interruptLogin(session: LoginSession, error: string): void {
	clearTimeout(session.timer);
	session.view = session.refreshing
		? { id: session.view.id, state: "done", notice: "凭据已保存，已停止刷新模型列表。" }
		: { id: session.view.id, state: "failed", error };
	session.controller.abort();
}

function closeLoginPrompt(session: LoginSession): void {
	session.prompt?.cancel();
}

function requestAnswer(session: LoginSession, prompt: AuthPrompt): Promise<string> {
	const signal = prompt.signal ? AbortSignal.any([session.controller.signal, prompt.signal]) : session.controller.signal;
	if (signal.aborted) return Promise.reject(signal.reason);
	closeLoginPrompt(session);
	const view: LoginPrompt = { id: randomUUID(), type: prompt.type, message: displayText(prompt.message) };
	if (prompt.type === "select") {
		view.options = prompt.options.map(({ id, label, description }) => ({
			id,
			label: displayText(label),
			...(description ? { description: displayText(description) } : {}),
		}));
	}
	const { promise, resolve, reject } = Promise.withResolvers<string>();
	const finish = () => {
		signal.removeEventListener("abort", cancel);
		delete session.prompt;
		const { prompt: _prompt, ...rest } = session.view;
		session.view = rest;
	};
	const cancel = () => {
		finish();
		reject(signal.reason ?? new Error("Login prompt closed"));
	};
	session.prompt = {
		view,
		cancel,
		answer: (value) => {
			finish();
			resolve(value);
		},
	};
	session.view = { ...session.view, prompt: view };
	signal.addEventListener("abort", cancel, { once: true });
	return promise;
}

function gatewayUrl(raw: string): string | undefined {
	const value = raw.trim();
	if (value.length > 2048 || !/^https?:\/\/[^/@?#\\]+(?:\/|$)/iu.test(value) || /[?#\\\p{Cc}]/u.test(value)) return undefined;
	const url = URL.parse(value);
	if (!url || url.username || url.password) return undefined;
	const host = url.hostname;
	const loopback = host === "localhost" || host === "[::1]" || (isIPv4(host) && host.startsWith("127."));
	if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) return undefined;
	return url.href.replace(/\/+$/u, "");
}

function validateApiKey(key: string): void {
	if (!key.trim() || key.length > MAX_ANSWER_LENGTH || /\p{Cc}/u.test(key)) throw new HttpError(400, "API Key 格式无效。");
	if (key.trimStart().startsWith("!") || /\$[a-z_{!$]/iu.test(key)) {
		throw new HttpError(400, "API Key 必须是原始密钥，不能引用命令或环境变量。");
	}
}

async function testGateway(stage: string, modelId: string, apiKey: string): Promise<void> {
	const signal = AbortSignal.timeout(TEST_TIMEOUT_MS);
	try {
		const runtime = await ModelRuntime.create({
			authPath: join(stage, AUTH_FILE),
			modelsPath: join(stage, MODELS_FILE),
			refreshOnCreate: false,
			signal,
		});
		await runtime.login(CUSTOM_PROVIDER, "api_key", {
			signal,
			prompt: async () => apiKey,
			notify: () => {},
		});
		const model = runtime.getModel(CUSTOM_PROVIDER, modelId);
		if (!model || !runtime.hasConfiguredAuth(CUSTOM_PROVIDER)) throw new Error("Custom model unavailable");
		const response = await runtime.completeSimple(model, {
			messages: [{ role: "user", content: "Reply with OK.", timestamp: Date.now() }],
		}, {
			signal,
			maxTokens: 32,
			maxRetries: 0,
			fetch: (input, init) => fetch(input, { ...init, redirect: "error" }),
		});
		signal.throwIfAborted();
		if (response.stopReason !== "stop" || !response.content.some((part) => part.type === "text" && part.text.trim())) {
			throw new Error("Incomplete gateway test");
		}
	} catch {
		throw new HttpError(502, signal.aborted ? "网关测试超时，原有配置未更改。" : "网关测试失败，请检查地址、模型 ID 和 API Key。原有配置未更改。");
	}
}

function isMissing(error: unknown): boolean {
	return isRecord(error) && error.code === "ENOENT";
}

async function readJson(path: string): Promise<unknown> {
	try {
		const data = await readFile(path, "utf8");
		return JSON.parse(data.replace(/^\uFEFF/u, ""));
	} catch (error) {
		if (!isMissing(error)) throw error;
	}
}

async function writeJson(path: string, value: unknown): Promise<void> {
	await writeFile(path, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600, flag: "wx" });
}

async function writeSelection(agentDir: string, selection: ModelSelection): Promise<void> {
	const temporary = join(agentDir, `${SELECTION_FILE}.${randomUUID()}.tmp`);
	try {
		await writeJson(temporary, selection);
		await rename(temporary, join(agentDir, SELECTION_FILE));
	} catch (error) {
		await rm(temporary, { force: true }).catch(() => {});
		throw error;
	}
}

async function copyIfPresent(source: string, destination: string): Promise<boolean> {
	try {
		await copyFile(source, destination);
		return true;
	} catch (error) {
		if (!isMissing(error)) throw error;
		return false;
	}
}

async function recoverGateway(agentDir: string): Promise<void> {
	const stage = join(agentDir, GATEWAY_STAGE);
	const pending = join(stage, GATEWAY_PENDING);
	try {
		await access(pending);
	} catch (error) {
		if (!isMissing(error)) throw error;
		await rm(stage, { recursive: true, force: true });
		return;
	}
	// Keep original files until rollback finishes so an interrupted restore can be retried.
	for (const file of GATEWAY_FILES) {
		const restore = join(stage, `${file}.restore`);
		const destination = join(agentDir, file);
		if (await copyIfPresent(join(stage, `${file}.previous`), restore)) await rename(restore, destination);
		else await rm(destination, { force: true });
	}
	await unlink(pending);
	await rm(stage, { recursive: true, force: true });
}
