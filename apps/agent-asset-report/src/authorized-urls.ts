import { randomUUID } from "node:crypto";
import { readFile, rename, rm, writeFile } from "node:fs/promises";
import { HttpError, isRecord } from "./contract.ts";
import { publicDocumentUrl } from "./public-document.ts";

type Entry = { url: string; source: "startup" | "saved" };

/** Keeps startup grants separate from editable grants and publishes changes only after saving. */
export class AuthorizedUrls {
	readonly #path: string;
	readonly #startup: ReadonlySet<string>;
	readonly #effective: Set<string>;
	#saved: string[];
	#pending: Promise<void> = Promise.resolve();

	private constructor(path: string, startup: ReadonlySet<string>, saved: string[]) {
		this.#path = path;
		this.#startup = startup;
		this.#saved = saved;
		this.#effective = new Set(startup);
		for (const url of saved) this.#effective.add(url);
	}

	static async open(path: string, startup: ReadonlySet<string>): Promise<AuthorizedUrls> {
		return new AuthorizedUrls(path, startup, await readSavedUrls(path));
	}

	/** This set keeps its identity so new runs always see the latest committed grants. */
	get effective(): ReadonlySet<string> {
		return this.#effective;
	}

	view(): Entry[] {
		return Array.from(this.#effective, (url) => ({ url, source: this.#startup.has(url) ? "startup" : "saved" }));
	}

	change(action: "add" | "remove", input: unknown): Promise<Entry[]> {
		if (!isRecord(input) || typeof input.url !== "string") throw new HttpError(400, "请输入公网 IPv4 或公开 HTTPS 页面地址。");
		const url = publicDocumentUrl(input.url).href;
		// Serialize read-modify-write across settings tabs; a rejected write must not block subsequent changes.
		const commit = this.#pending.then(async () => {
			let next: string[];
			if (action === "add") {
				if (this.#effective.has(url)) throw new HttpError(409, "该网址已授权。");
				next = [...this.#saved, url];
			} else {
				if (this.#startup.has(url)) throw new HttpError(409, "通过启动配置授权的网址不能在这里移除。");
				if (!this.#effective.has(url)) throw new HttpError(404, "该网址不在授权列表中。");
				next = this.#saved.filter((saved) => saved !== url);
			}
			await saveUrls(this.#path, next);
			this.#saved = next;
			if (action === "add") this.#effective.add(url);
			else this.#effective.delete(url);
			return this.view();
		});
		this.#pending = commit.then(() => {}, () => {});
		return commit;
	}
}

async function readSavedUrls(path: string): Promise<string[]> {
	let raw: string;
	try {
		raw = await readFile(path, "utf8");
	} catch (error) {
		if (isRecord(error) && error.code === "ENOENT") return [];
		throw error;
	}
	try {
		const value: unknown = JSON.parse(raw);
		if (!Array.isArray(value) || !value.every((url: unknown) => typeof url === "string")) throw new Error();
		return value.map((url: string) => publicDocumentUrl(url).href);
	} catch {
		throw new HttpError(500, "本机授权网址文件 authorized-urls.json 无效。");
	}
}

async function saveUrls(path: string, urls: readonly string[]): Promise<void> {
	const temporary = `${path}.${randomUUID()}.tmp`;
	try {
		await writeFile(temporary, `${JSON.stringify(urls, null, 2)}\n`, { mode: 0o600, flag: "wx" });
		await rename(temporary, path);
	} catch (error) {
		await rm(temporary, { force: true }).catch(() => {});
		throw error;
	}
}
