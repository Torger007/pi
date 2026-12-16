import { constants, type Stats } from "node:fs";
import { lstat, open } from "node:fs/promises";
import { join } from "node:path";
import type { Static, TSchema } from "typebox";
import { Check } from "typebox/value";
import { isRecord, MAX_ARTIFACT_BYTES } from "./contract.ts";
import type { FINDINGS_FILE, OBSERVATION_FILE, RESULT_FILE } from "./entry-contract.ts";

type EntryFile = typeof FINDINGS_FILE | typeof OBSERVATION_FILE | typeof RESULT_FILE;
type FileResult<Value> = { kind: "present"; value: Value } | { kind: "missing" } | { kind: "invalid" };

const NOFOLLOW = constants.O_NOFOLLOW ?? 0;
const READ_FLAGS = constants.O_RDONLY | NOFOLLOW | (constants.O_NONBLOCK ?? 0);
const UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Read one named, bounded regular JSON file and check its stored contract. */
export async function readEntryFile<Schema extends TSchema>(
	directory: string, name: EntryFile, schema: Schema,
): Promise<FileResult<Static<Schema>>> {
	const path = join(directory, name);
	try {
		const before = NOFOLLOW ? undefined : await lstat(path);
		if (before && !isBoundedFile(before)) return { kind: "invalid" };
		const file = await open(path, READ_FLAGS);
		try {
			const stat = await file.stat();
			if (!isBoundedFile(stat) || (before && (before.dev !== stat.dev || before.ino !== stat.ino))) {
				return { kind: "invalid" };
			}
			// A final byte detects growth without reading past the size bound.
			const buffer = Buffer.allocUnsafe(stat.size + 1);
			let offset = 0;
			while (offset < buffer.length) {
				const { bytesRead } = await file.read(buffer, offset, buffer.length - offset, offset);
				if (!bytesRead) {
					let value: unknown;
					try {
						value = JSON.parse(UTF8.decode(buffer.subarray(0, offset)));
					} catch (error) {
						if (error instanceof SyntaxError || error instanceof TypeError) return { kind: "invalid" };
						throw error;
					}
					return Check(schema, value) ? { kind: "present", value } : { kind: "invalid" };
				}
				offset += bytesRead;
			}
			return { kind: "invalid" };
		} finally {
			await file.close();
		}
	} catch (error) {
		if (!isRecord(error) || typeof error.code !== "string") throw error;
		return error.code === "ENOENT" ? { kind: "missing" } : { kind: "invalid" };
	}
}

function isBoundedFile(stat: Stats): boolean {
	return stat.isFile() && stat.size <= MAX_ARTIFACT_BYTES;
}
