import type { IncomingMessage } from "node:http";
import { type PageTransaction, RESPONSE_HEADERS, RESPONSE_TYPES } from "./surface-contract.ts";

type Received = Extract<PageTransaction["outcome"], { kind: "received" }>;

// Newly retained HTTP evidence never copies arbitrary URL segments (which may be capability links or identifiers).
const PUBLIC_SEGMENTS = {
	health: true, healthz: true, status: true, docs: true, api: true, app: true,
	agent: true, assistant: true, chat: true, login: true, register: true,
	session: true, sessions: true, files: true, tasks: true, users: true, share: true, shared: true,
};
const SERVER_VERSION = /^[a-z][a-z0-9_.-]{0,30}\/(\d{1,4}(?:\.\d{1,4}){1,3})(?=\s|$)/iu;

/** Retain a safe route display, not raw request-target text. */
export function evidencePath(path: string): string {
	return path.split("/").map((part) => !part || Object.hasOwn(PUBLIC_SEGMENTS, part) || /^v[1-9]\d{0,2}$/u.test(part) ? part : "{已脱敏}")
		.join("/").slice(0, 2048);
}

/** Keep allowlisted response metadata and body state, never a raw header or HTML body. */
export function measuredResponse(res: IncomingMessage, body: Received["body"]): Received {
	const server = res.headersDistinct.server;
	const declared = res.headers["content-type"]?.split(";", 1)[0].trim().toLowerCase();
	return {
		kind: "received",
		// Node's ClientRequest response event supplies a status code for each parsed response.
		status: res.statusCode!,
		protocol: res.httpVersion,
		contentType: RESPONSE_TYPES.find((type) => type === declared),
		serverVersion: server?.length === 1 ? SERVER_VERSION.exec(server[0])?.[1] : undefined,
		headers: RESPONSE_HEADERS.filter((name) => Object.hasOwn(res.headers, name.toLowerCase())),
		body,
	};
}
