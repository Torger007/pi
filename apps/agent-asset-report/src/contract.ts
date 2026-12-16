export const MAX_ARTIFACT_BYTES = 512 * 1024;
export const TOOL_POLICY_RECEIPT = ".tool-policy-ready";
export const UUID_PATTERN = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

export class HttpError extends Error {
	readonly status: number;

	constructor(status: number, message: string) {
		super(message);
		this.status = status;
	}
}

/** A page acquisition failure whose explanation can be returned to the model and audit log. */
export class DocumentReadError extends Error {}

type BodyReadDiagnostic = {
	encoding: string;
	code: string;
	message: string | undefined;
	complete: boolean;
	wireBytes: number;
	decodedBytes: number;
	contentLength: string | undefined;
};

/** A main-page stream failure with details reserved for the operator log. */
export class DocumentBodyReadError extends DocumentReadError {
	readonly diagnostic: BodyReadDiagnostic;

	constructor(message: string, diagnostic: BodyReadDiagnostic, cause: unknown) {
		super(message, { cause });
		this.diagnostic = diagnostic;
	}
}

/** The authorized URL resolved outside the permitted public network. */
export class DestinationPolicyError extends DocumentReadError {}

export function isRecord(value: unknown): value is Record<string, unknown> {
	return value !== null && typeof value === "object" && !Array.isArray(value);
}
