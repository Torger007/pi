import { type Static, Type } from "typebox";
import { AttackSurfaceReportSchema, PageTransactionSchema } from "./surface-contract.ts";

export const OBSERVATION_FILE = ".entry-observation.json";
export const FINDINGS_FILE = "entry-findings.json";
export const RESULT_FILE = "entry-result.json";
export const WORKBOOK_NAME = "ai-entry-report.xlsx";
export const BATCH_WORKBOOK_NAME = "ai-entry-batch-report.xlsx";
export const WORKBOOK_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

const strict = { additionalProperties: false } as const;
const entryId = Type.String({ pattern: "^E[1-9][0-9]*$", maxLength: 8 });
const url = Type.String({ minLength: 1, maxLength: 2048 });
const note = Type.String({ minLength: 1, maxLength: 600 });
const reason = Type.String({ minLength: 1, maxLength: 2200 });
const coverage = Type.Union([Type.Literal("checked"), Type.Literal("partial")]);
const excerpt = Type.String({ minLength: 1, maxLength: 280 });
const evidenceBase = {
	id: entryId,
	text: excerpt,
	region: Type.Union([
		Type.Literal("main"), Type.Literal("navigation"), Type.Literal("search"),
		Type.Literal("product"), Type.Literal("customer_service"), Type.Literal("other"),
	]),
	group: Type.Optional(Type.String({ pattern: "^G[1-9][0-9]*$", maxLength: 8 })),
};
const evidence = Type.Union([
	Type.Object({
		...evidenceBase,
		kind: Type.Union([Type.Literal("text"), Type.Literal("declaration"), Type.Literal("resource")]),
	}, strict),
	Type.Object({
		...evidenceBase,
		kind: Type.Literal("link"),
		scope: Type.Union([Type.Literal("same_origin"), Type.Literal("external")]),
	}, strict),
	Type.Object({
		...evidenceBase,
		kind: Type.Literal("control"),
		control: Type.Union([
			Type.Literal("text_input"), Type.Literal("file_input"), Type.Literal("password_input"),
			Type.Literal("button"), Type.Literal("other"),
		]),
	}, strict),
]);

export type EvidenceEntry = Static<typeof evidence>;

const transactions = Type.Optional(Type.Array(PageTransactionSchema, { maxItems: 16 }));

export const ObservationSchema = Type.Union([
	Type.Object({
		kind: Type.Literal("observed"),
		url,
		sourceUrl: url,
		observedAt: Type.String({ minLength: 1, maxLength: 40 }),
		method: Type.Union([Type.Literal("static"), Type.Literal("rendered")]),
		coverage,
		note,
		evidence: Type.Array(evidence, { minItems: 1, maxItems: 128 }),
		transactions,
	}, strict),
	Type.Object({
		kind: Type.Union([Type.Literal("unavailable"), Type.Literal("denied"), Type.Literal("failed")]),
		url,
		reason,
		transactions,
	}, strict),
]);

export type Observation = Static<typeof ObservationSchema>;

export const FindingsSchema = Type.Object({
	findings: Type.Array(Type.Object({
		type: Type.Union([
			Type.Literal("T1"), Type.Literal("T2"), Type.Literal("T3"),
			Type.Literal("T4"), Type.Literal("T5"), Type.Literal("T6"),
		]),
		kind: Type.Union([Type.Literal("explicit"), Type.Literal("clue")]),
		evidenceIds: Type.Array(entryId, { minItems: 1, maxItems: 128, uniqueItems: true }),
		reason: Type.String({ minLength: 1, maxLength: 300 }),
		declaredSurfaces: Type.Optional(Type.Array(Type.Object({
			category: Type.Union([Type.Literal("attachment"), Type.Literal("tool_access")]),
			evidenceId: entryId,
		}, strict), { minItems: 1, maxItems: 2, uniqueItems: true })),
	}, strict), { maxItems: 256 }),
}, strict);

export type EntryFindings = Static<typeof FindingsSchema>;

const cell = Type.String({ maxLength: 30000 });
const presentation = Type.Object({
	summary: note,
	evidenceIds: Type.Array(entryId, { maxItems: 3, uniqueItems: true }),
	types: Type.Array(note, { maxItems: 6 }),
	notes: Type.Array(note, { maxItems: 4 }),
}, strict);

export const ResultSchema = Type.Object({
	verdict: Type.Union([Type.Literal("found"), Type.Literal("not_found"), Type.Literal("uncertain")]),
	coverage: Type.Union([coverage, Type.Literal("no_evidence")]),
	coverageNote: reason,
	row: Type.Tuple([url, Type.Union([Type.Literal("✓"), Type.Literal("✗"), Type.Literal("待确认")]), cell, cell]),
	attackSurface: AttackSurfaceReportSchema,
	// Saved workbook rows remain readable even if they predate the web presentation.
	presentation: Type.Optional(presentation),
}, strict);

export type EntryResult = Static<typeof ResultSchema>;
