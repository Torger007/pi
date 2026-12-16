/// <reference lib="dom" />
/// <reference lib="dom.asynciterable" />

import { type DefaultTreeAdapterTypes, defaultTreeAdapter as htmlTree, parse } from "parse5";
import type { EvidenceEntry } from "./entry-contract.ts";

type Region = EvidenceEntry["region"];
type Control = Extract<EvidenceEntry, { kind: "control" }>["control"];
type Detail = { kind: "text" | "declaration" | "resource" } | { kind: "link"; scope: "same_origin" | "external" } | { kind: "control"; control: Control };

export const MAX_EVIDENCE_CHARS = 20_000;

export interface PageEvidence {
	evidence: EvidenceEntry[];
	mainReadable: boolean;
	pending: boolean;
	login: boolean;
	loginOnly: boolean;
	truncated: boolean;
}

interface EvidenceTree<Node> {
	root: Node;
	base: string | null;
	children(node: Node): ArrayLike<Node>;
	parent(node: Node): Node | null;
	tag(node: Node): string;
	text(node: Node): string;
	attr(node: Node, name: string): string | null;
	byId(id: string): Node | undefined;
	label(node: Node): Node | undefined;
	hidden(node: Node): boolean;
	visible(node: Node): boolean;
	coversMainLayout?(node: Node): boolean;
}

/** Shared static/rendered semantics. This function also runs in a Chromium isolated world. */
export function collectPageEvidence<Node>(tree: EvidenceTree<Node>, target: string, maxChars: number): PageEvidence {
	const { children, parent, tag, text, attr, hidden, visible } = tree;
	const origin = new URL(target).origin;
	const base = tree.base ? URL.parse(tree.base, target)?.href ?? target : target;
	const excluded = /^(?:head|script|style|template|noscript|svg|math|option|frameset|frame)$/u;
	const heading = /^h[1-6]$/u;
	const block = /^(?:address|article|aside|blockquote|br|dd|div|dl|dt|fieldset|figcaption|figure|footer|form|h[1-6]|header|hr|li|main|nav|ol|p|pre|search|section|summary|table|td|th|tr|ul)$/u;
	const loading = /^(?:loading(?:\s+(?:page|application|app|content|data|results))?|please wait|(?:please )?enable javascript(?:\b.*)?|正在加载.*|加载中.*|请稍候.*|请启用\s*javascript.*)[.!…\s]*$/iu;
	const signIn = /^(?:(?:please\s+)?(?:sign|log)[ -]?in(?:\s+to\b.*)?|(?:请先|请)?登录(?:后.*|以.*)?)(?:[.!…\s]*)$/iu;
	const searchName = /^(?:(?:(?:AI|site|web|advanced|smart)\s+)?search(?:\s+(?:box|form|assistant|mode))?|(?:AI\s*|站内|智能)?(?:搜索|检索)(?:助手|模式)?)$/iu;
	const supportName = /^(?:(?:(?:AI|online|live)\s+)?(?:customer (?:support|service)|support chat)(?:\s+(?:assistant|center|desk))?|(?:(?:AI\s*|在线|人工|智能)?客服|售前咨询|售后服务))$/iu;
	const productName = /^(?:(?:our\s+)?(?:products?|solutions|feature(?:s| list)|AI tools)(?:\s+(?:catalog|menu|navigation))?|产品(?:与服务|目录|列表|导航)?|解决方案|功能列表|AI\s*工具)$/iu;
	const widgetName = /^(?:(?:AI\s+)?(?:chat|chatbot|copilot)(?:\s+(?:assistant|widget|console))?|(?:ai|agent)\s+assistant|(?:AI\s*|智能)(?:助手|对话|问答)|智能体交互)$/iu;
	const conversationPrompt = /^(?:chat with\s+\S.*|(?:ask|message)\s+(?:(?:an?|the)\s+)?(?:ai|assistant|agent)\b.*|(?:与|向).+(?:对话|提问|聊天))$/iu;
	const supportPrompt = /\b(?:support|customer (?:care|service)|sales|human)\b|客服|售前|售后|人工/iu;
	const entrySignal = /\b(?:AI|agent|assistant|copilot|chat(?:bot)?|support|MCP|A2A|Agent Card)\b|智能体|助手|问答|对话|客服/iu;
	const protocol = /\b(?:MCP|A2A|Agent Card)\b/iu;
	const ownOffer = /\b(?:our|we (?:offer|provide|host)|publicly available)\b|本站|本平台|本服务|我们(?:提供|开放)/iu;
	const service = /\b(?:server|service|endpoint|connect(?:ion)?|access|available)\b|服务|连接|接入|入口|访问/iu;
	const limit = 280;
	const evidence: EvidenceEntry[] = [];
	let used = 0;
	let groups = 0;
	let visited = 0;
	let readable = 0;
	let substantive = false;
	let bodySignal = false;
	let independent = false;
	let pending = false;
	let login = false;
	let truncated = false;

	interface Area { region: Region; body: boolean; main: boolean; footer: boolean; gate: boolean; group?: string }
	interface Frame { nodes: ArrayLike<Node>; index: number; area: Area; flush: boolean; heading: boolean; mountRead?: number }
	const initial: Area = { region: "main", body: true, main: false, footer: false, gate: false };
	const stack: Frame[] = [{ nodes: [tree.root], index: 0, area: initial, flush: false, heading: false }];
	let buffer = "";
	let bufferTruncated = false;
	let textArea = initial;
	let textHeading = false;

	function clean(value: string): string {
		return value
			.replace(/\b(?:(?:https?|wss?|file):\/\/|www\.)[^\s<>"'，。；）]+/giu, "[地址省略]")
			.replace(/(^|[\s:：("'=])(?:\.{1,2}\/|\/)[^\s<>"'，。；）]+/gu, "$1[地址省略]")
			.replace(/\b[\w.%+-]+@[\w.-]+\.[a-z]{2,}\b/giu, "[邮箱省略]")
			.replace(/\b(?:Bearer|Basic)\s+[-\w./+=]{8,}/giu, "[凭据省略]")
			.replace(/(?:\b(?:password|passwd|api[_ -]?key|token|secret)|密码|密钥|令牌)\s*[:=：]\s*[^\s<>,;，；]+/giu, "[凭据省略]")
			.replace(/[\s\u0000-\u001f\u007f]+/gu, " ").trim();
	}

	function safeEnd(value: string, end: number): number {
		const last = value.charCodeAt(end - 1);
		return last >= 0xd800 && last <= 0xdbff ? end - 1 : end;
	}

	function add(value: string, area: Area, detail: Detail, isHeading = false): void {
		if (!value) return;
		if (loading.test(value) && detail.kind === "text") {
			if (area.body) pending = true;
			return;
		}
		const prompt = detail.kind === "text" && signIn.test(value) && (isHeading || /^(?:please\s|(?:sign|log)[ -]?in to\s|请)/iu.test(value));
		const gated = area.gate || prompt || (detail.kind === "control" && detail.control === "password_input");
		if (gated && area.body) login = true;
		const signal = !gated && (detail.kind === "declaration" || ((detail.kind === "link" || detail.kind === "control") && entrySignal.test(value)));
		if (area.body && !gated) {
			readable++;
			bodySignal ||= signal;
			if ((detail.kind === "text" && !isHeading && value.length >= 16) || detail.kind === "declaration") substantive = true;
		}
		independent ||= signal;
		if (evidence.length >= 128 || used + value.length > maxChars) {
			truncated = true;
			return;
		}
		used += value.length;
		evidence.push({ id: `E${evidence.length + 1}`, text: value, region: area.region, ...(area.group ? { group: area.group } : {}), ...detail });
	}

	function flush(): void {
		let value = clean(buffer);
		if (bufferTruncated) truncated = true;
		buffer = "";
		bufferTruncated = false;
		while (value) {
			let end = value.length;
			if (end > limit) {
				const space = value.lastIndexOf(" ", limit);
				end = space > limit / 2 ? space : safeEnd(value, limit);
			}
			const excerpt = value.slice(0, end);
			const kind = protocol.test(excerpt) && ownOffer.test(excerpt) && service.test(excerpt) ? "declaration" : "text";
			add(excerpt, textArea, { kind }, textHeading);
			value = value.slice(end).trimStart();
		}
	}

	function canVisit(node: Node): boolean {
		const element = tag(node);
		return !excluded.test(element) && !hidden(node) && attr(node, "hidden") === null && attr(node, "inert") === null &&
			attr(node, "aria-hidden")?.trim().toLowerCase() !== "true" && (element !== "input" || attr(node, "type")?.toLowerCase() !== "hidden") &&
			(element !== "dialog" || attr(node, "open") !== null);
	}

	function displayChildren(node: Node): ArrayLike<Node> {
		const items = children(node);
		if (tag(node) !== "details" || attr(node, "open") !== null) return items;
		for (let i = 0; i < items.length; i++) {
			if (tag(items[i]) === "summary") return [items[i]];
		}
		return [];
	}

	function labelText(node: Node, skip?: Node): string {
		let child = node;
		for (let outer = parent(node), depth = 0; outer; outer = parent(outer), depth++) {
			if (depth === 64 || !canVisit(outer) || (tag(outer) === "details" && attr(outer, "open") === null && tag(child) !== "summary")) return "";
			child = outer;
		}
		const nodes = [node];
		let value = "";
		for (let count = 0; nodes.length && count < 96 && value.length < 1024; count++) {
			const item = nodes.pop() as Node;
			if (item === skip || !canVisit(item)) continue;
			const element = tag(item);
			if (!element) {
				const part = text(item);
				if (!part.trim() || visible(item)) value += part.slice(0, 1024 - value.length);
				continue;
			}
			if (element === "img" && visible(item)) value += attr(item, "alt")?.slice(0, 1024 - value.length) ?? "";
			if (/^(?:input|textarea|select|iframe)$/u.test(element)) continue;
			const kids = displayChildren(item);
			for (let i = Math.min(kids.length, 96 - nodes.length) - 1; i >= 0; i--) nodes.push(kids[i]);
		}
		return clean(value);
	}

	function authoredName(node: Node): string {
		const labelled = attr(node, "aria-labelledby")?.slice(0, 512).trim().split(/\s+/u);
		if (labelled) {
			const parts: string[] = [];
			for (const id of labelled.slice(0, 8)) {
				const reference = tree.byId(id);
				if (reference) parts.push(labelText(reference));
			}
			const value = parts.join(" ").trim();
			if (value) return value;
		}
		return clean(attr(node, "aria-label")?.slice(0, 1024) ?? "");
	}

	function sectionName(node: Node): string {
		const name = authoredName(node);
		if (name) return name;
		const items = children(node);
		for (let i = 0; i < Math.min(items.length, 24); i++) {
			const item = items[i];
			if (heading.test(tag(item)) || tag(item) === "legend") return labelText(item);
			if (tag(item) !== "header" || !canVisit(item)) continue;
			const header = children(item);
			for (let j = 0; j < Math.min(header.length, 12); j++) {
				if (heading.test(tag(header[j]))) return labelText(header[j]);
			}
		}
		return "";
	}

	function roleOf(node: Node): string {
		return attr(node, "role")?.trim().split(/\s+/u, 1)[0]?.toLowerCase() ?? "";
	}

	function formFields(node: Node, inspectComposer: boolean): { password: boolean; search: boolean; composer: boolean } {
		const nodes = [node];
		let password = false;
		let search = false;
		let composer = false;
		for (let count = 0; nodes.length && count < 96; count++) {
			const item = nodes.pop() as Node;
			if (!canVisit(item)) continue;
			const element = tag(item);
			if (element === "input" && visible(item)) {
				const type = attr(item, "type")?.toLowerCase();
				password ||= type === "password";
				search ||= type === "search";
				if (password && search) break;
			} else if (inspectComposer && !composer) {
				composer = isConversationField(item, element, node);
			}
			const kids = displayChildren(item);
			for (let i = Math.min(kids.length, 96 - nodes.length) - 1; i >= 0; i--) nodes.push(kids[i]);
		}
		return { password, search, composer };
	}

	function isConversationField(node: Node, element: string, form: Node): boolean {
		if (element !== "textarea" && (attr(node, "aria-multiline") !== "true" || roleOf(node) !== "textbox")) return false;
		if (attr(node, "form") !== null || !visible(node)) return false;
		const name = controlName(node, element, "", "text_input");
		if (supportPrompt.test(name) || !(conversationPrompt.test(name) || widgetName.test(name))) return false;
		// A nested widget must not make its enclosing form look like the primary conversation.
		for (let outer = parent(node); outer && outer !== form; outer = parent(outer)) {
			if (/^(?:aside|dialog|form|nav|footer)$/u.test(tag(outer)) ||
				/^(?:alertdialog|complementary|contentinfo|dialog|form|navigation)$/u.test(roleOf(outer)) ||
				attr(outer, "aria-modal") === "true" || supportName.test(sectionName(outer))) return false;
		}
		return true;
	}

	function regionFor(node: Node, element: string, role: string, outer: Area): { area: Area; name: string } {
		const nav = element === "nav" || /^(?:navigation|menu|menubar)$/u.test(role);
		const main = element === "main" || role === "main";
		const form = element === "form" || role === "form";
		const dialog = element === "dialog" || /^(?:dialog|alertdialog)$/u.test(role);
		const search = element === "search" || role === "search";
		const section = element === "section" || /^(?:group|region)$/u.test(role);
		const fieldset = element === "fieldset";
		const footer = element === "footer" || role === "contentinfo";
		const chrome = nav || element === "aside" || footer || element === "header" && !outer.main ||
			/^(?:banner|complementary)$/u.test(role);
		if (!(nav || main || form || dialog || search || section || fieldset || chrome)) return { area: outer, name: "" };
		const name = sectionName(node);
		const fields = form ? formFields(node, outer.footer && !main && !chrome && !dialog && !outer.gate) : undefined;
		const isSearch = search || !!fields?.search || ((section || form) && searchName.test(name));
		const support = supportName.test(name);
		const product = productName.test(name);
		const widget = support || widgetName.test(name);
		const namedWidget = section && (widget || signIn.test(name));
		const group = !nav && !main && !chrome && (form || dialog || isSearch || namedWidget || fieldset && !outer.group)
			? `G${++groups}` : nav || chrome ? undefined : outer.group;
		const gate = outer.gate || !!fields?.password && !widget && !isSearch || ((form || dialog || section) && signIn.test(name));
		if (gate && !outer.gate) login = true;

		const composer = fields?.composer === true && !gate && !isSearch && !support && !product;
		// Static markup can't distinguish a main composer laid out over the page from an ordinary footer form.
		if (composer && !tree.coversMainLayout) pending = true;
		const primary = main || composer && tree.coversMainLayout?.(node) === true;
		const region = isSearch ? "search" : support ? "customer_service" : product ? "product" :
			nav ? "navigation" : primary ? "main" : chrome ? "other" : outer.region;
		const footerArea = region === "other" && !dialog && (footer || !chrome && outer.footer);
		return { area: { region, body: primary || outer.body && !chrome, main: primary || outer.main, footer: footerArea, gate, group }, name };
	}

	function controlName(node: Node, element: string, type: string, control: Control): string {
		const authored = authoredName(node);
		if (authored) return authored;
		const associated = tree.label(node);
		if (associated) {
			const value = labelText(associated, node);
			if (value) return value;
		}
		for (let outer = parent(node), i = 0; outer && i < 32; outer = parent(outer), i++) {
			if (tag(outer) !== "label") continue;
			const value = labelText(outer, node);
			if (value) return value;
			break;
		}
		const button = element === "input" && control === "button" ? attr(node, type === "image" ? "alt" : "value") : null;
		const caption = control === "button" || attr(node, "role") === "link" ? labelText(node) : "";
		return caption || clean((button ?? attr(node, "placeholder") ?? attr(node, "title") ?? "").slice(0, 1024)) ||
			({ text_input: "文本输入控件", file_input: "文件上传控件", password_input: "密码输入控件", button: "按钮", other: "交互控件" })[control];
	}

	function short(value: string): string {
		if (value.length <= limit) return value;
		truncated = true;
		return value.slice(0, safeEnd(value, limit)).trimEnd();
	}

	while (stack.length) {
		const frame = stack[stack.length - 1];
		if (frame.index >= frame.nodes.length) {
			if (frame.flush) flush();
			if (frame.mountRead !== undefined && frame.mountRead === readable) pending = true;
			stack.pop();
			continue;
		}
		if (++visited > 12_000) { truncated = true; break; }
		const node = frame.nodes[frame.index++];
		const element = tag(node);
		if (!canVisit(node)) continue;
		if (!element) {
			const value = text(node);
			if (value && (!value.trim() || visible(node))) {
				if (textArea !== frame.area || textHeading !== frame.heading) {
					flush();
					textArea = frame.area;
					textHeading = frame.heading;
				}
				const left = maxChars + limit - buffer.length;
				buffer += value.slice(0, safeEnd(value, left));
				bufferTruncated ||= value.length > left;
			}
			continue;
		}
		const role = roleOf(node);
		const { area, name } = regionFor(node, element, role, frame.area);
		const boundary = area !== frame.area || block.test(element);
		if (boundary) flush();
		const isHeading = heading.test(element) || !boundary && frame.heading;
		if ((area.body || area.group) && (attr(node, "aria-busy") === "true" || role === "progressbar" || element === "iframe") && visible(node)) pending = true;
		if (element === "iframe") continue;
		if (area.group && area.group !== frame.area.group && name && visible(node)) add(short(name), area, { kind: "text" }, true);

		const type = attr(node, "type")?.toLowerCase() ?? "text";
		const href = element === "a" ? attr(node, "href") : null;
		const link = href !== null && href.length <= 2048 && !(role === "button" && href.startsWith("#")) ? URL.parse(href, base) : null;
		const scope = link && (link.protocol === "http:" || link.protocol === "https:") ? link.origin === origin ? "same_origin" : "external" : undefined;
		let control: Control | undefined;
		if (element === "input") {
			control = type === "file" ? "file_input" : type === "password" ? "password_input" :
				/^(?:button|image|reset|submit)$/u.test(type) ? "button" : /^(?:text|email|number|search|tel|url)$/u.test(type) ? "text_input" : "other";
		} else if (element === "button" || /^(?:button|tab|menuitem)$/u.test(role)) control = "button";
		else if (element === "textarea" || role === "textbox" || role === "searchbox" || /^(?:|true|plaintext-only)$/u.test(attr(node, "contenteditable") ?? "false")) control = "text_input";
		else if (element === "select" || /^(?:link|checkbox|combobox|radio|switch)$/u.test(role)) control = "other";
		if (scope || control) {
			flush();
			if (visible(node)) {
				// Controls explicitly assigned to a form are not implicitly owned by an enclosing widget.
				const ownedArea = attr(node, "form") !== null ? { ...area, group: undefined } : area;
				const entryArea = (type === "search" && element === "input" || role === "searchbox") ? { ...ownedArea, region: "search" as const } : ownedArea;
				if (scope) {
					const value = authoredName(node) || labelText(node) || clean(attr(node, "title")?.slice(0, 1024) ?? "");
					add(short(value), entryArea, { kind: "link", scope });
				} else if (control) {
					add(short(controlName(node, element, type, control)), entryArea, { kind: "control", control });
				}
			}
			continue;
		}
		const mount = area.body && !area.gate && (element === "main" || role === "main" || /^(?:app|root|__next|__nuxt)$/u.test(attr(node, "id") ?? ""));
		const kids = displayChildren(node);
		if (boundary || mount || kids.length) {
			stack.push({ nodes: kids, index: 0, area, heading: isHeading, flush: boundary || mount,
				mountRead: mount ? readable : undefined });
		}
	}
	flush();
	return { evidence, mainReadable: !!readable && (!login || substantive || bodySignal), pending, login,
		loginOnly: login && !substantive && !independent, truncated };
}

/** Read one visible DOM snapshot in a Chromium isolated execution context. */
export function visiblePageEvidence(collect: typeof collectPageEvidence, target: string, maxChars: number): PageEvidence | undefined {
	if (document.URL !== target || !document.body) return undefined;
	const styles = new WeakMap<Element, CSSStyleDeclaration>();
	function style(node: Element): CSSStyleDeclaration {
		let result = styles.get(node);
		if (!result) { result = getComputedStyle(node); styles.set(node, result); }
		return result;
	}
	function visible(node: Node): boolean {
		const element = node instanceof Element ? node : node.parentElement;
		if (!element || style(element).visibility !== "visible") return false;
		let rects: DOMRectList;
		if (node instanceof Element && style(node).display !== "contents") rects = node.getClientRects();
		else {
			const range = document.createRange();
			range.selectNodeContents(node);
			rects = range.getClientRects();
		}
		for (let i = 0; i < rects.length; i++) {
			const rect = rects[i];
			if (rect.width > 0 && rect.height > 0 && rect.right > 0 && rect.bottom > 0) return true;
		}
		return false;
	}
	function coversMainLayout(node: Node): boolean {
		if (!(node instanceof Element)) return false;
		const main = document.querySelector('main, [role="main"]');
		if (!main || !visible(main)) return false;
		const content = main.getBoundingClientRect();
		const form = node.getBoundingClientRect();
		const left = Math.max(0, content.left);
		const right = Math.min(innerWidth, content.right);
		const width = right - left;
		const centerY = (form.top + form.bottom) / 2;
		// The center band of the main landmark separates a laid-out composer from a floating corner widget.
		return width > 0 && form.height > 0 &&
			centerY >= Math.max(0, content.top) && centerY < Math.min(innerHeight, content.bottom) &&
			form.left <= left + width / 4 && form.right >= right - width / 4;
	}
	return collect<Node>({
		root: document.body,
		base: document.head?.querySelector("base[href]")?.getAttribute("href") ?? null,
		children: (node) => node.childNodes,
		parent: (node) => node.parentNode,
		tag: (node) => node instanceof Element ? node.localName : "",
		text: (node) => node.nodeType === Node.TEXT_NODE ? node.nodeValue ?? "" : "",
		attr: (node, name) => node instanceof Element ? node.getAttribute(name) : null,
		byId: (id) => document.getElementById(id) ?? undefined,
		label: (node) => node instanceof HTMLInputElement || node instanceof HTMLTextAreaElement || node instanceof HTMLButtonElement || node instanceof HTMLSelectElement
			? node.labels?.[0] : undefined,
		hidden: (node) => {
			if (!(node instanceof Element)) return false;
			const css = style(node);
			return css.display === "none" || css.opacity === "0" || css.contentVisibility === "hidden" ||
				css.clip === "rect(0px, 0px, 0px, 0px)" || /^inset\((?:50|100)%\)$/u.test(css.clipPath);
		},
		visible,
		coversMainLayout,
	}, target, maxChars);
}

type HtmlNode = DefaultTreeAdapterTypes.Node;
const noNodes: readonly HtmlNode[] = [];
const staticTag = (node: HtmlNode) => htmlTree.isElementNode(node) ? node.tagName : "";
const staticAttr = (node: HtmlNode, name: string) => htmlTree.isElementNode(node) ? node.attrs.find((attr) => attr.name === name)?.value ?? null : null;
const staticChildren = (node: HtmlNode) => "childNodes" in node ? node.childNodes : noNodes;
const staticStyleHidden = /(?:^|;)\s*(?:(?:display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse)|content-visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0*)?))\s*(?:!\s*important\s*)?(?:;|$)/iu;

export function staticPageEvidence(html: string, target: URL): PageEvidence {
	const document = parse(html);
	const root = document.childNodes.find((node) => staticTag(node) === "html")!;
	const head = staticChildren(root).find((node) => staticTag(node) === "head")!;
	const body = staticChildren(root).find((node) => staticTag(node) === "body") ?? root;
	const base = staticChildren(head).find((node) => staticTag(node) === "base" && staticAttr(node, "href") !== null);
	const ids = new Map<string, HtmlNode>();
	const labels = new Map<string, HtmlNode>();
	let indexed = false;
	function indexLabels(): void {
		if (indexed) return;
		indexed = true;
		const nodes = [body];
		while (nodes.length) {
			const node = nodes.pop()!;
			if (!htmlTree.isElementNode(node)) continue;
			const id = staticAttr(node, "id");
			if (id && !ids.has(id)) ids.set(id, node);
			if (node.tagName === "label") {
				const name = staticAttr(node, "for");
				if (name && !labels.has(name)) labels.set(name, node);
			}
			const kids = staticChildren(node);
			for (let i = kids.length - 1; i >= 0; i--) nodes.push(kids[i]);
		}
	}
	const snapshot = collectPageEvidence<HtmlNode>({
		root: body,
		base: base ? staticAttr(base, "href") : null,
		children: staticChildren,
		parent: (node) => "parentNode" in node ? node.parentNode : null,
		tag: staticTag,
		text: (node) => htmlTree.isTextNode(node) ? node.value : "",
		attr: staticAttr,
		byId: (id) => { indexLabels(); return ids.get(id); },
		label: (node) => {
			const id = staticAttr(node, "id");
			if (!id) return undefined;
			indexLabels();
			return labels.get(id);
		},
		hidden: (node) => staticStyleHidden.test(staticAttr(node, "style") ?? ""),
		visible: () => true,
	}, target.href, MAX_EVIDENCE_CHARS);
	const resources = new Set<string>();
	for (const node of staticChildren(head)) {
		if (staticTag(node) !== "meta" || staticAttr(node, "name")?.toLowerCase() !== "ai-component") continue;
		const value = staticAttr(node, "content")?.trim() ?? "";
		if (/^(?:ai[ -]chat(?:bot|[ -]widget)?|ai\s*对话组件)$/iu.test(value)) resources.add("站方元数据声明：AI 对话组件");
		if (/^(?:ai[ -]assistant(?:[ -]widget)?|ai\s*助手组件)$/iu.test(value)) resources.add("站方元数据声明：AI 助手组件");
		if (/^(?:agent[ -](?:widget|interaction)|智能体(?:交互)?组件)$/iu.test(value)) resources.add("站方元数据声明：智能体交互组件");
	}
	addResourceEvidence(snapshot, resources);
	return snapshot;
}

export function addResourceEvidence(snapshot: PageEvidence, resources: Iterable<string>): void {
	let used = snapshot.evidence.reduce((size, entry) => size + entry.text.length, 0);
	for (const text of resources) {
		if (snapshot.evidence.length >= 128 || used + text.length > MAX_EVIDENCE_CHARS) { snapshot.truncated = true; break; }
		used += text.length;
		snapshot.evidence.push({ id: `E${snapshot.evidence.length + 1}`, kind: "resource", region: "other", text });
		snapshot.loginOnly = false;
	}
}

export function plainPageEvidence(text: string, target: URL): PageEvidence {
	const body = { tag: "body", text: "" };
	const content = { tag: "", text };
	return collectPageEvidence({
		root: body,
		base: null,
		children: (node) => node === body ? [content] : [],
		parent: () => null,
		tag: (node) => node.tag,
		text: (node) => node.text,
		attr: () => null,
		byId: () => undefined,
		label: () => undefined,
		hidden: () => false,
		visible: () => true,
	}, target.href, MAX_EVIDENCE_CHARS);
}
